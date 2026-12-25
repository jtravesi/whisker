// Package scope holds the rules of a target's scope (F-002, SEC-01): which
// hosts, ports and paths a dynamic scan may reach, how they are written and
// what a change lets a scan reach that it could not reach before.
//
// It uses neither the database nor the network, so whoever stores a scope
// and whoever enforces it apply the same code.
package scope

import (
	"errors"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits of one scope (F-002).
const (
	MaxHosts = 20
	// MaxSignInHosts: F-008.
	MaxSignInHosts = 10
	MaxPaths       = 50
	MaxPathBytes   = 1024
	MaxURLBytes    = 2048
)

var (
	// ErrInvalidHost: not a host name or IP address, or an unusual way to
	// write one.
	ErrInvalidHost = errors.New("invalid host")
	// ErrInvalidPort: outside 1-65535.
	ErrInvalidPort = errors.New("invalid port")
	// ErrInvalidPath: relative, or it could be read in more than one way.
	ErrInvalidPath = errors.New("invalid path")
	// ErrInvalidURL: not an absolute http or https URL, or it carries
	// credentials or a fragment.
	ErrInvalidURL = errors.New("invalid URL")

	// ErrHostNotAllowed: a request to a host or port outside the scope.
	ErrHostNotAllowed = errors.New("host not allowed")
	// ErrPathNotAllowed: a request to an excluded path, or to one that is
	// not among the allowed ones.
	ErrPathNotAllowed = errors.New("path not allowed")
	// ErrPathAmbiguous: servers could read the path in different ways, so
	// the rules cannot be applied to it.
	ErrPathAmbiguous = errors.New("ambiguous path")
)

// Host is a host name or IP address with its port. There are no wildcards:
// a subdomain is another host.
type Host struct {
	Name string `json:"host"`
	Port int    `json:"port"`
}

// Scope is what the scans of a target may reach.
type Scope struct {
	Hosts []Host `json:"hosts"`
	// Allowed paths, for all the hosts. Empty means every path.
	Allowed []string `json:"allowed_paths"`
	// Excluded paths, for all the hosts. They win over the allowed ones.
	Excluded []string `json:"excluded_paths"`
	// SignIn has the hosts that scans use only to sign in (F-008, SEC-06),
	// none of them also in Hosts. Allows and Check do not let them through.
	SignIn []Host `json:"sign_in_hosts,omitempty"`
}

// Labels of a host name. The underscore is not valid in host names, but it
// is common in internal ones.
var labelRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// escapeRE finds an escape left in a decoded path.
var escapeRE = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// ParseHost returns the host as whisker stores and compares it: names in
// lower case, without the final dot, and addresses in their canonical form,
// without brackets. Names must be ASCII (an international name goes in its
// xn-- form). A name that ends in a number is refused, because programs
// disagree on which address it is (0x7f.1, 2130706433, 127.1).
func ParseHost(name string, port int) (Host, error) {
	if port < 1 || port > 65535 {
		return Host{}, ErrInvalidPort
	}
	name = strings.TrimSpace(name)
	literal := name
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		literal = name[1 : len(name)-1]
		if !strings.Contains(literal, ":") {
			return Host{}, ErrInvalidHost
		}
	}
	if a, err := netip.ParseAddr(literal); err == nil {
		if a.Zone() != "" {
			return Host{}, ErrInvalidHost
		}
		return Host{Name: a.Unmap().String(), Port: port}, nil
	}
	name = strings.TrimSuffix(asciiLower(name), ".")
	if name == "" || len(name) > 253 {
		return Host{}, ErrInvalidHost
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return Host{}, ErrInvalidHost
		}
	}
	if isNumber(labels[len(labels)-1]) {
		return Host{}, ErrInvalidHost
	}
	return Host{Name: name, Port: port}, nil
}

// asciiLower leaves other letters alone: strings.ToLower would turn some,
// like the Kelvin sign, into ASCII ones.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

func isNumber(label string) bool {
	digits, set := label, "0123456789"
	if strings.HasPrefix(label, "0x") {
		digits, set = label[2:], "0123456789abcdef"
	}
	return strings.Trim(digits, set) == ""
}

// ParsePath returns a path of a scope as whisker stores and compares it:
// decoded and without the final slash. Reading the result again gives the
// same path, so characters that would change its meaning are refused even
// when encoded.
func ParsePath(s string) (string, error) {
	s = strings.TrimSpace(s)
	p, err := decodePath(s)
	if err != nil {
		return "", err
	}
	if p != "/" {
		p = strings.TrimSuffix(p, "/")
	}
	if strings.ContainsAny(p, "?#%") || strings.TrimSpace(p) != p {
		return "", ErrInvalidPath
	}
	return p, nil
}

// decodePath decodes an absolute path and refuses what servers could read
// in different ways: dot segments, and what decode refuses.
func decodePath(s string) (string, error) {
	if len(s) > MaxPathBytes {
		return "", ErrInvalidPath
	}
	p, err := decode(s)
	if err != nil {
		return "", err
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", ErrInvalidPath
		}
	}
	return p, nil
}

// decode decodes an absolute path. It refuses empty segments, path
// parameters (;), backslashes, encoded slashes, double encoding and control
// characters, but not dot segments.
func decode(s string) (string, error) {
	if !strings.HasPrefix(s, "/") {
		return "", ErrInvalidPath
	}
	p, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(p) {
		return "", ErrInvalidPath
	}
	// An encoded slash is a separator for some servers only.
	if strings.Count(p, "/") != strings.Count(s, "/") {
		return "", ErrInvalidPath
	}
	// Decoded again, it would be another path.
	if escapeRE.MatchString(p) {
		return "", ErrInvalidPath
	}
	if strings.ContainsAny(p, `\;`) || strings.Contains(p, "//") ||
		strings.ContainsFunc(p, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return "", ErrInvalidPath
	}
	return p, nil
}

// URL is a target's start URL.
type URL struct {
	// Text is the URL as whisker stores it.
	Text string
	Host Host
	// Path is decoded, to compare it with a scope.
	Path string
}

// ParseURL checks a start URL: absolute, http or https, without
// credentials or fragment.
func ParseURL(s string) (URL, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > MaxURLBytes ||
		strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) || strings.Contains(s, "#") {
		return URL{}, ErrInvalidURL
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return URL{}, ErrInvalidURL
	}
	var port int
	switch u.Scheme {
	case "http":
		port = 80
	case "https":
		port = 443
	default:
		return URL{}, ErrInvalidURL
	}
	defaultPort := port
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return URL{}, ErrInvalidURL
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return URL{}, ErrInvalidURL
	}
	h, err := ParseHost(u.Hostname(), port)
	if err != nil {
		return URL{}, ErrInvalidURL
	}
	escaped := u.EscapedPath()
	if escaped == "" {
		escaped = "/"
	}
	path, err := decodePath(escaped)
	if err != nil {
		return URL{}, ErrInvalidURL
	}
	text := u.Scheme + "://" + hostText(h, defaultPort) + escaped
	if u.RawQuery != "" {
		text += "?" + u.RawQuery
	}
	// Writing it again can make it longer (the default path, for example).
	if len(text) > MaxURLBytes {
		return URL{}, ErrInvalidURL
	}
	return URL{Text: text, Host: h, Path: path}, nil
}

func hostText(h Host, defaultPort int) string {
	name := h.Name
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	if h.Port == defaultPort {
		return name
	}
	return name + ":" + strconv.Itoa(h.Port)
}

// covers reports whether prefix is path or one of the folders above it, in
// whole segments: /admin covers /admin/users but not /administrator.
func covers(prefix, path string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")
}

// Excluded paths ignore case, so that /Logout does not escape /logout on a
// server that takes both.
func coversFold(prefix, path string) bool {
	return covers(strings.ToLower(prefix), strings.ToLower(path))
}

func anyCovers(prefixes []string, path string, covers func(prefix, path string) bool) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return covers(p, path) })
}

// Allows reports whether the scope lets a scan request the path, decoded
// as ParseURL does, from the host.
func (s Scope) Allows(h Host, path string) bool {
	return slices.Contains(s.Hosts, h) &&
		(len(s.Allowed) == 0 || anyCovers(s.Allowed, path, covers)) &&
		!anyCovers(s.Excluded, path, coversFold)
}

// idRE is a path segment that only names one of many: a number or a UUID.
var idRE = regexp.MustCompile(`^(?:[0-9]+|[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12})$`)

// PathTemplate returns a path with its numbers and UUIDs replaced, so that
// the pages of two orders are the same page (F-011).
func PathTemplate(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if idRE.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// AnyPath reports whether the scope has no rules about paths.
func (s Scope) AnyPath() bool {
	return len(s.Excluded) == 0 && (len(s.Allowed) == 0 || slices.Contains(s.Allowed, "/"))
}

// Check says why a scan may not send a request, or nil if it may. escaped is
// the path as it is sent. Unlike Allows, it takes any path: without rules
// about paths all are allowed, however they are written, because odd paths
// are part of testing. With rules, a path must have one reading only, and
// one with dot segments must be allowed both as written and resolved.
func (s Scope) Check(h Host, escaped string) error {
	if !slices.Contains(s.Hosts, h) {
		return ErrHostNotAllowed
	}
	if s.AnyPath() {
		return nil
	}
	written, err := decode(escaped)
	if err != nil || strings.ContainsAny(written, "?#") {
		return ErrPathAmbiguous
	}
	for _, seg := range strings.Split(written, "/") {
		// Windows ignores them at the end of a name.
		if seg != "." && seg != ".." && strings.TrimRight(seg, ". ") != seg {
			return ErrPathAmbiguous
		}
	}
	if !s.Allows(h, written) || !s.Allows(h, path.Clean(written)) {
		return ErrPathNotAllowed
	}
	return nil
}

// ChangeKind is a way to widen a scope.
type ChangeKind string

// Ways to widen a scope.
const (
	HostAdded ChangeKind = "host_added"
	// SignInHostAdded: a host that scans could not reach at all.
	SignInHostAdded ChangeKind = "sign_in_host_added"
	// AllowedPathAdded: a path that no allowed one covered.
	AllowedPathAdded ChangeKind = "allowed_path_added"
	// AllowedPathsRemoved: without allowed paths, every path is allowed.
	AllowedPathsRemoved ChangeKind = "allowed_paths_removed"
	// ExcludedPathRemoved: a path that no excluded one covers any more.
	ExcludedPathRemoved ChangeKind = "excluded_path_removed"
)

// Change is one thing that widens a scope.
type Change struct {
	Kind ChangeKind `json:"kind"`
	// Host is set for HostAdded and SignInHostAdded, and Path for the kinds about one path.
	Host *Host  `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
}

// Widened lists what next lets a scan reach that s did not. Empty when next
// is the same or narrower.
func (s Scope) Widened(next Scope) []Change {
	var out []Change
	for _, h := range next.Hosts {
		if !slices.Contains(s.Hosts, h) {
			out = append(out, Change{Kind: HostAdded, Host: &h})
		}
	}
	for _, h := range next.SignIn {
		if !slices.Contains(s.SignIn, h) && !slices.Contains(s.Hosts, h) {
			out = append(out, Change{Kind: SignInHostAdded, Host: &h})
		}
	}
	if len(s.Allowed) > 0 && !slices.Contains(s.Allowed, "/") {
		if len(next.Allowed) == 0 {
			out = append(out, Change{Kind: AllowedPathsRemoved})
		}
		for _, p := range next.Allowed {
			if !anyCovers(s.Allowed, p, covers) {
				out = append(out, Change{Kind: AllowedPathAdded, Path: p})
			}
		}
	}
	for _, p := range s.Excluded {
		if !anyCovers(next.Excluded, p, coversFold) {
			out = append(out, Change{Kind: ExcludedPathRemoved, Path: p})
		}
	}
	return out
}
