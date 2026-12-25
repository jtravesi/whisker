package scope

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Location is a URL as whisker compares it.
type Location struct {
	// Text is the URL to show, without fragment.
	Text string
	Host Host
	// Path is decoded; Escaped is as it was sent.
	Path, Escaped string
}

// Locate reads a URL that a scan requested. Unlike ParseURL, it takes any
// path: attacks are part of it.
func Locate(raw string) (Location, bool) {
	raw, _, _ = strings.Cut(raw, "#")
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || !utf8.ValidString(raw) {
		return Location{}, false
	}
	port := map[string]int{"http": 80, "https": 443}[u.Scheme]
	if port == 0 {
		return Location{}, false
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return Location{}, false
		}
	}
	h, err := ParseHost(u.Hostname(), port)
	if err != nil {
		return Location{}, false
	}
	if u.Path == "" {
		u.Path = "/"
	}
	// Written again, so that nothing in it is a space or a control character.
	u.RawQuery = escapeQuery(u.RawQuery)
	text := shown(u)
	if len(text) > MaxURLBytes {
		u.RawQuery = ""
		text = shown(u)
	}
	if len(text) > MaxURLBytes || !utf8.ValidString(u.Path) || strings.ContainsRune(u.Path, 0) {
		// The path says nothing useful in that case, but the host does.
		return Location{}, false
	}
	return Location{Text: text, Host: h, Path: u.Path, Escaped: u.EscapedPath()}, true
}

// shown writes a URL. What whisker hid in its path stays easy to read.
func shown(u *url.URL) string { return strings.ReplaceAll(u.String(), "%5Bhidden%5D", "[hidden]") }

func escapeQuery(q string) string {
	var b strings.Builder
	for i := range len(q) {
		if c := q[i]; c <= ' ' || c > '~' {
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(c)+0x100, 16)[1:]))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// HostPort is the host as the fingerprints and Page have it.
func (l Location) HostPort() string {
	name := l.Host.Name
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	return name + ":" + strconv.Itoa(l.Host.Port)
}

// Page names the page of a URL, whatever its parameters: two orders are the
// same page.
func (l Location) Page() string { return l.HostPort() + PathTemplate(l.Path) }

// PageID is a short name for Page, of a fixed size.
func (l Location) PageID() string {
	sum := sha256.Sum256([]byte(l.Page()))
	return hex.EncodeToString(sum[:16])
}
