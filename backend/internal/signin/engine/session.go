package engine

import (
	"crypto/md5" //nolint:gosec // G501: what Digest uses in most applications (RFC 7616)
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
)

// session is what makes a request a signed-in one.
type session struct {
	jar     *jar
	headers []header
	auth    *httpAuth
	// certificate: the gateway presents one.
	certificate bool
	// ends is when it stops working, if it is known.
	ends time.Time
}

// header is sent to some hosts, and to no other.
type header struct {
	name, value string
	hosts       []scope.Host
	secure      bool
	// cookie: name and value are those of a cookie.
	cookie bool
	// older are the values of that cookie before this one: any other in the jar
	// is newer, because the target changed it.
	older []string
}

func newSession() *session { return &session{jar: newJar()} }

// jar is a cookie jar that remembers when its cookies end, and their values
// for every host, which the one of Go does not say.
type jar struct {
	http.CookieJar
	mu   sync.Mutex
	ends map[string]time.Time
	all  map[place]string
}

type place struct{ host, path, name string }

func newJar() *jar {
	j, _ := cookiejar.New(nil) // it cannot fail
	return &jar{CookieJar: j, ends: map[string]time.Time{}, all: map[place]string{}}
}

func (j *jar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	for _, c := range cookies {
		j.all[place{u.Hostname(), c.Path, c.Name}] = c.Value
		switch {
		case c.MaxAge > 0:
			j.ends[c.Name] = time.Now().Add(time.Duration(min(c.MaxAge, 1<<30)) * time.Second)
		case c.MaxAge == 0 && !c.Expires.IsZero():
			j.ends[c.Name] = c.Expires
		default:
			delete(j.ends, c.Name)
		}
	}
	j.mu.Unlock()
	j.CookieJar.SetCookies(u, cookies)
}

// values returns the cookies for a page, by name.
func (j *jar) values(u *url.URL) map[string]string {
	out := map[string]string{}
	for _, c := range j.Cookies(u) {
		out[c.Name] = c.Value
	}
	return out
}

func (j *jar) end(name string) time.Time {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.ends[name]
}

// until keeps when a cookie ends, if it says so. One that a script set is
// first seen in a request, where only its value is.
func (j *jar) until(c *http.Cookie) {
	if c.Expires.IsZero() {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.ends[c.Name] = c.Expires
}

// setCookies reads the cookies of an answer. net/http leaves out those that
// have quotes inside, and takes away the quotes around, but browsers keep both.
func setCookies(h http.Header) []*http.Cookie {
	var out []*http.Cookie
	for _, line := range h.Values("Set-Cookie") {
		pair, rest, _ := strings.Cut(line, ";")
		name, value, ok := strings.Cut(pair, "=")
		value = strings.TrimSpace(value)
		if !ok || !sendable(value) {
			continue
		}
		c, err := http.ParseSetCookie(strings.TrimSpace(name) + "=x;" + rest)
		if err != nil {
			continue
		}
		c.Value = value
		out = append(out, c)
	}
	return out
}

// sentCookies does the same with those of a request.
func sentCookies(h http.Header) []*http.Cookie {
	var out []*http.Cookie
	for _, line := range h.Values("Cookie") {
		for pair := range strings.SplitSeq(line, ";") {
			if name, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && name != "" {
				out = append(out, &http.Cookie{Name: name, Value: value}) //nolint:gosec // G124: for a jar, not for an answer
			}
		}
	}
	return out
}

// every returns the last values of the cookies of all hosts, or only of those
// with a name.
func (j *jar) every(name string) []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []string
	for p, v := range j.all {
		if name == "" || p.name == name {
			out = append(out, v)
		}
	}
	return out
}

// now returns the last value of each cookie.
func (j *jar) now() map[place]string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return maps.Clone(j.all)
}

// names returns the last value of each cookie, whatever its host.
func (j *jar) names() map[string]string {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := map[string]string{}
	for p, v := range j.all {
		out[p.name] = v
	}
	return out
}

func (h header) goes(u *url.URL) bool {
	return slices.Contains(h.hosts, hostOf(u)) && (!h.secure || u.Scheme == "https")
}

// dress adds the session to a request, as far as it is for its host.
func (s *session) dress(req *http.Request) {
	names, now := map[string]bool{}, s.jar.values(req.URL)
	// Written here because net/http changes the values that have quotes.
	var cookies []string
	for _, h := range s.headers {
		if !h.goes(req.URL) {
			continue
		}
		if h.cookie {
			if v, ok := now[h.name]; ok && !slices.Contains(h.older, v) {
				continue // the target renewed it
			}
			names[h.name] = true
			cookies = append(cookies, h.name+"="+h.value)
		} else {
			req.Header.Set(h.name, h.value)
		}
	}
	for _, c := range s.jar.Cookies(req.URL) {
		if !names[c.Name] {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	if len(cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
	if a := s.auth; a != nil && a.goes(req.URL) && a.scheme != signin.SchemeDigest {
		// NTLM's own transport takes them from here, and never sends this.
		req.SetBasicAuth(a.user, a.password)
	}
}

// carries returns the names of what goes with a request to u.
func (s *session) carries(u *url.URL) (cookies, headers []string) {
	for _, c := range s.jar.Cookies(u) {
		cookies = append(cookies, c.Name)
	}
	for _, h := range s.headers {
		switch {
		case !h.goes(u):
		case h.cookie:
			if !slices.Contains(cookies, h.name) {
				cookies = append(cookies, h.name)
			}
		default:
			headers = append(headers, h.name)
		}
	}
	return cookies, headers
}

// header returns the value of one of its headers.
func (s *session) header(name string) string {
	for _, h := range s.headers {
		if !h.cookie && h.name == name {
			return h.value
		}
	}
	return ""
}

// httpAuth answers a 401, only to the host it is for.
type httpAuth struct {
	scheme         signin.Scheme
	user, password string
	host           scope.Host
	secure         bool
}

func (a *httpAuth) goes(u *url.URL) bool {
	return hostOf(u) == a.host && (!a.secure || u.Scheme == "https")
}

func (a *httpAuth) digest(u *url.URL) bool { return a.scheme == signin.SchemeDigest && a.goes(u) }

// answer writes the Authorization header for a Digest challenge (RFC 7616).
func (a *httpAuth) answer(challenges []string, method string, u *url.URL) (string, bool) {
	var best map[string]string
	for _, c := range challenges {
		for _, p := range digests(c) {
			switch strings.ToUpper(p["algorithm"]) {
			case "SHA-256", "SHA-256-SESS":
				best = p
			case "", "MD5", "MD5-SESS":
				if best == nil {
					best = p
				}
			}
		}
	}
	if best == nil {
		return "", false
	}
	qop := ""
	for q := range strings.SplitSeq(best["qop"], ",") {
		if strings.EqualFold(strings.TrimSpace(q), "auth") {
			qop = "auth"
		}
	}
	if best["qop"] != "" && qop == "" {
		return "", false // auth-int: nobody uses it
	}
	algorithm := strings.ToUpper(best["algorithm"])
	sum := func(parts ...string) string {
		h := md5.New() //nolint:gosec // G401: the target chooses it
		if strings.HasPrefix(algorithm, "SHA-256") {
			h = sha256.New()
		}
		_, _ = h.Write([]byte(strings.Join(parts, ":")))
		return hex.EncodeToString(h.Sum(nil))
	}
	const nc = "00000001"
	cnonce, uri := rand.Text(), u.RequestURI()
	ha1 := sum(a.user, best["realm"], a.password)
	if strings.HasSuffix(algorithm, "-SESS") {
		ha1 = sum(ha1, best["nonce"], cnonce)
	}
	response := sum(ha1, best["nonce"], sum(method, uri))
	if qop != "" {
		response = sum(ha1, best["nonce"], nc, cnonce, qop, sum(method, uri))
	}
	quote := func(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
	out := "Digest username=" + quote(a.user) + ", realm=" + quote(best["realm"]) + ", nonce=" + quote(best["nonce"]) +
		", uri=" + quote(uri) + ", response=" + quote(response)
	if v := best["algorithm"]; v != "" {
		out += ", algorithm=" + algorithm
	}
	if v, ok := best["opaque"]; ok {
		out += ", opaque=" + quote(v)
	}
	if qop != "" {
		out += ", qop=" + qop + ", nc=" + nc + ", cnonce=" + quote(cnonce)
	}
	return out, !strings.ContainsFunc(out, func(r rune) bool { return r < ' ' })
}

// digests reads the Digest challenges of a WWW-Authenticate header.
func digests(v string) []map[string]string {
	var out []map[string]string
	var cur map[string]string
	for v = strings.TrimLeft(v, " ,"); v != ""; v = strings.TrimLeft(v, " ,") {
		end := strings.IndexAny(v, "= ,")
		if end < 0 {
			break
		}
		word := v[:end]
		if rest := strings.TrimLeft(v[end:], " "); v[end] != '=' && !strings.HasPrefix(rest, "=") {
			// A scheme, and not a parameter.
			cur = nil
			if strings.EqualFold(word, "digest") {
				cur = map[string]string{}
				out = append(out, cur)
			}
			v = rest
			continue
		}
		v = strings.TrimLeft(strings.TrimLeft(v[end:], " ")[1:], " ")
		value := ""
		if strings.HasPrefix(v, `"`) {
			var b strings.Builder // of bytes: it may not be ASCII
			i := 1
			for ; i < len(v) && v[i] != '"'; i++ {
				if v[i] == '\\' && i+1 < len(v) {
					i++
				}
				b.WriteByte(v[i])
			}
			value = b.String()
			v = v[min(i+1, len(v)):]
		} else if i := strings.IndexAny(v, ", "); i >= 0 {
			value, v = v[:i], v[i:]
		} else {
			value, v = v, ""
		}
		if cur != nil {
			cur[strings.ToLower(word)] = value
		}
	}
	return out
}

// basic is the value of a Basic header, which has the password in Base64.
func basic(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}
