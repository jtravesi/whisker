package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
)

// The browser and the real gateway are in `make check-signin`. These tests
// have a proxy that only knows plain HTTP, and an application for each case.

func proxyTo(t *testing.T, allowed string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "engine") // t.TempDir can be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != allowed {
			w.Header().Set(gateway.Header, string(gateway.ReasonHost))
			w.WriteHeader(http.StatusForbidden)
			return
		}
		out := r.Clone(r.Context())
		out.RequestURI = ""
		resp, err := http.DefaultTransport.RoundTrip(out)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return socket
}

func signIn(t *testing.T, app http.Handler, cfg Config, creds Credentials) (*Result, string) {
	t.Helper()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	host := hostOf(u)
	raw, _ := json.Marshal(cfg)
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(raw), "http://app", srv.URL)), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.StartURL, cfg.Seconds = srv.URL+cfg.StartURL, 60
	cfg.Scope = scope.Scope{Hosts: []scope.Host{host}, Excluded: cfg.Scope.Excluded}
	if cfg.Settings.Request != nil {
		cfg.Settings.Request.Goes.Hosts = []scope.Host{host}
	}
	if cfg.Settings.HTTP != nil {
		cfg.Settings.HTTP.Host = host
	}
	if cfg.Settings.Tokens != nil {
		cfg.Settings.Tokens.Hosts = []scope.Host{host}
	}
	var out bytes.Buffer
	if err := Run(t.Context(), cfg, creds, proxyTo(t, u.Host), &out, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	var last Line
	for line := range bytes.Lines(out.Bytes()) {
		last = Line{}
		if err := json.Unmarshal(line, &last); err != nil {
			t.Fatal(err)
		}
	}
	if last.Result == nil {
		t.Fatalf("no result: %s", out.String())
	}
	return last.Result, out.String()
}

func form(body string) Config {
	return Config{Method: signin.MethodRequest, StartURL: "/", Settings: signin.Settings{Username: "bob", Request: &signin.Request{HTTPMethod: "POST", URL: "http://app/login", Body: body}}}
}

func write(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html")
	_, _ = io.WriteString(w, body)
}

// A visitor gets a cookie, and then a different page: that is not a session.
func TestCookiesOfAnyoneAreNotASession(t *testing.T) {
	app := http.NewServeMux()
	app.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("lang"); err != nil {
			http.SetCookie(w, &http.Cookie{Name: "lang", Value: "en"})
			http.Redirect(w, r, "/language", http.StatusFound)
			return
		}
		write(w, `<p>Welcome</p><a href="/login">Enter</a>`)
	})
	app.HandleFunc("GET /language", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", http.StatusFound) })
	app.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { write(w, `<input type="password">`) })
	app.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "seen", Value: "1"})
		write(w, `<p>User bob does not match that password</p><form><input type="password"></form>`)
	})
	r, out := signIn(t, app, form("u={{username}}&p={{password}}"), Credentials{signin.KindPassword: "hunter22"})
	if r.Status != Failed || r.Reason != ReasonCredentials || !strings.Contains(r.Detail, "not match") {
		t.Errorf("%+v", r)
	}
	if strings.Contains(out, "hunter22") {
		t.Error("the password is in the output")
	}
}

// What the target says can have the credential.
func TestDetailsAreHidden(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"Wrong password: `+r.PostFormValue("p")+`"}}`)
		}
	})
	r, out := signIn(t, app, form("p={{password}}"), Credentials{signin.KindPassword: "hunter22 +"})
	if r.Reason != ReasonCredentials || r.Detail != "Wrong password: [hidden]" || strings.Contains(out, "hunter22") {
		t.Errorf("%+v\n%s", r, out)
	}
}

// Every request with wrong credentials is an attempt: one is enough.
func TestOneAttempt(t *testing.T) {
	for _, scheme := range []signin.Scheme{signin.SchemeBasic, signin.SchemeDigest} {
		var attempts atomic.Int32
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The start page is for anyone, and the others are not.
			if r.URL.Path == "/" {
				write(w, `<a href="/account">Yours</a><a href="/profile">Profile</a><a href="/logout">x</a>`)
				return
			}
			if r.Header.Get("Authorization") != "" {
				attempts.Add(1)
			}
			w.Header().Add("WWW-Authenticate", `Digest realm="r", nonce="n", qop="auth"`)
			w.WriteHeader(http.StatusUnauthorized)
		})
		r, _ := signIn(t, app, Config{Method: signin.MethodHTTP, StartURL: "/", Settings: signin.Settings{Username: "bob", HTTP: &signin.HTTPAuth{Scheme: scheme}}},
			Credentials{signin.KindPassword: "wrong one"})
		if r.Status != Failed || r.Reason != ReasonCredentials || attempts.Load() != 1 {
			t.Errorf("%s: %+v after %d attempts", scheme, r, attempts.Load())
		}
	}
}

func TestNeverSignsOut(t *testing.T) {
	var out atomic.Bool
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "out") {
			out.Store(true)
		}
		write(w, `<a href="/logout">Bye</a><a href="/leave/sign-out">x</a><a href="/session/3">Cerrar sesión</a><a href="/a">a</a>`)
	})
	cfg := Config{Method: signin.MethodToken, StartURL: "/", Settings: signin.Settings{Tokens: &signin.Tokens{Items: []signin.TokenItem{{Name: "X-Key"}}}}}
	r, _ := signIn(t, app, cfg, Credentials{"header:x-key": "abcdef123"})
	if r.Status != NotConfirmed || r.Reason != ReasonSame || out.Load() {
		t.Errorf("%+v, signed out: %v", r, out.Load())
	}
}

func TestCheckThatAlwaysSaysTheSame(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { write(w, "<p>Shop</p>") })
	cfg := Config{Method: signin.MethodToken, StartURL: "/", Settings: signin.Settings{
		Tokens: &signin.Tokens{Items: []signin.TokenItem{{Name: "X-Key"}}}, Check: &signin.Check{URL: "http://app/", Text: "Shop"},
	}}
	if r, _ := signIn(t, app, cfg, Credentials{"header:x-key": "abcdef123"}); r.Status != NotConfirmed || r.Reason != ReasonCheck {
		t.Errorf("%+v", r)
	}
	cfg.Settings.Check.Text = "Sign out"
	if r, _ := signIn(t, app, cfg, Credentials{"header:x-key": "abcdef123"}); r.Status != Failed {
		t.Errorf("%+v", r)
	}
}

func TestRequestBodies(t *testing.T) {
	mark := func(m string) (string, bool) {
		v, ok := map[string]string{"username": `b"ob`, "password": `a&b={{username}} \`}[m]
		return v, ok
	}
	hidden := []field{{"csrf", "new&1"}, {"user", "no"}, {"extra", "x"}}
	if got := string(formBody("user={{username}}&csrf=old&password={{password}}", mark, hidden)); got !=
		"user=b%22ob&csrf=new%261&password=a%26b%3D%7B%7Busername%7D%7D+%5C&extra=x" {
		t.Error(got)
	}
	for template, want := range map[string]string{
		`{"user":"{{username}}","p":{{password}},"n":1}`:                `{"user":"b\"ob","p":"a\u0026b={{username}} \\","n":1}`,
		`{"csrf":"","user":{{username}},"x":"{{ no","p":{{password}}}`:  `{"csrf":"new\u00261","p":"a\u0026b={{username}} \\","user":"b\"ob","x":"{{ no"}`,
		`{"a\"b":"x {{username}}"}`:                                     `{"a\"b":"x b\"ob"}`,
		`{"csrf":"old","user":"{{username}}","n":12345678901234567890}`: `{"csrf":"new\u00261","n":12345678901234567890,"user":"b\"ob"}`,
	} {
		got := jsonBody(template, mark, hidden)
		if string(got) != want || !json.Valid(got) {
			t.Errorf("%s: %s", template, got)
		}
	}
}

// The example of RFC 7616, section 3.9.1.
func TestDigestAnswer(t *testing.T) {
	list := digests(`Basic realm="x, y", Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=SHA-256, nonce="a\"b", opaque="FQ" , NTLM`)
	if len(list) != 1 || list[0]["qop"] != "auth, auth-int" || list[0]["algorithm"] != "SHA-256" || list[0]["nonce"] != `a"b` || list[0]["opaque"] != "FQ" {
		t.Errorf("%q", list)
	}
	if list := digests(`Digest realm="Administración"`); len(list) != 1 || list[0]["realm"] != "Administración" {
		t.Errorf("%q", list)
	}
	a := &httpAuth{scheme: signin.SchemeDigest, user: "Mufasa", password: "Circle Of Life"}
	u, _ := url.Parse("http://www.nowhere.org/dir/index.html")
	// Without qop it does not depend on anything random (RFC 2617, 3.5).
	got, ok := a.answer([]string{`Digest realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093"`}, "GET", u)
	if !ok || !strings.Contains(got, `response="`) || !strings.Contains(got, `uri="/dir/index.html"`) {
		t.Error(got)
	}
	for _, c := range []string{`Digest realm="r", nonce="n", algorithm=FOO`, `Digest realm="r", nonce="n", qop="auth-int"`, "Digest realm=\"a\x01\", nonce=\"n\"", "Basic", ""} {
		if got, ok := a.answer([]string{c}, "GET", u); ok {
			t.Errorf("%q: %s", c, got)
		}
	}
}

func TestReadPage(t *testing.T) {
	a := &answer{header: http.Header{"Content-Type": {"text/html"}}, body: []byte(`<meta name="csrf-token" content="tok">
<style>p{}</style><script>var x = "Sign out"</script><form><input type="hidden" name="other" value="1"></form>
<form><input type="hidden" name="_token" value="a&amp;b"><input type="PASSWORD"></form><a href="/me">My <b>page</b></a><p>Hello&nbsp;you</p>`)}
	d := read(a)
	if d.csrf != "tok" || !d.form || len(d.hidden) != 1 || d.hidden[0] != (field{"_token", "a&b"}) || len(d.links) != 1 || d.links[0].text != "My page" ||
		strings.Contains(d.text, "Sign out") || !strings.Contains(d.text, "Hello you") {
		t.Errorf("%+v", d)
	}
}

func TestComplaints(t *testing.T) {
	for body, want := range map[string]string{
		`{"errors":[{"detail":"Bad user"}]}`: "Bad user",
		`{"ok":true}`:                        "",
		`<p>Hi.</p> <p>Your password is incorrect. Try again.</p>`: "Your password is incorrect.",
		`<p>Welcome back</p>`:                            "",
		`{"message":"` + strings.Repeat("x", 500) + `"}`: strings.Repeat("x", maxDetail-1) + "…",
		"{\"message\":\"a\\u0000b\\u202ec\"}":            "a b c",
	} {
		if got := (&engine{}).complaint(&answer{header: http.Header{}, body: []byte(body)}); got != want {
			t.Errorf("%s: %q", body, got)
		}
	}
}

// Hidden before it is cut: a part of a credential could not be found later.
func TestComplaintsHideBeforeCutting(t *testing.T) {
	const secret = "Summer!2026  | xyz"
	e := &engine{}
	e.hide.Add(secret)
	for _, body := range []string{
		"<p>Invalid password " + secret + " for bob</p>",
		`{"error":"Invalid password ` + strings.Repeat("x", maxDetail-28) + " " + secret + `"}`,
	} {
		got := e.complaint(&answer{header: http.Header{}, body: []byte(body)})
		if !strings.Contains(got, "Invalid") || strings.Contains(got, "Sum") || strings.Contains(got, "xyz") {
			t.Errorf("%q", got)
		}
	}
}

func checked(c signin.Check) Config {
	return Config{Method: signin.MethodToken, StartURL: "/", Settings: signin.Settings{Tokens: &signin.Tokens{Items: []signin.TokenItem{{Name: "sid", Cookie: true}}}, Check: &c}}
}

// Applications with single sign-on send to another host who has no session.
func TestVisitorIsSentToAnotherHost(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value != "good-one-1" {
			http.Redirect(w, r, "https://idp.example.com/", http.StatusFound)
			return
		}
		write(w, "<p>Hello</p>")
	})
	for _, c := range []signin.Check{{URL: "http://app/me", Text: "Hello"}, {URL: "http://app/me", Text: "Sign in", SignedOut: true}} {
		if r, _ := signIn(t, app, checked(c), Credentials{"cookie:sid": "good-one-1"}); r.Status != Passed || r.Proof.Without.Status != http.StatusFound {
			t.Errorf("%+v", r)
		}
		if r, _ := signIn(t, app, checked(c), Credentials{"cookie:sid": "bad-one-1"}); r.Reason != ReasonCredentials && r.Reason != ReasonHost {
			t.Errorf("%+v", r)
		}
	}
}

// An error page does not have the text of who is signed out either.
func TestErrorsAreNotASession(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusTooManyRequests, http.StatusNotFound} {
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := r.Cookie("sid"); err == nil && r.URL.Path == "/me" {
				w.WriteHeader(status)
				return
			}
			write(w, "sign in first")
		})
		if r, _ := signIn(t, app, checked(signin.Check{URL: "http://app/me", Text: "sign in first", SignedOut: true}), Credentials{"cookie:sid": "abcdef-1"}); r.Status == Passed {
			t.Errorf("%d: %+v", status, r)
		}
	}
}

// The words of a page do not mean that the login was refused, if it changed
// something. What did not show anything is the check.
func TestWrongCheck(t *testing.T) {
	app := http.NewServeMux()
	app.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc-123-def"})
		write(w, "<p>3 builds failed</p>")
	})
	app.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) { write(w, "<p>3 builds failed</p>") })
	cfg := form("p={{password}}")
	cfg.Settings.Check = &signin.Check{URL: "http://app/", Text: "Sing out"}
	if r, _ := signIn(t, app, cfg, Credentials{signin.KindPassword: "hunter22"}); r.Status != NotConfirmed || r.Reason != ReasonCheck {
		t.Errorf("%+v", r)
	}
}

// Anyone has a cookie with that name, and the login renews it.
func TestRenewedCookieIsTheSession(t *testing.T) {
	app := http.NewServeMux()
	n := 0
	app.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err == nil && c.Value == "signed-in-1" {
			write(w, `<a href="/logout">Sign out</a>`)
			return
		}
		if err != nil {
			n++
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "visitor-" + strconv.Itoa(n), MaxAge: 60})
			http.SetCookie(w, &http.Cookie{Name: "track", Value: "track-" + strconv.Itoa(n), MaxAge: 5})
		}
		write(w, "<p>Shop</p>")
	})
	app.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "signed-in-1", MaxAge: 1800})
		write(w, "ok")
	})
	cfg := form("p={{password}}")
	cfg.Settings.Request.OpenFirst = "http://app/"
	r, _ := signIn(t, app, cfg, Credentials{signin.KindPassword: "hunter22"})
	if r.Status != Passed || len(r.Proof.Cookies) != 1 || r.Proof.Cookies[0] != "sid" || r.Ends == nil || time.Until(*r.Ends) < 25*time.Minute {
		t.Errorf("%+v %+v", r, r.Proof)
	}
}

// What NTLM falls back to would send the password as it is.
func TestNTLMNeverSendsBasic(t *testing.T) {
	var sent atomic.Bool
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Basic") {
			sent.Store(true)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "<h1>401</h1>")
	})
	r, _ := signIn(t, app, Config{Method: signin.MethodHTTP, StartURL: "/", Settings: signin.Settings{Username: "bob", HTTP: &signin.HTTPAuth{Scheme: signin.SchemeNTLM}}},
		Credentials{signin.KindPassword: "wrong one"})
	if r.Status != Failed || r.Reason != ReasonCredentials || sent.Load() {
		t.Errorf("%+v, sent Basic: %v", r, sent.Load())
	}
}

// Cookies go and come as they are, also with quotes, which net/http changes.
func TestCookiesWithQuotes(t *testing.T) {
	const value = `{"id":"a b,c"}`
	app := http.NewServeMux()
	app.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") == `sid="quoted-1"; data=`+value {
			write(w, `<a href="/logout">Sign out</a>`)
			return
		}
		w.Header().Set("Set-Cookie", "data="+value+"; Path=/")
		write(w, "<p>Shop</p>")
	})
	cfg := checked(signin.Check{})
	cfg.Settings.Check = nil
	if r, _ := signIn(t, app, cfg, Credentials{"cookie:sid": `"quoted-1"`}); r.Status != Passed {
		t.Errorf("%+v", r)
	}
}

// The same address with a slash at the end, for example.
func TestRequestIsSentAgainWhereItSays(t *testing.T) {
	var elsewhere, attempts atomic.Int32
	app := http.NewServeMux()
	app.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login/", http.StatusTemporaryRedirect)
	})
	app.HandleFunc("POST /login/{$}", func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1); r.PostFormValue("p") == "hunter22" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc-123-def", Path: "/"})
		}
	})
	app.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("sid"); err == nil {
			write(w, `<a href="/logout">Sign out</a>`)
		}
	})
	if r, _ := signIn(t, app, form("p={{password}}"), Credentials{signin.KindPassword: "hunter22"}); r.Status != Passed || attempts.Load() != 1 {
		t.Errorf("%+v after %d attempts", r, attempts.Load())
	}
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	app = http.NewServeMux()
	app.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if r, _ := signIn(t, app, form("p={{password}}"), Credentials{signin.KindPassword: "hunter22"}); r.Status == Passed || elsewhere.Load() != 0 {
		t.Errorf("%+v, sent to another host: %d", r, elsewhere.Load())
	}
}

func TestPagesInOtherEncodings(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=ISO-8859-1")
		if _, err := r.Cookie("sid"); err == nil {
			_, _ = io.WriteString(w, "<p>Cerrar sesi\xf3n</p>")
		}
	})
	if r, _ := signIn(t, app, checked(signin.Check{URL: "http://app/", Text: "Cerrar sesión"}), Credentials{"cookie:sid": "abcdef-1"}); r.Status != Passed {
		t.Errorf("%+v", r)
	}
}

// The password was right, and the one-time code is missing.
func TestHalfASessionIsNotOne(t *testing.T) {
	for _, half := range []string{"/2fa", "/verify"} {
		app := http.NewServeMux()
		app.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "half-123-x", Path: "/"})
			http.Redirect(w, r, "/account", http.StatusSeeOther)
		})
		app.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			to := half
			if _, err := r.Cookie("sid"); err != nil {
				to = "/login"
			}
			http.Redirect(w, r, to, http.StatusFound)
		})
		app.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { write(w, `<form><input type="password"></form>`) })
		app.HandleFunc("GET "+half, func(w http.ResponseWriter, r *http.Request) {
			if _, err := r.Cookie("sid"); err != nil {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			write(w, `<form><input name="otp"></form><a href="/logout">Sign out</a>`)
		})
		if r, _ := signIn(t, app, form("p={{password}}"), Credentials{signin.KindPassword: "hunter22"}); r.Status != Failed || r.Reason != ReasonPerson {
			t.Errorf("%s: %+v", half, r)
		}
	}
}

// The same port can have HTTPS or not.
func TestCredentialsNeverLoseHTTPS(t *testing.T) {
	for _, tt := range []struct {
		from, to string
		want     bool
	}{
		{"https://a.example.com:8443/login", "https://a.example.com:8443/login/", true},
		{"https://a.example.com:8443/login", "http://a.example.com:8443/login/", false},
		{"https://a.example.com/login", "http://a.example.com:443/login/", false},
		{"http://a.example.com:8443/login", "https://a.example.com:8443/login/", true},
		{"https://a.example.com/login", "https://b.example.com/login", false},
		{"https://a.example.com/login", "https://a.example.com:444/login", false},
	} {
		from, _ := url.Parse(tt.from)
		to, _ := url.Parse(tt.to)
		if again(from, to) != tt.want {
			t.Errorf("%s to %s: %v", tt.from, tt.to, !tt.want)
		}
	}
	// What sends the login asks before it repeats it.
	var bodies atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			bodies.Add(1)
		}
		http.Redirect(w, r, "http://"+r.Host+"/login/", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	e := &engine{shared: srv.Client().Transport.(*http.Transport)}
	u, _ := url.Parse(srv.URL + "/login")
	a, err := e.deliver(t.Context(), newSession(), message{method: http.MethodPost, url: u, body: []byte("p=hunter22")})
	if err != nil || a.status != http.StatusTemporaryRedirect || bodies.Load() != 1 {
		t.Errorf("%+v, %v, sent %d times", a, err, bodies.Load())
	}
}

func TestCodeFields(t *testing.T) {
	for name, want := range map[string]bool{
		"otp": true, "user_otp": true, "userOtp": true, "otpCode": true, "OTPcode": true, "totp": true, "loginOTP": true, "mfa_token": true, "verificationCode": true,
		"lotPrice": false, "spotPrice": false, "footprint": false, "project_code": false, "ootpx": false,
	} {
		if d := read(&answer{header: http.Header{}, body: []byte(`<input name="` + name + `">`)}); d.code != want {
			t.Errorf("%s: %v", name, d.code)
		}
	}
}

func TestUTF8WithoutACharset(t *testing.T) {
	page := []byte("<p>" + strings.Repeat("a", 2000) + " contraseña inválida</p>")
	if got := inUTF8("text/html", page); !bytes.Equal(got, page) {
		t.Errorf("changed to %q", got[2000:])
	}
}

func TestSelectors(t *testing.T) {
	for in, want := range map[string]string{`login&user<1>`: `[name="login&user<1>"]`, `a"b\c`: `[name="a\"b\\c"]`, "a\nb": `[name="a\a b"]`} {
		if _, got := strategy("name", in); got != want {
			t.Errorf("%q: %s", in, got)
		}
	}
}

func TestAt(t *testing.T) {
	body := []byte(`{"data":{"tokens":[{"access-token":"abc"}],"n":12345678901234567890},"e":""}`)
	for path, want := range map[string]string{"$.data.tokens[0]['access-token']": "abc", "$.data.n": "12345678901234567890", "$.e": "", "$.data": "", "$.data.tokens[4]": "", "$.x.y": ""} {
		if got, ok := at(body, path); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v", path, got, ok)
		}
	}
}

func TestCodeIsNeverUsedTwice(t *testing.T) {
	totp := &signin.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}
	now := totp.Counter(time.Now())
	e := &engine{cfg: Config{Settings: signin.Settings{TOTP: totp}}, creds: Credentials{signin.KindTOTPSeed: "JBSWY3DPEHPK3PXP"}, emit: func(Line) error { return nil }, used: now + 1}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if c, err := e.code(ctx); err == nil {
		t.Errorf("gave %q, which is of a period that was used", c)
	}
	// The clock of the computer went back an hour.
	e.used = now + 120
	if time.Until(totp.Ends(totp.Counter(time.Now()))) > 4*time.Second {
		if c, err := e.code(t.Context()); err != nil || len(c) != 6 || e.used > now+1 {
			t.Errorf("%q, %v", c, err)
		}
	}
}

// The worker hides them too, in what the job did not write.
func TestHidesWhatAScriptTypes(t *testing.T) {
	script := `{"zestVersion":"0.8","title":"t","type":"StandAlone","parameters":{"tokenStart":"{{","tokenEnd":"}}","tokens":{"other":"Other-Secret-2"},"elementType":"ZestVariables"},
		"statements":[{"value":"{{username}}Literal-Secret-1","windowHandle":"w1","type":"id","element":"a","elementType":"ZestClientElementSendKeys"}],"elementType":"ZestScript"}`
	var h signin.Hider
	Credentials{signin.KindScript: script}.HideIn(&h)
	if got := h.Hide("/a/Literal-Secret-1/Other-Secret-2"); got != "/a/[hidden]/[hidden]" {
		t.Errorf("= %q", got)
	}
}

func TestStepsAndTokens(t *testing.T) {
	h := header{hosts: []scope.Host{{Name: "a.example.com", Port: 443}}, secure: true}
	for raw, want := range map[string]bool{"https://a.example.com/x": true, "https://b.example.com/": false, "http://a.example.com:443/": false} {
		u, _ := url.Parse(raw)
		if h.goes(u) != want {
			t.Errorf("%s: %v", raw, !want)
		}
	}
	if b, err := Handover(map[signin.Kind]signin.Secret{signin.KindPassword: "p", signin.KindCertificate: "key"}); err != nil || string(b) != `{"password":"p"}` {
		t.Errorf("%s, %v", b, err)
	}
}

// The end of a cookie that is not of the session is not that of the session.
func TestWhenTheSessionEnds(t *testing.T) {
	now := time.Now()
	soon, later := now.Add(time.Hour), now.AddDate(1, 0, 0)
	for name, c := range map[string]struct {
		cookies map[string]time.Time // zero: it does not say when
		headers []string
		token   time.Time
		want    time.Time
	}{
		"the session's":                     {cookies: map[string]time.Time{"token": soon, "language": later}, want: soon},
		"not the first to end":              {cookies: map[string]time.Time{"sid": later, "language": soon}, want: later},
		"the session does not say":          {cookies: map[string]time.Time{"token": {}, "language": later}},
		"a header is the session":           {cookies: map[string]time.Time{"language": later}, headers: []string{"Authorization"}},
		"the token of the header says":      {cookies: map[string]time.Time{"language": soon}, headers: []string{"Authorization"}, token: later, want: later},
		"a cookie against CSRF":             {cookies: map[string]time.Time{"sid": {}, "csrf_token": later}},
		"no name says it":                   {cookies: map[string]time.Time{"abc": soon, "def": later}, want: soon},
		"nor with a header against CSRF":    {cookies: map[string]time.Time{"abc": soon}, headers: []string{"X-CSRF-Token"}, want: soon},
		"the first of those of the session": {cookies: map[string]time.Time{"sid": soon, "remember_me": later}, want: soon},
	} {
		s, p := newSession(), &Proof{Headers: c.headers}
		s.ends = c.token
		for cookie, end := range c.cookies {
			p.Cookies = append(p.Cookies, cookie)
			if !end.IsZero() {
				s.jar.ends[cookie] = end
			}
		}
		if got := (&engine{}).ends(&outcome{session: s}, p); !got.Equal(c.want.UTC().Truncate(time.Second)) {
			t.Errorf("%s: ends at %v, want %v", name, got, c.want)
		}
	}
}
