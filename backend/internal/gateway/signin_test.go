package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

func TestSignInHosts(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	w.serve(t, "1.1.1.2:80", false, hello)
	w.serve(t, "1.1.1.2:443", true, hello)
	w.serve(t, "10.0.0.5:80", false, hello)
	s := w.scans(t)
	app, login, secure, private := host("app.example.com", 80), host("other.example.com", 80), host("other.example.com", 443), host("private.example.com", 80)
	rules := scope.Scope{Hosts: []scope.Host{app}, Allowed: []string{"/app"}, SignIn: []scope.Host{login, secure, private}}

	for _, mode := range []Mode{Passive, Full} {
		c := start(t, s, Scan{Mode: mode, Scope: rules, AcceptInvalidCertificates: true})
		for _, x := range []struct {
			method, url string
			header      []string
			status      int
			why         Reason
		}{
			// Any path and method, as they are only for signing in.
			{"POST", "http://other.example.com/login", nil, 200, ""},
			{"POST", "https://other.example.com/token", nil, 200, ""},
			{"GET", "http://other.example.com/a/..%2fb;c", []string{"X-Original-Url", "/x"}, 200, ""},
			// The rules of the others are the same.
			{"GET", "http://app.example.com/login", nil, 403, ReasonPath},
			{"GET", "http://other.example.com:8080/", nil, 403, ReasonHost},
			// So are those about addresses.
			{"GET", "http://private.example.com/", nil, 403, ReasonAddressNotApproved},
		} {
			if status, why := c.send(x.method, x.url, x.header...); status != x.status || why != x.why {
				t.Errorf("%s: %s %s = %d %q, want %d %q", mode, x.method, x.url, status, why, x.status, x.why)
			}
		}
		st := c.finish()
		if !slices.Equal(st.Answered, []scope.Host{login, secure}) || st.problems() != "private.example.com:80 address_not_approved[10.0.0.5]" {
			t.Errorf("%s: answered = %v, problems = %s", mode, st.Answered, st.problems())
		}
		if len(st.Needed) != 0 {
			t.Errorf("%s: needed = %v", mode, st.Needed)
		}
	}
	// An approval works for them too.
	c := start(t, s, Scan{Scope: rules, Approved: []Approval{{private, netip.MustParseAddr("10.0.0.5")}}})
	if status, _ := c.send("GET", "http://private.example.com/"); status != 200 {
		t.Errorf("approved = %d", status)
	}
}

// A scan that does not get the sign-in hosts, as a black box one, does not
// reach them.
func TestSignInHostsLeftOut(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.2:80", false, hello)
	c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	if status, why := c.send("GET", "http://other.example.com/"); status != 403 || why != ReasonHost {
		t.Errorf("= %d %q", status, why)
	}
}

func TestSignInLimit(t *testing.T) {
	var wd window
	now := time.Now()
	for i := range signInRequests {
		if !wd.allow(now.Add(time.Duration(i) * time.Second / 2)) {
			t.Fatalf("request %d was not let through", i)
		}
	}
	for at, want := range map[time.Duration]bool{signInWindow - 1: false, signInWindow: true} {
		again := wd.sent
		if got := (&window{sent: again}).allow(now.Add(at)); got != want {
			t.Errorf("after %v = %v", at, got)
		}
	}

	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	w.serve(t, "1.1.1.2:80", false, hello)
	s := w.scans(t)
	c := start(t, s, Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}, SignIn: []scope.Host{host("other.example.com", 80)}}})
	limit := &s.open[c.id].proxy.signIn
	for range signInRequests - 1 {
		limit.allow(time.Now())
	}
	for _, want := range []int{200, 403, 403} {
		if status, _ := c.send("POST", "http://other.example.com/login?user=x"); status != want {
			t.Errorf("= %d, want %d", status, want)
		}
	}
	// The target itself has no such limit.
	if status, _ := c.send("GET", "http://app.example.com/"); status != 200 {
		t.Errorf("the target = %d", status)
	}
	same(t, "blocked", c.finish().lines(), []string{"POST http://other.example.com/login sign_in_limit 2"})
}

func TestLoginTestRecordsWhatItNeeds(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	w.serve(t, "1.1.1.2:80", false, hello)
	s := w.scans(t)
	c := start(t, s, Scan{Mode: LoginTest, Scope: scope.Scope{
		Hosts: []scope.Host{host("app.example.com", 80)}, Excluded: []string{"/admin"}, SignIn: []scope.Host{host("other.example.com", 80)},
	}})
	for _, x := range [][2]string{
		{"GET", "http://app.example.com/login"}, {"POST", "http://app.example.com/login?token=secret"}, {"POST", "http://app.example.com/login?token=other"},
		{"POST", "http://app.example.com/admin"}, {"PUT", "http://other.example.com/session"}, {"OPTIONS", "http://other.example.com/session"},
	} {
		c.send(x[0], x[1])
	}
	if st, err := s.State(c.id); err != nil || st.Needed != nil {
		t.Errorf("before closing: %v, %v", st.Needed, err)
	}
	want := []Request{{"POST", "http://app.example.com/login"}, {"PUT", "http://other.example.com/session"}}
	if st := c.finish(); !slices.Equal(st.Needed, want) {
		t.Errorf("needed = %v, want %v", st.Needed, want)
	}
	r := newRecord(nil, "")
	for i := range maxNeeded + 1 {
		r.need("POST", *httptest.NewRequestWithContext(t.Context(), "POST", fmt.Sprintf("http://a.example/%d", i), nil).URL)
	}
	if n := len(r.state(nil, true).Needed); n != maxNeeded {
		t.Errorf("%d recorded", n)
	}
}

// Some applications write the session in the path.
func TestNeededRequestsHideTheSession(t *testing.T) {
	r := newRecord(nil, "")
	need := func(address string) {
		t.Helper()
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		r.need("POST", *u)
	}
	need("https://a.example/login;jsessionid=0A1B2C3D4E5F/next;v=1?x=1")
	need("https://a.example/sessions/tok%2Fen-123456/confirm")
	need("https://a.example/bearer-77665544")
	need("https://a.example/accepted")
	need("https://a.example/" + strings.Repeat("a", 2000) + "/" + strings.Repeat("s", 100))
	// It is known only later.
	r.carries(http.Header{"Cookie": {"a=accepted; b=x"}, "Authorization": {"Bearer bearer-77665544"}}, []*http.Cookie{{Name: "s", Value: "tok/en-123456"}})
	want := []Request{
		{"POST", "https://a.example/login/next"}, {"POST", "https://a.example/sessions/[hidden]/confirm"}, {"POST", "https://a.example/[hidden]"},
		{"POST", "https://a.example/accepted"}, {"POST", "https://a.example/" + strings.Repeat("a", 2000) + "/"},
	}
	if got := r.state(nil, true).Needed; !slices.Equal(got, want) {
		t.Errorf("needed = %v, want %v", got, want)
	}
	for i := range maxValues + 1 {
		r.carries(nil, []*http.Cookie{{Name: "s", Value: fmt.Sprintf("value-%06d", i)}})
	}
	if got := r.state(nil, true).Needed; !slices.Equal(got, []Request{{"POST", "https://a.example/[hidden]"}}) {
		t.Errorf("with too many values: %v", got)
	}
}

// A passive scan of a test user can send what the login test recorded, and
// nothing else that could change data.
func TestNeededRequestsInAPassiveScan(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	s := w.scans(t)
	app := host("app.example.com", 80)
	scan := Scan{Mode: Passive, Scope: scope.Scope{Hosts: []scope.Host{app}, Excluded: []string{"/admin"}}, Needed: []Request{
		{"POST", "http://app.example.com/login"}, {"PUT", "http://app.example.com/flows/12/[hidden]/next"}, {"POST", "http://app.example.com/admin/login"},
		{"POST", "http://app.example.com/auth/flow_[hidden]-x/send"}, {"POST", "http://app.example.com/[hidden]"},
	}}
	c := start(t, s, scan)
	for _, x := range []struct {
		method, url string
		header      []string
		why         Reason
	}{
		{"POST", "http://app.example.com/login?next=/", nil, ""},
		{"PUT", "http://app.example.com/flows/99/any-session/next", nil, ""},
		{"POST", "http://app.example.com/flows/99/any-session/next", nil, ReasonMethod},
		{"PUT", "http://app.example.com/flows/99/any/other/next", nil, ReasonMethod},
		{"PUT", "http://app.example.com/flows/mine/any-session/next", nil, ReasonMethod},
		// The tool wrote the mark so that it is blocked.
		{"PUT", "http://app.example.com/flows/12/%5Bhidden%5D/next", nil, ReasonMethod},
		{"POST", "http://app.example.com/auth/flow_9f3c-x/send", nil, ""},
		{"POST", "http://app.example.com/auth/flow_9f3c-y/send", nil, ReasonMethod},
		{"POST", "http://app.example.com/auth/other_9f3c-x/send", nil, ReasonMethod},
		{"POST", "http://app.example.com/delete", nil, ReasonMethod},
		{"DELETE", "http://app.example.com/login", nil, ReasonMethod},
		{"POST", "http://app.example.com/login/users", nil, ReasonMethod},
		{"POST", "http://app.example.com/login", []string{"X-HTTP-Method-Override", "DELETE"}, ReasonMethod},
		{"POST", "http://app.example.com/login?_method=DELETE", nil, ReasonMethod},
		// The scope still counts.
		{"POST", "http://app.example.com/admin/login", nil, ReasonPath},
	} {
		if _, why := c.send(x.method, x.url, x.header...); why != x.why {
			t.Errorf("%s %s %v = %q, want %q", x.method, x.url, x.header, why, x.why)
		}
	}
	// Without rules about paths, some applications write the session there.
	open := scan
	open.Scope.Excluded = nil
	if _, why := start(t, s, open).send("POST", "http://app.example.com/login;jsessionid=0A1B"); why != "" {
		t.Errorf("with the session in the path = %q", why)
	}
	// What the tool hid can be read in the record.
	c.send("GET", "http://app.example.com/admin/%5Bhidden%5D/x")
	if lines := c.finish().lines(); !slices.Contains(lines, "GET http://app.example.com/admin/[hidden]/x path_not_allowed 1") {
		t.Errorf("blocked = %q", lines)
	}
	many := make([]Request, maxNeeded+1)
	for name, change := range map[string]func(*Scan){
		"full":     func(s *Scan) { s.Mode = Full },
		"too many": func(s *Scan) { s.Needed = many },
	} {
		bad := scan
		change(&bad)
		if bad.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// issue returns a certificate with its key, in PEM, and one that signs others
// if there is no parent.
func issue(t *testing.T, name string, parent *tls.Certificate) (*tls.Certificate, Secret) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, IsCA: parent == nil, BasicConstraintsValid: true,
	}
	issuer, signer := tmpl, any(key)
	if parent != nil {
		issuer, signer = parent.Leaf, parent.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	text := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})...)
	pair, err := (&ClientCertificate{PEM: text}).pair()
	if err != nil {
		t.Fatal(err)
	}
	return pair, text
}

func TestClientCertificate(t *testing.T) {
	ca, _ := issue(t, "CA", nil)
	_, good := issue(t, "tester", ca)
	otherCA, _ := issue(t, "another CA", nil)
	_, bad := issue(t, "stranger", otherCA)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	who := func(rw http.ResponseWriter, r *http.Request) {
		name := "nobody"
		if len(r.TLS.PeerCertificates) > 0 {
			name = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		_, _ = io.WriteString(rw, name)
	}
	app, other := host("app.example.com", 443), host("other.example.com", 443)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		w := newWorld()
		for address, auth := range map[string]tls.ClientAuthType{"1.1.1.1:443": tls.RequireAndVerifyClientCert, "1.1.1.2:443": tls.RequestClientCert} {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(who))
			srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
			srv.TLS = &tls.Config{ClientAuth: auth, ClientCAs: roots, MinVersion: version, MaxVersion: version} //nolint:gosec // G402: both versions
			srv.StartTLS()
			t.Cleanup(srv.Close)
			w.hosts[address] = srv.Listener
		}
		s := w.scans(t)
		for _, x := range []struct {
			name    string
			cert    *ClientCertificate
			own     bool
			app     string
			problem bool
		}{
			{"for the target", &ClientCertificate{Hosts: []scope.Host{app}, PEM: bytes.Clone(good)}, false, "tester", false},
			{"with its own connections", &ClientCertificate{Hosts: []scope.Host{app}, PEM: bytes.Clone(good)}, true, "tester", false},
			{"of another issuer", &ClientCertificate{Hosts: []scope.Host{app}, PEM: bytes.Clone(bad)}, false, "", true},
			{"none", nil, false, "", true},
		} {
			c := start(t, s, Scan{
				Scope: scope.Scope{Hosts: []scope.Host{app}, SignIn: []scope.Host{other}}, AcceptInvalidCertificates: true,
				ClientCertificate: x.cert, OwnConnections: x.own,
			})
			for range 2 {
				status, why, body := c.read("https://app.example.com/")
				if x.problem != (why == ReasonClientCertificate) || (status == 200) == x.problem || !x.problem && body != x.app {
					t.Errorf("TLS %x, %s: %d %q %q", version, x.name, status, why, body)
				}
			}
			// It asks for one, and this scan has none for it.
			if _, _, body := c.read("https://other.example.com/"); body != "nobody" {
				t.Errorf("TLS %x, %s: the other host saw %q", version, x.name, body)
			}
			st := c.finish()
			if got := len(st.Problems) == 1 && st.Problems[0].Host == app && st.Problems[0].Alert != ""; got != x.problem {
				t.Errorf("TLS %x, %s: problems = %+v", version, x.name, st.Problems)
			}
		}
	}
}

// The tool can ask for a request without the certificate, to compare. The
// header that says so is not for the target.
func TestWithoutCertificate(t *testing.T) {
	_, cert := issue(t, "tester", nil)
	app := host("app.example.com", 443)
	w := newWorld()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(rw, "%d %q", len(r.TLS.PeerCertificates), r.Header.Values(Header))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	w.hosts["1.1.1.1:443"] = srv.Listener
	for _, own := range []bool{false, true} {
		c := start(t, w.scans(t), Scan{
			Scope: scope.Scope{Hosts: []scope.Host{app}}, AcceptInvalidCertificates: true, OwnConnections: own,
			ClientCertificate: &ClientCertificate{Hosts: []scope.Host{app}, PEM: bytes.Clone(cert)},
		})
		for _, x := range []struct{ header, want string }{{"", "1 []"}, {WithoutCertificate, "0 []"}, {"other", "1 []"}, {WithoutCertificate, "0 []"}} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if x.header != "" {
				req.Header.Set(Header, x.header)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != x.want {
				t.Errorf("own %v, %q: the target saw %s", own, x.header, body)
			}
		}
	}
}

// read is send for a GET, with the body.
func (c *tool) read(target string) (int, Reason, string) {
	c.t.Helper()
	req, err := http.NewRequestWithContext(c.t.Context(), http.MethodGet, target, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", ""
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, Reason(resp.Header.Get(Header)), string(b)
}

// With OwnConnections, what a connection of the tool signs in is only its own,
// and lasts as long as it does.
func TestOwnConnections(t *testing.T) {
	for _, secure := range []bool{false, true} {
		for _, own := range []bool{true, false} {
			w := newWorld()
			address, target := "1.1.1.1:80", "http://app.example.com/"
			h := host("app.example.com", 80)
			if secure {
				address, target, h = "1.1.1.1:443", "https://app.example.com/", host("app.example.com", 443)
			}
			// It answers with the connection that it sees.
			w.serve(t, address, secure, func(rw http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(rw, r.RemoteAddr) })
			s := w.scans(t)
			scan := Scan{Scope: scope.Scope{Hosts: []scope.Host{h}}, AcceptInvalidCertificates: true, OwnConnections: own}
			a := start(t, s, scan)
			// Another connection of the same scan.
			tr := a.Transport.(*http.Transport).Clone()
			t.Cleanup(tr.CloseIdleConnections)
			b := &tool{Client: &http.Client{Transport: tr, Timeout: 10 * time.Second}, t: t, scans: s, id: a.id, socket: a.socket}
			var seen [2][]string
			for range 3 {
				for i, c := range []*tool{a, b} {
					_, _, from := c.read(target)
					if from == "" {
						t.Fatal("no answer")
					}
					seen[i] = append(seen[i], from)
				}
			}
			for _, list := range seen {
				if len(slices.Compact(slices.Clone(list))) != 1 {
					t.Errorf("https %v, own %v: one connection of the tool used %v", secure, own, list)
				}
			}
			if apart := seen[0][0] != seen[1][0]; apart != own {
				t.Errorf("https %v, own %v: %v", secure, own, seen)
			}
			// The target's ends with the tool's.
			if own {
				a.CloseIdleConnections()
				waitFor(t, "another connection", func() bool { _, _, from := a.read(target); a.CloseIdleConnections(); return from != seen[0][0] })
			}
		}
	}
}

// When the target ends a connection that signed in, the tool's ends too: a new
// one in its place would not be signed in, and the tool would not know.
func TestOwnConnectionsEndTogether(t *testing.T) {
	for _, secure := range []bool{false, true} {
		w := newWorld()
		address, target, h := "1.1.1.1:80", "http://app.example.com", host("app.example.com", 80)
		if secure {
			address, target, h = "1.1.1.1:443", "https://app.example.com", host("app.example.com", 443)
		}
		srv := w.serve(t, address, secure, func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/last" {
				rw.Header().Set("Connection", "close")
			}
			_, _ = io.WriteString(rw, r.RemoteAddr)
		})
		c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: []scope.Host{h}}, AcceptInvalidCertificates: true, OwnConnections: true})
		var dials atomic.Int64
		tr := c.Transport.(*http.Transport)
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			return dial(ctx, network, address)
		}
		get := func(path string, want int64) {
			t.Helper()
			if status, why, body := c.read(target + path); status != 200 || body == "" {
				t.Errorf("https %v, %s = %d %q", secure, path, status, why)
			}
			if got := dials.Load(); got != want {
				t.Errorf("https %v, %s: %d connections of the tool, want %d", secure, path, got, want)
			}
		}
		get("/", 1)
		get("/", 1)
		// The target says that it closes it.
		get("/last", 1)
		get("/", 2)
		// It closes it without saying so, and another request is on its way.
		srv.CloseClientConnections()
		get("/", 3)
	}
}

func TestSignInLimitCountsRetries(t *testing.T) {
	w := newWorld()
	// Each connection answers once and is closed when it gets another request.
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	w.hosts["1.1.1.2:80"] = l
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				b := make([]byte, 4096)
				if _, err := conn.Read(b); err == nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					_, _ = conn.Read(b)
				}
			}()
		}
	}()
	s := w.scans(t)
	c := start(t, s, Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}, SignIn: []scope.Host{host("other.example.com", 80)}}})
	limit := &s.open[c.id].proxy.signIn
	for range signInRequests - 2 {
		limit.allow(time.Now())
	}
	// The second uses the last of the limit, and its retry goes over it.
	for _, want := range []Reason{"", ReasonSignInLimit} {
		if _, why := c.send("GET", "http://other.example.com/"); why != want {
			t.Errorf("= %q, want %q", why, want)
		}
	}
	if st := c.finish(); st.BlockedTotal != 1 {
		t.Errorf("blocked = %v", st.lines())
	}
}

func TestHandover(t *testing.T) {
	s := newWorld().scans(t)
	c, id := control(t, s), uuid.New()
	_, key := issue(t, "tester", nil)
	const password = "p4ss\"word\x00ñ"
	scan := valid()
	scan.Handover = Secret(password)
	scan.ClientCertificate = &ClientCertificate{Hosts: scan.Scope.Hosts, PEM: key}
	if _, err := c.Open(t.Context(), id, scan); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, id.String())
	if info, err := os.Stat(filepath.Join(dir, HandoverSocket)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("socket: %v, %v", info, err)
	}
	if got := s.open[id].proxy.scan; got.Handover != nil {
		t.Error("the gateway keeps what it handed over")
	}
	got, err := ReadHandover(t.Context(), dir)
	if err != nil || string(got) != password {
		t.Fatalf("handover = %d bytes, %v", len(got), err)
	}
	if _, err := ReadHandover(t.Context(), dir); err == nil {
		t.Error("it can be read twice")
	}
	if _, err := os.Stat(filepath.Join(dir, HandoverSocket)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket is still there: %v", err)
	}

	// Nobody read it: it goes with the scan.
	id = uuid.New()
	if _, err := c.Open(t.Context(), id, scan); err != nil {
		t.Fatal(err)
	}
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", filepath.Join(s.dir, id.String(), ScanSocket))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if _, err := c.Close(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHandover(t.Context(), filepath.Join(s.dir, id.String())); err == nil {
		t.Error("it can be read after closing")
	}

	// A large one, as with a recorded script.
	id, scan.Handover = uuid.New(), bytes.Repeat([]byte("x"), MaxHandover)
	if _, err := c.Open(t.Context(), id, scan); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadHandover(t.Context(), filepath.Join(s.dir, id.String())); err != nil || len(got) != MaxHandover {
		t.Errorf("large handover = %d bytes, %v", len(got), err)
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	scan := valid()
	scan.Handover, scan.ClientCertificate = Secret("p4ssword"), &ClientCertificate{PEM: Secret("p4ssword")}
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	log.Info("x", "scan", scan, "handover", scan.Handover, "certificate", *scan.ClientCertificate)
	_, _ = fmt.Fprintf(&out, "%v %+v %#v %s %x %q", scan, scan, scan, scan.Handover, scan.Handover, scan.Handover)
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "scan", scan, "in", map[string]any{"a": []Scan{scan}}, "handover", scan.Handover)
	raw, _ := json.Marshal([]Secret{scan.Handover})
	_, _ = out.Write(raw)
	for _, secret := range []string{"p4ssword", fmt.Sprintf("%x", "p4ssword"), "112 52 115 115", base64.StdEncoding.EncodeToString([]byte("p4ssword"))} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("%q is printed: %s", secret, out.String())
		}
	}
	scan.Scope.Hosts = nil
	bad := valid()
	bad.ClientCertificate = &ClientCertificate{Hosts: bad.Scope.Hosts, PEM: Secret("p4ssword")}
	if _, err := newWorld().scans(t).Open(t.Context(), uuid.New(), bad); !errors.Is(err, ErrInvalidScan) || strings.Contains(fmt.Sprint(err), "p4ssword") {
		t.Errorf("a certificate that cannot be read: %v", err)
	}
}

func TestOpenInvalidSignIn(t *testing.T) {
	s := newWorld().scans(t)
	_, key := issue(t, "tester", nil)
	login := host("login.example.com", 443)
	for name, change := range map[string]func(*Scan){
		"both an allowed and a sign-in host": func(s *Scan) { s.Scope.SignIn = s.Scope.Hosts },
		"sign-in host in capitals":           func(s *Scan) { s.Scope.SignIn = []scope.Host{host("LOGIN.example.com", 443)} },
		"too many sign-in hosts": func(s *Scan) {
			for i := range scope.MaxSignInHosts + 1 {
				s.Scope.SignIn = append(s.Scope.SignIn, host("login.example.com", 1000+i))
			}
		},
		"certificate for another host": func(s *Scan) { s.ClientCertificate = &ClientCertificate{Hosts: []scope.Host{login}, PEM: key} },
		"large handover":               func(s *Scan) { s.Handover = make(Secret, MaxHandover+1) },
	} {
		scan := valid()
		change(&scan)
		if _, err := s.Open(t.Context(), uuid.New(), scan); !errors.Is(err, ErrInvalidScan) {
			t.Errorf("%s: %v", name, err)
		}
	}
	scan := valid()
	scan.Scope.SignIn, scan.ClientCertificate = []scope.Host{login}, &ClientCertificate{Hosts: []scope.Host{login}, PEM: key}
	if _, err := s.Open(t.Context(), uuid.New(), scan); err != nil {
		t.Errorf("certificate for a sign-in host: %v", err)
	}
}
