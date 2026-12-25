package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// world is a network that only exists in a test: names, the local servers
// behind their addresses, and what is whisker's own.
type world struct {
	mu    sync.Mutex
	names map[string][]string
	hosts map[string]net.Listener
	dials []string
	own   Own
	err   error
}

func newWorld() *world {
	return &world{
		names: map[string][]string{
			"app.example.com": {"1.1.1.1"}, "other.example.com": {"1.1.1.2"}, "private.example.com": {"10.0.0.5"},
			computerName: {"172.17.0.1"},
		},
		hosts: map[string]net.Listener{},
		own:   Own{Networks: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")}, Ports: []uint16{8090}},
	}
}

func (w *world) set(name string, addrs ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.names[name] = addrs
}

func (w *world) network() Network {
	return Network{
		Lookup: func(_ context.Context, family, name string) ([]netip.Addr, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			var out []netip.Addr
			for _, s := range w.names[strings.TrimSuffix(name, ".")] {
				if a := netip.MustParseAddr(s); a.Is4() == (family == "ip4") {
					out = append(out, a)
				}
			}
			if len(out) == 0 {
				return nil, &net.DNSError{IsNotFound: true}
			}
			return out, nil
		},
		Own: func() (Own, error) { return w.own, w.err },
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			w.mu.Lock()
			w.dials = append(w.dials, address)
			l := w.hosts[address]
			w.mu.Unlock()
			if l == nil {
				return nil, errors.New("connection refused")
			}
			return (&net.Dialer{}).DialContext(ctx, network, l.Addr().String())
		},
	}
}

func (w *world) dialled() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.dials)
}

// serve puts a server behind an address.
func (w *world) serve(t *testing.T, address string, secure bool, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	if secure {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hosts[address] = srv.Listener
	return srv
}

func tempDir(t *testing.T) string {
	t.Helper()
	// Shorter than t.TempDir: the path of a socket has at most 107 bytes.
	dir, err := os.MkdirTemp("", "gw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func (w *world) scans(t *testing.T) *Scans {
	t.Helper()
	s, err := NewScans(tempDir(t), w.network(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s.Run(ctx)
	})
	return s
}

// tool is the scanner of a scan: all it has is the socket.
type tool struct {
	*http.Client
	t      *testing.T
	scans  *Scans
	id     uuid.UUID
	socket string
}

func start(t *testing.T, s *Scans, scan Scan) *tool {
	t.Helper()
	if scan.RequestsPerSecond == 0 {
		scan.RequestsPerSecond = MaxRequestsPerSecond
	}
	if scan.Mode == "" {
		scan.Mode = Full
	}
	id := uuid.New()
	pem, err := s.Open(t.Context(), id, scan)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("no certificate")
	}
	socket := filepath.Join(s.dir, id.String(), ScanSocket)
	tr := &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"}),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &tool{Client: &http.Client{Transport: tr, Timeout: 10 * time.Second}, t: t, scans: s, id: id, socket: socket}
}

// send returns the status and the reason that the gateway gives, if it is
// the gateway who answers. A CONNECT refused is an error for the client.
func (c *tool) send(method, target string, header ...string) (int, Reason) {
	c.t.Helper()
	req, err := http.NewRequestWithContext(c.t.Context(), method, target, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		req.Header[header[i]] = []string{header[i+1]}
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, ""
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, Reason(resp.Header.Get(Header))
}

type response struct {
	status int
	header http.Header
	body   string
}

// raw writes bytes to the socket and returns the first response.
func (c *tool) raw(text string) response {
	c.t.Helper()
	conn, err := (&net.Dialer{}).DialContext(c.t.Context(), "unix", c.socket)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, text); err != nil {
		c.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		c.t.Fatalf("%q: %v", text, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return response{resp.StatusCode, resp.Header, string(body)}
}

func (c *tool) finish() State {
	c.t.Helper()
	st, err := c.scans.Close(c.id)
	if err != nil {
		c.t.Fatal(err)
	}
	return st
}

func (s State) lines() []string {
	var out []string
	for _, b := range s.Blocked {
		out = append(out, fmt.Sprintf("%s %s %s %d", b.Method, b.URL, b.Reason, b.Count))
	}
	return out
}

func (s State) problems() string {
	var out []string
	for _, p := range s.Problems {
		out = append(out, fmt.Sprint(p.Name, ":", p.Port, " ", p.Reason, p.Addresses))
	}
	return strings.Join(out, ", ")
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n  %s\nwant:\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func host(name string, port int) scope.Host { return scope.Host{Name: name, Port: port} }

func hello(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, "hello ", r.Host) }

func TestProxyScope(t *testing.T) {
	w := newWorld()
	var reached atomic.Int64
	app := func(rw http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		if r.URL.Path == "/app/out" {
			http.Redirect(rw, r, "http://other.example.com/", http.StatusFound)
			return
		}
		hello(rw, r)
	}
	w.serve(t, "1.1.1.1:80", false, app)
	w.serve(t, "1.1.1.1:8080", false, app)
	w.serve(t, "1.1.1.2:80", false, app)
	c := start(t, w.scans(t), Scan{Mode: Passive, Scope: scope.Scope{
		Hosts: []scope.Host{host("app.example.com", 80)}, Allowed: []string{"/app"}, Excluded: []string{"/app/logout"},
	}})
	for _, x := range []struct {
		method, url string
		header      []string
		status      int
		why         Reason
	}{
		{"GET", "http://app.example.com/app?q=1", nil, 200, ""},
		{"HEAD", "http://APP.example.com.:80/app/x", nil, 200, ""},
		{"OPTIONS", "http://app.example.com/app/", nil, 200, ""},
		{"GET", "http://other.example.com/app?token=secret", nil, 403, ReasonHost},
		{"GET", "http://1.1.1.1/app", nil, 403, ReasonHost},
		{"GET", "http://app.example.com:8080/app", nil, 403, ReasonHost},
		{"GET", "http://app.example.com/admin?token=secret", nil, 403, ReasonPath},
		{"GET", "http://app.example.com/admin?token=other", nil, 403, ReasonPath},
		{"GET", "http://app.example.com/app/%2e%2e/admin", nil, 403, ReasonPath},
		{"GET", "http://app.example.com/app/%6cogout", nil, 403, ReasonPath},
		{"GET", "http://app.example.com/app/..%2fadmin", nil, 403, ReasonPathAmbiguous},
		{"POST", "http://app.example.com/app", nil, 403, ReasonMethod},
		{"GET", "http://app.example.com/app", []string{"X-HTTP-Method-Override", "DELETE"}, 403, ReasonMethod},
		{"GET", "http://app.example.com/app", []string{"x_method_override", "DELETE"}, 403, ReasonMethod},
		{"GET", "http://app.example.com/app?_method=DELETE", nil, 403, ReasonMethod},
		{"GET", "http://app.example.com/app", []string{"Connection", "Upgrade", "Upgrade", "WebSocket"}, 403, ReasonProtocol},
		// The client follows the redirect, and that is another request.
		{"GET", "http://app.example.com/app/out", nil, 403, ReasonHost},
	} {
		if status, why := c.send(x.method, x.url, x.header...); status != x.status || why != x.why {
			t.Errorf("%s %s %v = %d %q, want %d %q", x.method, x.url, x.header, status, why, x.status, x.why)
		}
	}
	if _, why := c.send("CONNECT", "https://app.example.com/"); why != "" {
		t.Errorf("CONNECT: %q", why)
	}
	st := c.finish()
	if reached.Load() != 4 || st.Sent != 4 {
		t.Errorf("%d requests reached a server and %d are recorded, want 4", reached.Load(), st.Sent)
	}
	same(t, "blocked", st.lines()[:12], []string{
		"GET http://other.example.com/app host_not_allowed 1",
		"GET http://1.1.1.1/app host_not_allowed 1",
		"GET http://app.example.com:8080/app host_not_allowed 1",
		"GET http://app.example.com/admin path_not_allowed 2",
		"GET http://app.example.com/app/%2e%2e/admin path_not_allowed 1",
		"GET http://app.example.com/app/%6cogout path_not_allowed 1",
		"GET http://app.example.com/app/..%2fadmin path_ambiguous 1",
		"POST http://app.example.com/app method_not_allowed 1",
		"GET http://app.example.com/app method_not_allowed 3",
		"GET http://app.example.com/app protocol_not_allowed 1",
		"GET http://other.example.com/ host_not_allowed 1",
		"CONNECT https://app.example.com host_not_allowed 1",
	})
	if len(st.Problems) != 0 || !slices.Equal(st.Answered, []scope.Host{host("app.example.com", 80)}) {
		t.Errorf("problems = %v, answered = %v", st.Problems, st.Answered)
	}
}

func TestProxyHTTPS(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:443", true, hello)
	s := w.scans(t)
	hosts := scope.Scope{Hosts: []scope.Host{host("app.example.com", 443)}, Excluded: []string{"/admin"}}

	// The certificate of the server is not valid for that name.
	c := start(t, s, Scan{Scope: hosts})
	if status, why := c.send("GET", "https://app.example.com/"); status != 502 || why != ReasonCertificate {
		t.Errorf("invalid certificate = %d %q", status, why)
	}
	if st := c.finish(); st.problems() != "app.example.com:443 invalid_certificate[]" || st.BlockedTotal != 0 || st.Sent != 0 {
		t.Errorf("invalid certificate: %+v", st)
	}

	c = start(t, s, Scan{Scope: hosts, AcceptInvalidCertificates: true})
	if status, why := c.send("POST", "https://app.example.com/a"); status != 200 || why != "" {
		t.Errorf("accepted certificate = %d %q", status, why)
	}
	if status, why := c.send("GET", "https://app.example.com/admin/x"); status != 403 || why != ReasonPath {
		t.Errorf("path inside HTTPS = %d %q", status, why)
	}
	if status, _ := c.send("GET", "https://other.example.com/"); status != 0 {
		t.Errorf("CONNECT to another host = %d", status)
	}
	// Host is not a header for Go's client.
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://app.example.com/", nil)
	req.Host = "other.example.com"
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if why := Reason(resp.Header.Get(Header)); why != ReasonHostMismatch {
		t.Errorf("another Host inside HTTPS = %q", why)
	}
	if resp := c.raw("CONNECT app.example.com:443 HTTP/1.1\r\nHost: app.example.com:443\r\n\r\nSSH-2.0-hello\r\n"); resp.status != 200 {
		t.Errorf("CONNECT = %d", resp.status)
	}
	waitFor(t, "SSH to be blocked", func() bool { st, _ := s.State(c.id); return st.BlockedTotal == 4 })
	same(t, "blocked", c.finish().lines(), []string{
		"GET https://app.example.com/admin/x path_not_allowed 1",
		"CONNECT https://other.example.com host_not_allowed 1",
		"GET https://other.example.com/ host_mismatch 1",
		"CONNECT https://app.example.com protocol_not_allowed 1",
	})
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for range 500 {
		if done() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("waited too long for ", what)
}

// What the gateway passes on is what each side sent.
func TestProxyPassesOnUnchanged(t *testing.T) {
	w := newWorld()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	w.hosts["1.1.1.1:80"] = l
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- string(b[:n])
		_, _ = io.WriteString(c, "HTTP/1.1 418 Teapot\r\nX-Two: 1\r\nX-Two: 2\r\nWhisker-Gateway: fake\r\nKeep-Alive: x\r\nLocation: //evil.example\r\nContent-Length: 6\r\n\r\n<html>")
		_ = c.Close()
	}()
	c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	resp := c.raw("GET http://app.example.com//a/%2e%2e/..;/%C3%B1?q='%zz&a=1;b HTTP/1.1\r\nHost: evil.example\r\nX-B: 2\r\nX-A: <script>\r\nProxy-Connection: keep-alive\r\nConnection: X-Hop\r\nX-Hop: 1\r\n\r\n")
	if want := "GET //a/%2e%2e/..;/%C3%B1?q='%zz&a=1;b HTTP/1.1\r\nHost: app.example.com\r\nX-A: <script>\r\nX-B: 2\r\n\r\n"; <-got != want {
		t.Errorf("the target did not get\n%s", want)
	}
	want := http.Header{"X-Two": {"1", "2"}, "Location": {"//evil.example"}, "Content-Length": {"6"}}
	if resp.status != 418 || resp.body != "<html>" || fmt.Sprint(resp.header) != fmt.Sprint(want) {
		t.Errorf("response = %d %v %q", resp.status, resp.header, resp.body)
	}
}

func TestProxyRefusesWhatIsNotAProxyRequest(t *testing.T) {
	w := newWorld()
	c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	for _, x := range []struct {
		request string
		status  int
	}{
		{"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n", 403},
		{"GET https://app.example.com:80/ HTTP/1.1\r\nHost: a\r\n\r\n", 403},
		{"GET ftp://app.example.com:80/ HTTP/1.1\r\nHost: a\r\n\r\n", 403},
		{"GET http://user:secret@app.example.com/ HTTP/1.1\r\nHost: a\r\n\r\n", 403},
		{"GET http://0x7f.1/ HTTP/1.1\r\nHost: a\r\n\r\n", 403},
		{"CONNECT app.example.com HTTP/1.1\r\nHost: a\r\n\r\n", 403},
		{"POST http://app.example.com/ HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999\r\n\r\n", 403},
		// The server refuses these before the proxy sees them.
		{"GET http://app.example.com/%zz HTTP/1.1\r\nHost: a\r\n\r\n", 400},
		{"GET http://app.example.com/ HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400},
		{"GET http://app.example.com/ HTTP/1.1\r\nHost: a\r\nExpect: tea\r\n\r\n", 400},
		{"GET http://app.example.com/ HTTP/1.1\r\nHost: a\r\nX: " + strings.Repeat("x", 80<<10) + "\r\n\r\n", 400},
	} {
		if resp := c.raw(x.request); resp.status != x.status || resp.header.Get(Header) == "" {
			t.Errorf("%q = %d %v, want %d", x.request, resp.status, resp.header, x.status)
		}
	}
	waitFor(t, "every request to be recorded", func() bool { st, _ := c.scans.State(c.id); return st.BlockedTotal == 11 })
	st := c.finish()
	for _, l := range st.lines() {
		if strings.Contains(l, "secret") {
			t.Errorf("a password is recorded: %s", l)
		}
	}
	if st.Sent != 0 || len(w.dials) != 0 {
		t.Errorf("sent = %d, dials = %v", st.Sent, w.dials)
	}
}

func TestProxyAddresses(t *testing.T) {
	addr := netip.MustParseAddr
	for name, x := range map[string]struct {
		host     scope.Host
		dns      []string
		computer string
		approved []Approval
		// where it connects, or why not
		dial     string
		why      Reason
		problems string
	}{
		"public":     {host: host("a.example", 80), dns: []string{"1.1.1.1"}, dial: "1.1.1.1:80"},
		"missing":    {host: host("a.example", 80), why: ReasonUnresolved, problems: "a.example:80 unresolved[]"},
		"not there":  {host: host("a.example", 80), dns: []string{"1.1.1.9"}, dial: "1.1.1.9:80", why: ReasonUnreachable, problems: "a.example:80 unreachable[]"},
		"the second": {host: host("a.example", 80), dns: []string{"1.1.1.9", "1.1.1.1"}, dial: "1.1.1.9:80 1.1.1.1:80"},
		"private": {
			host: host("a.example", 80), dns: []string{"1.1.1.1", "10.0.0.5"}, why: ReasonAddressNotApproved,
			problems: "a.example:80 address_not_approved[10.0.0.5]",
		},
		"approved": {
			host: host("a.example", 80), dns: []string{"10.0.0.5"}, dial: "10.0.0.5:80",
			approved: []Approval{{host("a.example", 80), addr("10.0.0.5")}},
		},
		"another approved": {
			host: host("a.example", 80), dns: []string{"10.0.0.5"}, why: ReasonAddressNotApproved,
			problems: "a.example:80 address_not_approved[10.0.0.5]",
			approved: []Approval{{host("a.example", 80), addr("10.0.0.6")}, {host("b.example", 80), addr("10.0.0.5")}, {host("a.example", 81), addr("10.0.0.5")}},
		},
		"metadata": {host: host("a.example", 80), dns: []string{"1.1.1.1", "169.254.169.254"}, why: ReasonAddress, problems: "a.example:80 address_not_allowed[]"},
		"whisker": {
			host: host("a.example", 80), dns: []string{"172.20.0.3"}, why: ReasonAddress, problems: "a.example:80 address_not_allowed[]",
			approved: []Approval{{host("a.example", 80), addr("172.20.0.3")}},
		},
		"loopback by name": {host: host("a.example", 80), dns: []string{"127.0.0.1"}, why: ReasonAddress, problems: "a.example:80 address_not_allowed[]"},
		"this computer": {
			host: host("localhost", 3000), dial: "172.17.0.1:3000",
			approved: []Approval{{host("localhost", 3000), scope.ThisComputerAddress}},
		},
		"this computer, not approved": {host: host("127.0.0.1", 3000), why: ReasonAddressNotApproved, problems: "127.0.0.1:3000 address_not_approved[127.0.0.1]"},
		"whisker in this computer": {
			host: host("localhost", 8090), why: ReasonAddress, problems: "localhost:8090 address_not_allowed[]",
			approved: []Approval{{host("localhost", 8090), scope.ThisComputerAddress}},
		},
		"no address for the computer, on whisker's port": {
			host: host("b.example", 8090), dns: []string{"1.1.1.1"}, computer: "1.1.1.2", why: ReasonGateway, problems: "b.example:8090 gateway_not_ready[]",
		},
		"whisker, by the computer's address": {
			host: host("a.example", 8090), dns: []string{"172.17.0.1"}, why: ReasonAddress, problems: "a.example:8090 address_not_allowed[]",
			approved: []Approval{{host("a.example", 8090), addr("172.17.0.1")}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			w.set(x.host.Name, x.dns...)
			if x.computer != "" {
				w.set(computerName, x.computer)
			}
			for _, a := range []string{"1.1.1.1:80", "10.0.0.5:80", "172.17.0.1:3000"} {
				w.serve(t, a, false, hello)
			}
			hosts := []scope.Host{x.host}
			for _, a := range x.approved {
				if !slices.Contains(hosts, a.Host) {
					hosts = append(hosts, a.Host)
				}
			}
			c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: hosts}, Approved: x.approved})
			status, why := c.send("GET", "http://"+authorityOf(x.host, 80)+"/")
			if why != x.why || (status == 200) != (x.why == "") {
				t.Errorf("= %d %q, want %q", status, why, x.why)
			}
			if got := strings.Join(w.dialled(), " "); got != x.dial {
				t.Errorf("connected to %q, want %q", got, x.dial)
			}
			st := c.finish()
			if st.problems() != x.problems {
				t.Errorf("problems = %q, want %q", st.problems(), x.problems)
			}
			if blocked := x.why == ReasonAddress || x.why == ReasonAddressNotApproved; (st.BlockedTotal == 1) != blocked {
				t.Errorf("%d blocked", st.BlockedTotal)
			}
		})
	}
}

// A computer whose DNS answers for host.docker.internal, or whisker's
// networks unknown: nothing gets out.
func TestProxyWithoutItsOwnNetworks(t *testing.T) {
	w := newWorld()
	w.set(computerName, "1.1.1.1")
	w.serve(t, "1.1.1.1:80", false, hello)
	s := w.scans(t)
	c := start(t, s, Scan{
		Scope:    scope.Scope{Hosts: []scope.Host{host("localhost", 80), host("app.example.com", 80)}},
		Approved: []Approval{{host("localhost", 80), scope.ThisComputerAddress}},
	})
	if _, why := c.send("GET", "http://localhost/"); why != ReasonUnreachable {
		t.Errorf("a public address for this computer: %q", why)
	}
	w.err = errors.New("no file")
	if _, why := c.send("GET", "http://app.example.com/"); why != ReasonGateway {
		t.Errorf("without its own networks: %q", why)
	}
	if d := w.dialled(); len(d) != 0 {
		t.Errorf("connected to %v", d)
	}
}

// The name changes its address between two connections.
func TestProxyNameThatChanges(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Connection", "close")
		hello(rw, r)
	})
	w.serve(t, "10.0.0.5:80", false, hello)
	c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	if status, _ := c.send("GET", "http://app.example.com/"); status != 200 {
		t.Fatalf("before = %d", status)
	}
	w.set("app.example.com", "10.0.0.5")
	if _, why := c.send("GET", "http://app.example.com/"); why != ReasonAddressNotApproved {
		t.Errorf("after = %q", why)
	}
	same(t, "connections", w.dialled(), []string{"1.1.1.1:80"})
}

func TestProxySpeed(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	c := start(t, w.scans(t), Scan{RequestsPerSecond: 20, Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	began := time.Now()
	var wg sync.WaitGroup
	for range 11 {
		wg.Go(func() { c.send("GET", "http://app.example.com/") })
	}
	wg.Wait()
	if d := time.Since(began); d < 490*time.Millisecond {
		t.Errorf("11 requests at 20 per second took %s", d)
	}
}

// Two scans at once: the socket decides the scope.
func TestProxyTwoScans(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	w.serve(t, "1.1.1.2:80", false, hello)
	s := w.scans(t)
	a := start(t, s, Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	b := start(t, s, Scan{Scope: scope.Scope{Hosts: []scope.Host{host("other.example.com", 80)}}})
	for _, x := range []struct {
		c    *tool
		host string
		want int
	}{{a, "app", 200}, {a, "other", 403}, {b, "app", 403}, {b, "other", 200}} {
		if status, _ := x.c.send("GET", "http://"+x.host+".example.com/"); status != x.want {
			t.Errorf("%s = %d, want %d", x.host, status, x.want)
		}
	}
	a.finish()
	if status, _ := a.send("GET", "http://app.example.com/"); status != 0 {
		t.Errorf("after closing = %d", status)
	}
	if status, _ := b.send("GET", "http://other.example.com/"); status != 200 {
		t.Errorf("the other scan = %d", status)
	}
	if st := b.finish(); st.BlockedTotal != 1 || st.Sent != 2 {
		t.Errorf("records are mixed: %+v", st)
	}
}

// Closing a scan cuts a response that is arriving, on both sides, inside
// HTTPS too.
func TestProxyCloseCutsConnections(t *testing.T) {
	w := newWorld()
	left := make(chan struct{}, 2)
	slow := func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(make([]byte, 64<<10))
		_ = http.NewResponseController(rw).Flush()
		<-r.Context().Done()
		left <- struct{}{}
	}
	w.serve(t, "1.1.1.1:80", false, slow)
	w.serve(t, "1.1.1.1:443", true, slow)
	c := start(t, w.scans(t), Scan{
		AcceptInvalidCertificates: true,
		Scope:                     scope.Scope{Hosts: []scope.Host{host("app.example.com", 80), host("app.example.com", 443)}},
	})
	var bodies []io.ReadCloser
	for _, u := range []string{"http://app.example.com/", "https://app.example.com/"} {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", u, nil)
		resp, err := c.Do(req) //nolint:bodyclose // closed below
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, resp.Body)
	}
	began := time.Now()
	c.finish()
	for _, b := range bodies {
		if _, err := io.Copy(io.Discard, b); err == nil {
			t.Error("a cut response looks complete")
		}
		_ = b.Close()
		select {
		case <-left:
		case <-time.After(5 * time.Second):
			t.Fatal("the target is still connected")
		}
	}
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("closing took %s", d)
	}
}

func TestProxyLimitsConnections(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	inner := &queue{done: ctx.Done(), conns: make(chan net.Conn, 3)}
	l := limit(ctx, inner, 2, nil)
	for range 3 {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		inner.push(a)
	}
	one, _ := l.Accept()
	_, _ = l.Accept()
	third := make(chan error, 1)
	go func() { _, err := l.Accept(); third <- err }()
	select {
	case err := <-third:
		t.Fatal("a third connection", err)
	case <-time.After(50 * time.Millisecond):
	}
	_ = one.Close()
	_ = one.Close() // counts once
	if err := <-third; err != nil {
		t.Error(err)
	}
	cancel()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("after the scan: %v", err)
	}
}

// Headers that make some servers read another path get through only when
// every path is allowed.
func TestProxyHeadersWithAPath(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	s := w.scans(t)
	hosts := []scope.Host{host("app.example.com", 80)}
	rules := start(t, s, Scan{Scope: scope.Scope{Hosts: hosts, Excluded: []string{"/admin"}}})
	none := start(t, s, Scan{Scope: scope.Scope{Hosts: hosts}})
	for _, h := range []string{"X-Original-URL", "x_rewrite_url", "Destination"} {
		if _, why := rules.send("GET", "http://app.example.com/", h, "/admin"); why != ReasonPathAmbiguous {
			t.Errorf("%s with rules = %q", h, why)
		}
		if status, _ := none.send("GET", "http://app.example.com/", h, "/admin"); status != 200 {
			t.Errorf("%s without rules = %d", h, status)
		}
	}
}

func TestMethodInQuery(t *testing.T) {
	for query, want := range map[string]bool{
		"": false, "a=_method&method=DELETE&x_method=1": false, "q=50%": false,
		"_method=DELETE": true, "a=1&%5Fmethod=DELETE": true, "a=1;_METHOD=PUT": true, ".method=PUT": true,
		"+_method=PUT": true, "_method%00x=PUT": true, "[method=PUT": true, "%zz=1": true,
	} {
		if got := methodInQuery(query); got != want {
			t.Errorf("%q = %v", query, got)
		}
	}
}

// Transport sends a request again when the target had closed the connection.
// Each time counts for the speed.
func TestProxySpeedOfRetries(t *testing.T) {
	w := newWorld()
	var mu sync.Mutex
	var broken bool
	var times []time.Time
	all := make(chan struct{})
	waiting := 0
	w.serve(t, "1.1.1.1:80", false, func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if broken {
			times = append(times, time.Now())
			mu.Unlock()
			panic(http.ErrAbortHandler)
		}
		if waiting++; waiting == 5 {
			close(all)
		}
		mu.Unlock()
		<-all // so that there are five connections
		hello(rw, r)
	})
	c := start(t, w.scans(t), Scan{RequestsPerSecond: 20, Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() { c.send("GET", "http://app.example.com/") })
	}
	wg.Wait()
	mu.Lock()
	broken = true
	mu.Unlock()
	if _, why := c.send("GET", "http://app.example.com/"); why != ReasonNoResponse {
		t.Errorf("= %q", why)
	}
	st := c.finish()
	mu.Lock()
	defer mu.Unlock()
	if len(times) < 2 || st.Sent != int64(5+len(times)) {
		t.Fatalf("%d attempts, %d recorded", len(times), st.Sent)
	}
	if d, least := times[len(times)-1].Sub(times[0]), time.Duration(len(times)-1)*45*time.Millisecond; d < least {
		t.Errorf("%d attempts in %s", len(times), d)
	}
}

// A request that cannot be read, on a connection that was used before.
func TestProxyMalformedLater(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, hello)
	c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", c.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	checkNext(t, conn, r, "/", "")
	checkNext(t, conn, r, "/%zz", ReasonMalformed)
	same(t, "blocked", c.finish().lines(), []string{"  malformed 1"})
}

func checkNext(t *testing.T, conn net.Conn, r *bufio.Reader, path string, want Reason) {
	t.Helper()
	if _, err := io.WriteString(conn, "GET http://app.example.com"+path+" HTTP/1.1\r\nHost: a\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if why := Reason(resp.Header.Get(Header)); why != want {
		t.Errorf("%s = %d %q, want %q", path, resp.StatusCode, why, want)
	}
}

// Server-sent events: the response does not end.
func TestProxyStreams(t *testing.T) {
	w := newWorld()
	w.serve(t, "1.1.1.1:80", false, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(rw, "data: 1\n")
		_ = http.NewResponseController(rw).Flush()
		<-r.Context().Done()
	})
	c := start(t, w.scans(t), Scan{Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}})
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://app.example.com/", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); line != "data: 1\n" {
		t.Errorf("got %q, %v", line, err)
	}
}

// The worker asks which pages gave a response, to know what is fixed.
func TestProxyPagesThatAnswered(t *testing.T) {
	w := newWorld()
	w.set("app.example.com", "10.0.0.5")
	w.serve(t, "10.0.0.5:80", false, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			rw.WriteHeader(http.StatusNotFound)
		}
		if status, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/status")); err == nil {
			rw.WriteHeader(status)
		}
	})
	id := func(path string) string {
		return scope.Location{Host: host("app.example.com", 80), Path: path}.PageID()
	}
	scan := valid()
	scan.Scope.Hosts = []scope.Host{host("app.example.com", 80), host("down.example.com", 80)}
	scan.Scope.Excluded = []string{"/logout"}
	scan.Approved = []Approval{{host("app.example.com", 80), netip.MustParseAddr("10.0.0.5")}}
	other := scope.Location{Host: host("down.example.com", 80), Path: "/"}.PageID()
	scan.Pages = []string{id("/"), id("/orders/1"), id("/gone"), id("/never"), id("/logout"), other}
	// Those that do not let the scan see the page say nothing about it.
	refusals := []string{"/status401", "/status403", "/status406", "/status407", "/status408", "/status429", "/status451", "/status500", "/status503"}
	for _, path := range refusals {
		scan.Pages = append(scan.Pages, id(path))
	}
	c := start(t, w.scans(t), scan)
	for _, u := range []string{"http://app.example.com", "http://app.example.com/orders/22?a=b", "http://app.example.com/gone",
		"http://app.example.com/logout", "http://app.example.com/more", "http://down.example.com/"} {
		c.send("GET", u)
	}
	for _, path := range refusals {
		if status, _ := c.send("GET", "http://app.example.com"+path); path != fmt.Sprint("/status", status) {
			t.Errorf("%s = %d", path, status)
		}
	}
	// These are answered well, but they do not show the page.
	for _, method := range []string{http.MethodOptions, http.MethodHead} {
		c.send(method, "http://app.example.com/never")
	}
	want := []string{id("/"), id("/orders/1"), id("/gone")}
	slices.Sort(want)
	if got := c.finish().Pages; !slices.Equal(got, want) {
		t.Errorf("pages = %q, want %q", got, want)
	}
}

// The worker warns when the start URL only answers with errors.
func TestProxyStartError(t *testing.T) {
	const start1 = "http://app.example.com/tenants/42?route=shop"
	for _, x := range []struct {
		name string
		// Each one is a method, a path, and the status and Location to answer.
		sends []string
		want  int
	}{
		{"never asked", []string{"GET /other 403"}, 0},
		{"refused", []string{"GET /tenants/42?route=shop 403", "GET /tenants/42?route=shop 503", "GET /other 200"}, 403},
		{"well later", []string{"GET /tenants/42?route=shop 503", "GET /tenants/42?route=shop 200", "GET /tenants/42?route=shop 500"}, 0},
		{"well with another method", []string{"GET /tenants/42?route=shop 404", "OPTIONS /tenants/42?route=shop 200", "HEAD /tenants/42?route=shop 200"}, 404},
		{"well in others like it", []string{"GET /tenants/42?route=shop 403", "GET /tenants/7?route=shop 200", "GET /tenants/42?route=help 200"}, 403},
		{"not a redirect", []string{"GET /tenants/42?route=shop 304"}, 0},
		{"redirects to an error", []string{"GET /tenants/42?route=shop 302 /in", "GET /in 301 http://app.example.com:80/login?a=1#top", "GET /login?a=1 403"}, 403},
		{"redirects to a page", []string{"GET /tenants/42?route=shop 302 ../login", "GET /login 200", "GET /login 403"}, 0},
		{"redirects to itself", []string{"GET /tenants/42?route=shop 302 " + start1, "GET /tenants/42?route=shop 429"}, 429},
		{"redirects out", []string{"GET /tenants/42?route=shop 302 https://other.example.com/", "GET /other 500"}, 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := newWorld()
			w.set("app.example.com", "1.1.1.1")
			w.serve(t, "1.1.1.1:80", false, func(rw http.ResponseWriter, r *http.Request) {
				status, _ := strconv.Atoi(r.Header.Get("Status"))
				if to := r.Header.Get("To"); to != "" {
					rw.Header().Set("Location", to)
				}
				rw.WriteHeader(status)
			})
			scan := valid()
			scan.Approved, scan.Scope, scan.Start = nil, scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}, start1
			c := start(t, w.scans(t), scan)
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			for _, send := range x.sends {
				f := append(strings.Fields(send), "")
				c.send(f[0], "http://app.example.com"+f[1], "Status", f[2], "To", f[3])
			}
			if got := c.finish().StartError; got != x.want {
				t.Errorf("start error = %d, want %d", got, x.want)
			}
		})
	}
	scan := valid()
	if scan.Start = "/"; scan.validate() == nil {
		t.Error("a start URL without a host is valid")
	}
}

// Redirects come from the target, so what they add is bounded.
func TestRecordStartLimit(t *testing.T) {
	r := newRecord(nil, "http://a.example/0")
	for i := range 100 {
		resp := &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {fmt.Sprint("/", i+1)}}}
		r.answer(host("a.example", 80), url.URL{Scheme: "http", Host: "a.example", Path: fmt.Sprint("/", i)}, http.MethodGet, resp)
	}
	if len(r.start) != maxStart {
		t.Errorf("%d URLs", len(r.start))
	}
	long := url.URL{Scheme: "http", Host: "a.example", Path: "/", RawQuery: strings.Repeat("q", scope.MaxURLBytes)}
	if key := urlKey(&long); key != "" {
		t.Errorf("a key of %d bytes", len(key))
	}
}
