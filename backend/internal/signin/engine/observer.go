package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
)

// observer is a proxy between the browser and the gateway, only inside the
// container. It sees which cookies and headers the application uses once
// somebody signs in, also those that its JavaScript sets.
type observer struct {
	way       way
	authority *gateway.Authority
	jar       *jar
	server    *http.Server
	listener  net.Listener
	tunnels   chan net.Conn
	done      <-chan struct{}

	mu    sync.Mutex
	agent string
	// busy are the requests without an answer yet: when each one started, or
	// zero if it sends something. Those that take long and send nothing are
	// waiting for news, and are not counted.
	busy  map[int]time.Time
	count int
	quiet time.Time
	// code is the one-time code that is typed, and sent says whether a request
	// had it.
	code    string
	sent    bool
	headers map[scope.Host]map[string]string
	// pages are the pages, frames and data that the browser asked for and got.
	pages []*url.URL
	// document is the first page that the browser got since it was told to open
	// one: later ones may be frames. blocked is what the gateway did not let
	// through since the last reset.
	document visit
	blocked  []visit
}

// visit is a request of the browser and how it went.
type visit struct {
	url    *url.URL
	status int
	err    error
	// page: it is a page, and not a part of one; sends: it had a body.
	page, sends bool
}

type tunnelKey struct{}

// tunnel is an HTTPS connection that the browser opened to a host.
type tunnel struct {
	net.Conn
	host string
}

const maxPages = 50

func observe(ctx context.Context, w way) (*observer, error) {
	ca, err := gateway.NewAuthority()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	o := &observer{
		way: w, authority: ca, jar: newJar(), listener: l, tunnels: make(chan net.Conn), done: ctx.Done(),
		quiet: time.Now(), busy: map[int]time.Time{}, headers: map[scope.Host]map[string]string{},
	}
	o.server = &http.Server{
		Handler: o, ReadHeaderTimeout: time.Minute, DisableGeneralOptionsHandler: true,
		// What goes wrong in a connection of the browser is of no use, and
		// could have a part of a request.
		ErrorLog:    slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if t, ok := c.(*tunnel); ok {
				return context.WithValue(ctx, tunnelKey{}, t.host)
			}
			return ctx
		},
	}
	context.AfterFunc(ctx, func() { _ = o.server.Close() })
	go func() { _ = o.server.Serve(l) }()
	go func() { _ = o.server.Serve(&inside{o}) }()
	return o, nil
}

// inside is a listener of what is inside the tunnels.
type inside struct{ o *observer }

func (i *inside) Accept() (net.Conn, error) {
	select {
	case c := <-i.o.tunnels:
		return c, nil
	case <-i.o.done:
		return nil, net.ErrClosed
	}
}
func (i *inside) Close() error   { return nil }
func (i *inside) Addr() net.Addr { return i.o.listener.Addr() }

type joined struct {
	net.Conn
	r *bufio.Reader
}

func (j *joined) Read(p []byte) (int, error) { return j.r.Read(p) }

func (o *observer) connect(w http.ResponseWriter, r *http.Request) {
	u := &url.URL{Scheme: "https", Host: r.Host}
	leaf, err := o.authority.Leaf(u.Hostname())
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	raw, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(raw, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = raw.Close()
		return
	}
	c := tls.Server(&joined{Conn: raw, r: rw.Reader}, &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*leaf}, NextProtos: []string{"http/1.1"},
	})
	select {
	case o.tunnels <- &tunnel{Conn: c, host: strings.TrimSuffix(r.Host, ":443")}:
	case <-o.done:
		_ = raw.Close()
	}
}

func (o *observer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		o.connect(w, r)
		return
	}
	u := *r.URL
	if host, ok := r.Context().Value(tunnelKey{}).(string); ok {
		u.Scheme, u.Host = "https", host
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || r.Header.Get("Upgrade") != "" {
		http.Error(w, "not supported", http.StatusForbidden)
		return
	}
	dest, accept := r.Header.Get("Sec-Fetch-Dest"), r.Header.Get("Accept")
	v := visit{url: &u, page: dest == "document" || dest == "" && strings.HasPrefix(accept, "text/html"), sends: r.ContentLength != 0}
	script := dest == "empty" || dest == "" && !v.page && !strings.HasPrefix(accept, "image") && !strings.HasPrefix(accept, "text/css")
	id := o.start(&u, r)
	done := sync.OnceFunc(func() { o.end(id) })
	defer done()

	out := (&http.Request{
		Method: r.Method, URL: &u, Host: r.Host, Header: r.Header.Clone(), Body: r.Body, ContentLength: r.ContentLength,
	}).WithContext(r.Context())
	if r.ContentLength == 0 {
		out.Body = http.NoBody
	} else {
		out.Body = &searched{ReadCloser: r.Body, o: o}
	}
	o.search(u.RawQuery)
	for _, name := range hop {
		out.Header.Del(name)
	}
	resp, err := o.way.RoundTrip(out)
	if err != nil {
		v.err = err
		o.note(v, false)
		if r.Context().Err() != nil {
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		status, why := http.StatusBadGateway, "whisker: no response from this address"
		var blocked *blockedError
		if errors.As(err, &blocked) {
			status, why = http.StatusForbidden, "whisker: this address is not in the scope, or it cannot be reached"
		}
		http.Error(w, why, status)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	v.status = resp.StatusCode
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		done() // it never ends
	}
	o.jar.SetCookies(&u, setCookies(resp.Header))
	o.note(v, (script || v.page || dest == "iframe") && r.Method == http.MethodGet && resp.StatusCode < 300)
	for name, values := range resp.Header {
		w.Header()[name] = values
	}
	for _, name := range hop {
		w.Header().Del(name)
	}
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			_ = rc.Flush()
		}
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			panic(http.ErrAbortHandler) // cut, as it came
		}
	}
}

var hop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade", gateway.Header}

// Headers that carry a session, besides the cookies.
var sessionHeaderRE = regexp.MustCompile(`(?i)auth|token|session|csrf|xsrf|jwt|api[-_]?key`)

// longPoll is how long a request that sends nothing keeps the page busy.
const longPoll = 5 * time.Second

// start returns the number of the request.
func (o *observer) start(u *url.URL, r *http.Request) int {
	// The scripts of the page can set cookies that no answer had.
	known := o.jar.values(u)
	var extra []*http.Cookie
	for _, c := range sentCookies(r.Header) {
		if v, ok := known[c.Name]; !ok || v != c.Value {
			extra = append(extra, &http.Cookie{Name: c.Name, Value: c.Value, Path: "/", Secure: u.Scheme == "https"}) //nolint:gosec // G124: for a jar, not for an answer
		}
	}
	if len(extra) > 0 {
		o.jar.SetCookies(u, extra)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.count++
	o.busy[o.count] = time.Time{}
	if r.ContentLength == 0 {
		o.busy[o.count] = time.Now()
	}
	o.agent = r.UserAgent()
	h := hostOf(u)
	for name, values := range r.Header {
		if sessionHeaderRE.MatchString(name) && !strings.HasPrefix(name, "Proxy-") && len(values) == 1 && values[0] != "" {
			if o.headers[h] == nil {
				o.headers[h] = map[string]string{}
			}
			o.headers[h][name] = values[0]
		}
	}
	return o.count
}

func (o *observer) end(id int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.busy, id)
	o.quiet = time.Now()
}

func (o *observer) note(v visit, page bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if v.page && o.document.url == nil && (v.err != nil || v.status < 300 || v.status > 399) {
		o.document = v
	}
	var blocked *blockedError
	if errors.As(v.err, &blocked) && len(o.blocked) < maxPages {
		o.blocked = append(o.blocked, v)
	}
	if page && len(o.pages) < maxPages && !slices.ContainsFunc(o.pages, func(p *url.URL) bool { return p.String() == v.url.String() }) {
		o.pages = append(o.pages, v.url)
	}
}

// reset forgets what was asked for until now, because what matters comes
// next: the credentials are about to be sent.
func (o *observer) reset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.pages, o.blocked = nil, nil
	o.headers = map[scope.Host]map[string]string{}
	o.quiet = time.Now()
}

// touch starts to count again how long nothing has been asked for: what the
// page does with a click can take a moment.
func (o *observer) touch() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.quiet = time.Now()
}

// values are those of all the headers and cookies that may carry a session.
func (o *observer) values() []string {
	out := o.jar.every("")
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, headers := range o.headers {
		for _, v := range headers {
			out = append(out, v)
		}
	}
	return out
}

// still says whether nothing has been asked for since a moment ago.
func (o *observer) still(since time.Duration) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, t := range o.busy {
		if t.IsZero() || time.Since(t) < longPoll {
			return false
		}
	}
	return time.Since(o.quiet) >= since
}

// expect starts to look for a one-time code in the requests.
func (o *observer) expect(code string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.code, o.sent = code, false
}

func (o *observer) sentCode() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.sent
}

func (o *observer) search(text string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = o.sent || o.code != "" && strings.Contains(text, o.code)
}

// searched looks for the code in the start of a body, as it goes.
type searched struct {
	io.ReadCloser
	o   *observer
	buf []byte
}

func (s *searched) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	if len(s.buf) < 64<<10 && n > 0 {
		s.buf = append(s.buf, p[:n]...)
		s.o.search(string(s.buf))
	}
	return n, err
}

// name is how the browser presents itself: some applications end a session
// that changes it.
func (o *observer) name() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.agent
}

// opening forgets the last page, because another is about to be opened.
func (o *observer) opening() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.document = visit{}
}

func (o *observer) opened() visit {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.document
}

// Requests that nobody needs to sign in.
var trackerRE = regexp.MustCompile(`(?i)analytics|tagmanager|doubleclick|facebook|sentry|hotjar|segment\.|clarity|nr-data|newrelic|datadog|cookiebot|onetrust|telemetry|matomo|mixpanel|amplitude`)

// refusal returns what the gateway blocked that signing in may need: a page,
// or something that a script sent.
func (o *observer) refusal() (page, sent *blockedError) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, v := range o.blocked {
		var b *blockedError
		if !errors.As(v.err, &b) || trackerRE.MatchString(v.url.Host) || robotRE.MatchString(v.url.Path) || robotRE.MatchString(v.url.Host) {
			continue
		}
		if v.page {
			page = b
		} else if v.sends {
			sent = b
		}
	}
	return page, sent
}

// captcha says whether the page wanted one of another host, which was
// blocked.
func (o *observer) captcha() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.ContainsFunc(o.blocked, func(v visit) bool { return robotRE.MatchString(v.url.Host) || robotRE.MatchString(v.url.Path) })
}

// session returns what the application uses for the allowed hosts.
func (o *observer) session(hosts []scope.Host) (s *session, pages []*url.URL) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s = &session{jar: o.jar}
	for h, headers := range o.headers {
		if !slices.Contains(hosts, h) {
			continue
		}
		for name, v := range headers {
			s.headers = append(s.headers, header{name: name, value: v, hosts: []scope.Host{h}})
		}
	}
	slices.SortFunc(s.headers, func(a, b header) int { return strings.Compare(a.name, b.name) })
	return s, slices.Clone(o.pages)
}
