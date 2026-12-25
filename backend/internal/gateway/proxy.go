package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Limits of one scan.
const (
	maxConns        = 256
	maxHeader       = 64 << 10
	maxTargetHeader = 1 << 20
	maxRequestBody  = 32 << 20
	maxTargetBody   = 64 << 20

	headerTimeout    = time.Minute
	idleTimeout      = 2 * time.Minute
	handshakeTimeout = 15 * time.Second
	// answerTimeout is how long a target has to start answering, and
	// exchangeTimeout to finish.
	answerTimeout   = 2 * time.Minute
	exchangeTimeout = 5 * time.Minute
	// queueTimeout adds the wait for the speed limit: maxConns requests at
	// one per second.
	queueTimeout = exchangeTimeout + maxConns*time.Second
)

// Header marks the answers that come from the gateway and not from the
// target, with the reason. The one of a target is removed.
const Header = "Whisker-Gateway"

type contextKey struct{}

// proxy is the HTTP proxy of one scan, on a socket that only the scan's
// container has. The socket is what identifies the scan.
//
// It never passes on the bytes it receives. It reads each request, checks
// what it read, and writes a new one from that, so the target cannot
// understand something else.
type proxy struct {
	scan      Scan
	network   Network
	logger    *slog.Logger
	authority *Authority
	record    *record
	limiter   *rate.Limiter
	transport *http.Transport
	// certified presents the client certificate, if there is one.
	certificate *tls.Certificate
	certified   *http.Transport
	signIn      window
	server      *http.Server
	tunnels     *queue

	ctx    context.Context //nolint:containedctx // the life of the scan
	cancel context.CancelFunc
}

// newProxy starts the proxy of a scan on a listener, which it closes. limiter
// is the pace of its requests.
func newProxy(scan Scan, limiter *rate.Limiter, network Network, l net.Listener, logger *slog.Logger) (*proxy, error) {
	ca, err := NewAuthority()
	if err != nil {
		return nil, err
	}
	p := &proxy{
		scan: scan, network: network, logger: logger, authority: ca, record: newRecord(scan.Pages, scan.Start),
		limiter: limiter,
	}
	if scan.ClientCertificate != nil {
		if p.certificate, err = scan.ClientCertificate.pair(); err != nil {
			return nil, err
		}
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.transport, p.certified = p.newTransport(false), p.newTransport(true)
	p.server = &http.Server{
		Handler:                      p,
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            headerTimeout,
		ReadTimeout:                  queueTimeout,
		WriteTimeout:                 queueTimeout,
		IdleTimeout:                  idleTimeout,
		MaxHeaderBytes:               maxHeader,
		ErrorLog:                     slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		BaseContext:                  func(net.Listener) context.Context { return p.ctx },
		ConnContext:                  func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, contextKey{}, c) },
		ConnState:                    p.connState,
	}
	p.tunnels = &queue{done: p.ctx.Done(), conns: make(chan net.Conn), addr: l.Addr()}
	for _, l := range []net.Listener{limit(p.ctx, l, maxConns, p.unread(nil)), p.tunnels} {
		go func() { _ = p.server.Serve(l) }()
	}
	return p, nil
}

// newTransport returns how to reach the targets. Without HTTP/2, which a
// custom DialContext leaves out: one request at a time in each connection.
func (p *proxy) newTransport(certified bool) *http.Transport {
	var cert *tls.Certificate
	if certified {
		cert = p.certificate
	}
	return &http.Transport{
		DialContext: p.dial,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: p.scan.AcceptInvalidCertificates, //nolint:gosec // G402: an option of the target
			// Also when the target wants one of another issuer: its answer
			// says more than not sending it.
			GetClientCertificate: present(cert),
		},
		TLSHandshakeTimeout:    handshakeTimeout,
		ResponseHeaderTimeout:  answerTimeout,
		IdleConnTimeout:        idleTimeout,
		MaxIdleConnsPerHost:    maxConns,
		MaxResponseHeaderBytes: maxTargetHeader,
		DisableCompression:     true,
	}
}

// close ends the access of the scan: it cuts every connection, with the
// tool and with the targets.
func (p *proxy) close() {
	p.cancel()
	_ = p.server.Close()
	p.transport.CloseIdleConnections()
	p.certified.CloseIdleConnections()
}

// connState notes when a connection waits for its next request.
func (p *proxy) connState(nc net.Conn, s http.ConnState) {
	if c, ok := nc.(*conn); ok && s == http.StateIdle {
		c.busy.Store(false)
	}
}

// unread records a request that the server could not read, which never gets
// to ServeHTTP.
func (p *proxy) unread(tunnel *scope.Host) func() {
	return func() {
		u := url.URL{}
		if tunnel != nil {
			u = url.URL{Scheme: "https", Host: authorityOf(*tunnel, 443)}
		}
		p.record.block("", u.String(), ReasonMalformed)
	}
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, ok := r.Context().Value(contextKey{}).(*conn)
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	c.busy.Store(true)
	if r.Method == http.MethodConnect && c.tunnel == nil {
		p.connect(w, r)
		return
	}
	u, h, why := p.check(r, c.tunnel)
	if why != "" {
		p.block(w, r, u, why)
		return
	}
	p.forward(w, r, c, u, h)
}

// check reads where a request goes, in one way only, and says why it cannot
// go there. The URL is what is sent, without credentials.
func (p *proxy) check(r *http.Request, tunnel *scope.Host) (url.URL, scope.Host, Reason) {
	scheme, port := "http", 80
	if tunnel != nil {
		scheme, port = "https", 443
	}
	// Go has replaced r.Host with the host of the URL, if it has one, as
	// proxies must do (RFC 9112).
	u := url.URL{
		Scheme: scheme, Host: r.Host, Path: r.URL.Path, RawPath: r.URL.RawPath,
		RawQuery: r.URL.RawQuery, ForceQuery: r.URL.ForceQuery,
	}
	if u.Path == "" {
		u.Path = "/"
	}
	switch {
	case r.Method == http.MethodConnect, r.URL.Host != "" && r.URL.Scheme != scheme, webSocket(r.Header):
		return u, scope.Host{}, ReasonProtocol
	case r.URL.Host == "" && tunnel == nil, r.URL.User != nil, r.URL.Opaque != "", !strings.HasPrefix(u.Path, "/"):
		return u, scope.Host{}, ReasonMalformed
	}
	h, err := parseAuthority(r.Host, port)
	if err != nil {
		return u, h, ReasonMalformed
	}
	u.Host = authorityOf(h, port)
	if tunnel != nil && h != *tunnel {
		return u, h, ReasonHostMismatch
	}
	if slices.Contains(p.scan.Scope.SignIn, h) {
		// Only to sign in, which may take any path and method (SEC-06).
		if r.ContentLength > maxRequestBody {
			return u, h, ReasonTooLarge
		}
		return u, h, ""
	}
	switch err := p.scan.Scope.Check(h, u.EscapedPath()); {
	case errors.Is(err, scope.ErrHostNotAllowed):
		return u, h, ReasonHost
	case errors.Is(err, scope.ErrPathNotAllowed):
		return u, h, ReasonPath
	case err != nil:
		return u, h, ReasonPathAmbiguous
	}
	if !p.scan.Scope.AnyPath() && hasHeader(r.Header, pathHeaders) {
		return u, h, ReasonPathAmbiguous
	}
	if p.scan.Mode == Passive && !harmless(r) && !p.needed(r, h, u.Path) {
		return u, h, ReasonMethod
	}
	if r.ContentLength > maxRequestBody {
		return u, h, ReasonTooLarge
	}
	return u, h, ""
}

// Headers that make some servers read another method, or another path, than
// the ones of the request.
var (
	methodHeaders = []string{"x-http-method-override", "x-http-method", "x-method-override"}
	pathHeaders   = []string{
		"x-original-url", "x-rewrite-url", "x-override-url", "x-original-uri", "x-forwarded-uri",
		// Where WebDAV's COPY and MOVE write.
		"destination", "new-uri",
	}
)

func hasHeader(h http.Header, names []string) bool {
	for name := range h {
		// Many servers take _ and - as the same.
		if slices.Contains(names, strings.ToLower(strings.ReplaceAll(name, "_", "-"))) {
			return true
		}
	}
	return false
}

// harmless says whether a passive scan may send the request.
func harmless(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && !changesMethod(r)
}

// changesMethod says whether some servers would read another method than the
// one of the request.
func changesMethod(r *http.Request) bool {
	return hasHeader(r.Header, methodHeaders) || methodInQuery(r.URL.RawQuery)
}

// methodInQuery finds the parameter _method, which some applications, such
// as WordPress, take as the method of any request. PHP reads other names as
// that one.
func methodInQuery(query string) bool {
	for pair := range strings.FieldsFuncSeq(query, func(r rune) bool { return r == '&' || r == ';' }) {
		key, _, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(key)
		if err != nil {
			return true
		}
		key, _, _ = strings.Cut(strings.TrimLeft(key, " "), "\x00")
		if strings.EqualFold(strings.NewReplacer(".", "_", " ", "_", "[", "_").Replace(key), "_method") {
			return true
		}
	}
	return false
}

func webSocket(h http.Header) bool {
	return slices.ContainsFunc(h.Values("Upgrade"), func(v string) bool {
		return strings.Contains(strings.ToLower(v), "websocket")
	})
}

// parseAuthority reads host:port. A port of 0 makes it compulsory.
func parseAuthority(s string, port int) (scope.Host, error) {
	u := url.URL{Host: s}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return scope.Host{}, scope.ErrInvalidPort
		}
		port = n
	} else if strings.HasSuffix(s, ":") {
		return scope.Host{}, scope.ErrInvalidPort
	}
	return scope.ParseHost(u.Hostname(), port)
}

// authorityOf writes a host as a browser does, without the default port.
func authorityOf(h scope.Host, defaultPort int) string {
	full := net.JoinHostPort(h.Name, strconv.Itoa(h.Port))
	if h.Port == defaultPort {
		return strings.TrimSuffix(full, ":"+strconv.Itoa(h.Port))
	}
	return full
}

// answer tells the tool why there is no response from the target.
func answer(w http.ResponseWriter, status int, why Reason) {
	w.Header().Set(Header, string(why))
	http.Error(w, "whisker scope-gateway: "+string(why), status)
}

func (p *proxy) block(w http.ResponseWriter, r *http.Request, u url.URL, why Reason) {
	u.RawQuery, u.ForceQuery = "", false
	p.record.block(r.Method, u.String(), why)
	answer(w, http.StatusForbidden, why)
}

// connect opens the HTTPS that goes through a CONNECT, with a certificate of
// the scan's authority, and hands it to the server.
func (p *proxy) connect(w http.ResponseWriter, r *http.Request) {
	u := url.URL{Scheme: "https", Host: r.Host}
	h, err := parseAuthority(r.URL.Host, 0)
	if err != nil || r.URL.User != nil {
		p.block(w, r, u, ReasonMalformed)
		return
	}
	u.Host = authorityOf(h, 443)
	if !slices.Contains(p.scan.hosts(), h) {
		p.block(w, r, u, ReasonHost)
		return
	}
	leaf, err := p.authority.Leaf(h.Name)
	if err != nil {
		p.logger.Error("make a certificate", "error", err)
		answer(w, http.StatusBadGateway, ReasonGateway)
		return
	}
	raw, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		p.logger.Error("take over a connection", "error", err)
		return
	}
	// The server no longer closes it, and closing the HTTPS inside could
	// wait for a tool that does not read.
	stop := context.AfterFunc(p.ctx, func() { _ = raw.Close() })
	inside := tls.Server(&buffered{Conn: raw, r: rw.Reader}, &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*leaf}, NextProtos: []string{"http/1.1"},
	})
	ctx, cancel := context.WithTimeout(p.ctx, handshakeTimeout)
	defer cancel()
	_ = raw.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	if _, err = io.WriteString(raw, "HTTP/1.1 200 Connection established\r\n\r\n"); err == nil {
		err = inside.HandshakeContext(ctx)
	}
	_ = raw.SetWriteDeadline(time.Time{})
	if err != nil {
		var notTLS tls.RecordHeaderError
		if errors.As(err, &notTLS) {
			p.record.block(r.Method, u.String(), ReasonProtocol)
		}
		stop()
		_ = raw.Close()
		return
	}
	if !p.tunnels.push(&conn{Conn: inside, tunnel: &h, unread: p.unread(&h), release: func() { stop() }}) {
		_ = raw.Close()
	}
}

// Headers of one connection, which a proxy does not pass on (RFC 9110).
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
	// The server has already answered it.
	"Expect",
	Header,
}

func passOn(from http.Header) http.Header {
	h := from.Clone()
	for _, v := range from.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
	return h
}

func (p *proxy) forward(w http.ResponseWriter, r *http.Request, c *conn, u url.URL, h scope.Host) {
	if err := p.limiter.Wait(r.Context()); err != nil {
		// The scan ended, or the tool did not wait.
		panic(http.ErrAbortHandler)
	}
	signIn := slices.Contains(p.scan.Scope.SignIn, h)
	if signIn && !p.signIn.allow(time.Now()) {
		p.block(w, r, u, ReasonSignInLimit)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), exchangeTimeout)
	defer cancel()
	var asked atomic.Bool
	ctx = context.WithValue(ctx, askedKey{}, &asked)
	again, over := false, false
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		// Transport sends some requests again when the target had closed the
		// connection. Those wait for their turn too.
		GotConn: func(info httptrace.GotConnInfo) {
			if again && signIn && !over {
				over = !p.signIn.allow(time.Now())
			}
			if again && (over || p.limiter.Wait(ctx) != nil) {
				_ = info.Conn.Close()
			}
			again = true
		},
		WroteHeaders: p.record.request,
	})
	out := (&http.Request{
		Method: r.Method, URL: &u, Host: u.Host, Header: passOn(r.Header),
		ContentLength: r.ContentLength, Body: http.NoBody,
	}).WithContext(ctx)
	if r.ContentLength != 0 {
		out.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	}
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header["User-Agent"] = []string{""} // or Go sends its own
	}
	if p.scan.Mode == LoginTest {
		p.record.carries(r.Header, nil)
		if !harmless(r) {
			p.record.need(r.Method, u)
		}
	}
	resp, err := p.transportOf(c, h, r.Header.Get(Header) == WithoutCertificate).RoundTrip(out)
	if err != nil && over {
		p.block(w, r, u, ReasonSignInLimit)
		return
	}
	if errors.Is(err, errConnectionEnded) {
		panic(http.ErrAbortHandler) // closes the tool's too
	}
	if err != nil {
		p.failed(w, r, u, h, err, asked.Load())
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 999 {
		p.record.problem(h, ReasonNoResponse)
		answer(w, http.StatusBadGateway, ReasonNoResponse)
		return
	}
	p.record.answer(h, u, r.Method, resp)
	if p.scan.Mode == LoginTest {
		p.record.carries(nil, resp.Cookies())
	}
	header := w.Header()
	for name, values := range passOn(resp.Header) {
		header[name] = values
	}
	for _, name := range []string{"Date", "Content-Type"} {
		if _, ok := header[name]; !ok {
			header[name] = nil // or the server adds one, which the target did not send
		}
	}
	if p.scan.OwnConnections && resp.Close {
		header.Set("Connection", "close")
	}
	w.WriteHeader(resp.StatusCode)
	if err := stream(w, resp.Body); err != nil {
		// Cut, so that the tool does not take it for a complete one.
		panic(http.ErrAbortHandler)
	}
}

// stream passes on a body as it arrives: some never end.
func stream(w http.ResponseWriter, body io.Reader) error {
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return err
	}
	buf := make([]byte, 32<<10)
	for total := 0; ; {
		n, err := body.Read(buf)
		if total += n; total > maxTargetBody {
			return errors.New("response too large")
		}
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
			if err := rc.Flush(); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// failed records why an allowed request got no response, and answers.
func (p *proxy) failed(w http.ResponseWriter, r *http.Request, u url.URL, h scope.Host, err error, asked bool) {
	if r.Context().Err() != nil {
		panic(http.ErrAbortHandler)
	}
	var (
		no       *refusal
		cert     *tls.CertificateVerificationError
		tooLarge *http.MaxBytesError
		why      = ReasonNoResponse
	)
	switch {
	case errors.As(err, &no):
		why = no.reason
		p.record.problem(h, why, no.addrs...)
		if why == ReasonAddress || why == ReasonAddressNotApproved {
			p.block(w, r, u, why)
			return
		}
	case errors.As(err, &cert):
		why = ReasonCertificate
		p.record.problem(h, why)
	case refusedCertificate(alertOf(err), asked):
		why = ReasonClientCertificate
		p.record.refusedCertificate(h, alertOf(err))
	case errors.As(err, &tooLarge):
		p.block(w, r, u, ReasonTooLarge)
		return
	default:
		p.record.problem(h, why)
	}
	p.logger.Debug("no response", "host", h.Name, "port", h.Port, "reason", string(why), "error", err)
	answer(w, http.StatusBadGateway, why)
}
