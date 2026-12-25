package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
)

// relay is an HTTP proxy, only inside the container, that also reads what goes
// through HTTPS. Its handler gets each request with its whole address.
type relay struct {
	authority *gateway.Authority
	listener  net.Listener
	tunnels   chan net.Conn
	done      <-chan struct{}
	next      func(http.ResponseWriter, *http.Request, *url.URL)
}

type tunnelKey struct{}

// tunnel is an HTTPS connection that somebody opened to a host.
type tunnel struct {
	net.Conn
	host string
}

// listen starts a relay, which lasts as long as ctx.
func listen(ctx context.Context, next func(http.ResponseWriter, *http.Request, *url.URL)) (*relay, error) {
	ca, err := gateway.NewAuthority()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &relay{authority: ca, listener: l, tunnels: make(chan net.Conn), done: ctx.Done(), next: next}
	server := &http.Server{
		Handler: p, ReadHeaderTimeout: time.Minute, DisableGeneralOptionsHandler: true, MaxHeaderBytes: 1 << 20,
		// What goes wrong in a connection is of no use, and could have a part
		// of a request.
		ErrorLog:    slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if t, ok := c.(*tunnel); ok {
				return context.WithValue(ctx, tunnelKey{}, t.host)
			}
			return ctx
		},
	}
	context.AfterFunc(ctx, func() { _ = server.Close() })
	go func() { _ = server.Serve(l) }()
	go func() { _ = server.Serve(&inside{p}) }()
	return p, nil
}

func (p *relay) addr() net.Addr { return p.listener.Addr() }

// inside is a listener of what is inside the tunnels.
type inside struct{ p *relay }

func (i *inside) Accept() (net.Conn, error) {
	select {
	case c := <-i.p.tunnels:
		return c, nil
	case <-i.p.done:
		return nil, net.ErrClosed
	}
}
func (i *inside) Close() error   { return nil }
func (i *inside) Addr() net.Addr { return i.p.addr() }

type joined struct {
	net.Conn
	r *bufio.Reader
}

func (j *joined) Read(p []byte) (int, error) { return j.r.Read(p) }

func (p *relay) connect(w http.ResponseWriter, r *http.Request) {
	u := &url.URL{Scheme: "https", Host: r.Host}
	leaf, err := p.authority.Leaf(u.Hostname())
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
	case p.tunnels <- &tunnel{Conn: c, host: strings.TrimSuffix(r.Host, ":443")}:
	case <-p.done:
		_ = raw.Close()
	}
}

func (p *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	u := *r.URL
	if host, ok := r.Context().Value(tunnelKey{}).(string); ok {
		u.Scheme, u.Host = "https", host
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || r.Header.Get("Upgrade") != "" {
		w.Header().Set(gateway.Header, string(gateway.ReasonProtocol))
		http.Error(w, "not supported", http.StatusForbidden)
		return
	}
	p.next(w, r, &u)
}

var hop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade", gateway.Header}

// pass writes a body as it arrives: some never end.
func pass(w http.ResponseWriter, body io.Reader) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			_ = rc.Flush()
		}
		if err == io.EOF { //nolint:errorlint // what io.Reader returns
			return
		}
		if err != nil {
			panic(http.ErrAbortHandler) // cut, as it came
		}
	}
}
