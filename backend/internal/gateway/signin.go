package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

const (
	// HandoverSocket is the name, in the folder of a scan, of the socket that
	// gives its Handover once.
	HandoverSocket = "handover.sock"

	// signInRequests is how many requests a scan may send to its sign-in
	// hosts, all together, in any signInWindow (F-008, SEC-06): enough to sign
	// in again during a long scan, but not to crawl them.
	signInRequests = 300
	signInWindow   = 5 * time.Minute
	// WithoutCertificate is the value of Header with which the tool asks for
	// a request without the client certificate, to see whether it matters.
	WithoutCertificate = "without-certificate"

	// maxNeeded bounds State.Needed.
	maxNeeded = 100
	// MaxHandover bounds Scan.Handover.
	MaxHandover     = 4 << 20
	handoverTimeout = 10 * time.Second
)

// Secret prints as [hidden] wherever it ends up. Only the control socket has
// its value: see wire.
type Secret []byte

const hidden = "[hidden]"

// Format hides the value from every verb of fmt.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

// LogValue hides the value from slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(hidden) }

// MarshalJSON hides the value from encoding/json, which also writes the logs.
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(hidden) }

// wire is a Scan as the worker sends it, with its secrets.
type wire struct {
	Scan
	Handover       []byte `json:"handover,omitempty"`
	CertificatePEM []byte `json:"client_certificate_pem,omitempty"`
}

func toWire(s Scan) wire {
	w := wire{Scan: s, Handover: s.Handover}
	if s.ClientCertificate != nil {
		w.CertificatePEM = s.ClientCertificate.PEM
	}
	return w
}

func (w wire) scan() Scan {
	s := w.Scan
	s.Handover = w.Handover
	if s.ClientCertificate != nil {
		s.ClientCertificate.PEM = w.CertificatePEM
	}
	return s
}

// ClientCertificate is presented to some hosts of the scan, and to no other.
// The tool never has it.
type ClientCertificate struct {
	Hosts []scope.Host `json:"hosts"`
	// PEM has the certificate, its chain and its private key.
	PEM Secret `json:"-"`
}

// pair reads the certificate. Its errors say nothing of what is in it.
func (c *ClientCertificate) pair() (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(c.PEM, c.PEM)
	if err != nil {
		return nil, errors.New("invalid client certificate")
	}
	return &pair, nil
}

// Request is one that signing in needed: its method and its URL without query.
type Request struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

// needed says whether the request is one of those that the login test
// recorded. Paths are compared as those of the findings, where a number or a
// UUID is any other, and what the test hid of a path is any text.
func (p *proxy) needed(r *http.Request, h scope.Host, path string) bool {
	if changesMethod(r) {
		return false
	}
	asked := strings.Split(scope.PathTemplate(parameters.ReplaceAllString(path, "")), "/")
	return slices.ContainsFunc(p.scan.Needed, func(n Request) bool {
		l, ok := scope.Locate(n.URL)
		// With nothing but the mark, the test could not say which path it was.
		if !ok || n.Method != r.Method || l.Host != h || l.Path == "/"+hidden {
			return false
		}
		return slices.EqualFunc(strings.Split(scope.PathTemplate(l.Path), "/"), asked, func(known, asked string) bool {
			return fits(known, asked)
		})
	})
}

// fits says whether a piece of a path is like a known one. What is hidden there
// can be any text but the mark itself: the tool writes that one in a request
// that is going to be blocked.
func fits(known, asked string) bool {
	before, rest, ok := strings.Cut(known, hidden)
	if !ok {
		return known == asked
	}
	if strings.Contains(asked, hidden) || !strings.HasPrefix(asked, before) {
		return false
	}
	asked = asked[len(before):]
	for {
		between, more, ok := strings.Cut(rest, hidden)
		if !ok {
			return strings.HasSuffix(asked, rest)
		}
		i := strings.Index(asked, between)
		if i < 0 {
			return false
		}
		asked, rest = asked[i+len(between):], more
	}
}

// window lets through at most signInRequests in any signInWindow.
type window struct {
	mu   sync.Mutex
	sent [signInRequests]time.Time
	next int
}

func (w *window) allow(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if oldest := w.sent[w.next]; !oldest.IsZero() && now.Sub(oldest) < signInWindow {
		return false
	}
	w.sent[w.next] = now
	w.next = (w.next + 1) % signInRequests
	return true
}

// transportOf returns the transport for a request: the one with the client
// certificate only for its hosts, and one for each connection of the tool
// when the scan has to keep them apart. bare leaves out the certificate.
func (p *proxy) transportOf(c *conn, h scope.Host, bare bool) http.RoundTripper {
	certified := !bare && p.certificate != nil && slices.Contains(p.scan.ClientCertificate.Hosts, h)
	if !p.scan.OwnConnections {
		if certified {
			return p.certified
		}
		return p.transport
	}
	c.mu.Lock()
	old := c.own
	if old != nil && old.host == h && old.certified == certified {
		c.mu.Unlock()
		return old.transport
	}
	// One of the tool can be for several hosts, unless it is HTTPS.
	o := &ownConn{host: h, certified: certified, transport: p.newTransport(certified)}
	o.transport.MaxConnsPerHost, o.transport.DisableKeepAlives = 1, c.closed
	o.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// What was signed in went with the first one: the tool has to know.
		if !o.dialled.CompareAndSwap(false, true) {
			return nil, errConnectionEnded
		}
		conn, err := p.dial(ctx, network, address)
		if err != nil {
			o.dialled.Store(false)
			return nil, err
		}
		return &targetConn{Conn: conn, ended: func() { c.targetEnded(o) }}, nil
	}
	c.own = o
	c.mu.Unlock()
	if old != nil {
		old.transport.CloseIdleConnections()
	}
	return o.transport
}

// errConnectionEnded: the target closed the connection that belongs to one of
// the tool.
var errConnectionEnded = errors.New("the connection of the target ended")

// ownConn is the connection with a target of a single connection of the tool.
type ownConn struct {
	host      scope.Host
	certified bool
	transport *http.Transport
	dialled   atomic.Bool
}

// targetConn says when it is closed.
type targetConn struct {
	net.Conn
	once  sync.Once
	ended func()
}

func (t *targetConn) Close() error {
	err := t.Conn.Close()
	t.once.Do(t.ended)
	return err
}

// targetEnded closes the connection of the tool when the one of the target
// ends, as it would see without the gateway. With a request in progress, that
// request finds it out.
func (c *conn) targetEnded(o *ownConn) {
	c.mu.Lock()
	mine := c.own == o && !c.closed
	c.mu.Unlock()
	if mine && !c.busy.Load() {
		go func() { _ = c.Conn.Close() }()
	}
}

// alertOf returns what a target said when it closed the TLS connection, or
// empty. It is one of the fixed texts of Go for each alert.
func alertOf(err error) string {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return ""
	}
	return strings.TrimPrefix(op.Err.Error(), "tls: ")
}

// refusedCertificate says whether an alert is about the client certificate:
// the one that was presented, or the lack of one. Some targets that asked for
// it only say that the handshake failed.
func refusedCertificate(alert string, asked bool) bool {
	return strings.Contains(alert, "certificate") || asked && alert != ""
}

// askedKey is the context key of whether the target asked for a certificate.
type askedKey struct{}

// present returns the client certificate that the target asked for, or none.
func present(cert *tls.Certificate) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if asked, ok := info.Context().Value(askedKey{}).(*atomic.Bool); ok {
			asked.Store(true)
		}
		if cert == nil {
			return &tls.Certificate{}, nil
		}
		return cert, nil
	}
}

// handOver gives the scan's Handover to the first that connects, and to nobody
// else: what comes later in the container, such as a browser with pages of the
// target, does not find it.
func handOver(l net.Listener, secret Secret) {
	defer clear(secret)
	c, err := l.Accept()
	_ = l.Close() // deletes the socket too
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(handoverTimeout))
	_, _ = c.Write(secret)
}

// ReadHandover returns what the worker left for the tool of a scan, whose
// folder is dir. It can be read once.
func ReadHandover(ctx context.Context, dir string) (Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, handoverTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, HandoverSocket))
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	b, err := io.ReadAll(io.LimitReader(c, MaxHandover+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || len(b) > MaxHandover {
		return nil, errors.New("incomplete handover")
	}
	return b, nil
}
