package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"
)

const (
	// Lease is how long a scan stays open without the worker asking about
	// it, so that the access of a scan does not outlive a stopped worker.
	Lease = time.Minute
	// sweepEvery is how often expired leases are looked for.
	sweepEvery = 5 * time.Second
	maxScans   = 16
	// maxSessions also counts the closed ones that are not forgotten yet.
	maxSessions = 4 * maxScans
	// A handover takes a third more in JSON.
	maxScan = 8 << 20
	// The most that 1,000 groups with long URLs take.
	maxFinalState = 16 << 20
)

var (
	// ErrInvalidScan: a scope that the gateway cannot read. Nothing opens.
	ErrInvalidScan = errors.New("invalid scan")
	// ErrScanOpen: the ID is in use.
	ErrScanOpen = errors.New("scan already open")
	// ErrTooManyScans: maxScans are open, or too many were closed just now.
	ErrTooManyScans = errors.New("too many open scans")
	// ErrScanNotOpen: never opened, closed, or its lease ended.
	ErrScanNotOpen = errors.New("scan not open")
)

// Scans are the open proxies.
type Scans struct {
	dir     string
	root    *os.Root
	network Network
	logger  *slog.Logger
	now     func() time.Time

	mu   sync.Mutex
	open map[uuid.UUID]*session
	// paces has the limiter of each target with something open.
	paces map[uuid.UUID]*rate.Limiter
}

type session struct {
	proxy *proxy // nil once closed
	seen  time.Time
	// final is set when the scan is closed. It is kept until the lease ends,
	// in case the worker did not get the answer.
	final *State
}

// NewScans returns no open scans. dir is only for them: whatever a gateway
// that stopped left there is deleted.
func NewScans(dir string, network Network, logger *slog.Logger) (*Scans, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	old, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range old {
		if err := root.RemoveAll(e.Name()); err != nil {
			return nil, err
		}
	}
	return &Scans{dir: dir, root: root, network: network, logger: logger, now: time.Now, open: map[uuid.UUID]*session{}, paces: map[uuid.UUID]*rate.Limiter{}}, nil
}

// pace returns the limiter of a scan: that of its target, if something else
// is open for it, such as a login test during a scan.
func (s *Scans) pace(scan Scan) *rate.Limiter {
	if l, ok := s.paces[scan.Target]; ok {
		return l
	}
	// No bursts: a target asked for one request per second gets that.
	l := rate.NewLimiter(rate.Limit(scan.RequestsPerSecond), 1)
	if scan.Target != uuid.Nil {
		s.paces[scan.Target] = l
	}
	return l
}

// setPace gives a target the lowest limit of what is open for it: they can
// differ if it was edited in the middle.
func (s *Scans) setPace(target uuid.UUID) {
	l, ok := s.paces[target]
	if !ok {
		return
	}
	lowest := 0
	for _, o := range s.open {
		if o.proxy != nil && o.proxy.scan.Target == target && (lowest == 0 || o.proxy.scan.RequestsPerSecond < lowest) {
			lowest = o.proxy.scan.RequestsPerSecond
		}
	}
	if lowest == 0 {
		delete(s.paces, target)
		return
	}
	l.SetLimit(rate.Limit(lowest))
}

// Open starts the proxy of a scan in its own folder, and returns the
// certificate of the authority that its HTTPS uses. The ID is for one run:
// a scan that starts again needs another.
func (s *Scans) Open(ctx context.Context, id uuid.UUID, scan Scan) ([]byte, error) {
	if err := scan.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidScan, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.open[id]; ok {
		return nil, ErrScanOpen
	}
	running := 0
	for _, o := range s.open {
		if o.final == nil {
			running++
		}
	}
	if running >= maxScans || len(s.open) >= maxSessions {
		return nil, ErrTooManyScans
	}
	dir := id.String()
	if err := s.root.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	l, err := Listen(ctx, filepath.Join(s.dir, dir, ScanSocket))
	if err != nil {
		return nil, errors.Join(err, s.root.RemoveAll(dir))
	}
	var handover net.Listener
	if len(scan.Handover) > 0 {
		if handover, err = Listen(ctx, filepath.Join(s.dir, dir, HandoverSocket)); err != nil {
			return nil, errors.Join(err, l.Close(), s.root.RemoveAll(dir))
		}
	}
	secret := scan.Handover
	scan.Handover = nil
	p, err := newProxy(scan, s.pace(scan), s.network, l, s.logger.With("scan", id))
	if err != nil {
		s.setPace(scan.Target)
		if handover != nil {
			err = errors.Join(err, handover.Close())
		}
		return nil, errors.Join(err, l.Close(), s.root.RemoveAll(dir))
	}
	if handover != nil {
		context.AfterFunc(p.ctx, func() { _ = handover.Close() })
		go handOver(handover, secret)
	}
	s.open[id] = &session{proxy: p, seen: s.now()}
	s.setPace(scan.Target)
	s.logger.Info("scan opened", "scan", id, "mode", string(scan.Mode), "hosts", len(scan.Scope.Hosts), "sign_in_hosts", len(scan.Scope.SignIn))
	return p.authority.pem, nil
}

// State returns what has happened in an open scan, and renews its lease.
func (s *Scans) State(id uuid.UUID) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.open[id]
	if !ok || o.final != nil {
		return State{}, ErrScanNotOpen
	}
	o.seen = s.now()
	return o.proxy.record.state(o.proxy.scan.hosts(), false), nil
}

// Close ends the access of a scan at once, and returns all that happened in
// it. Asked again soon after, it returns the same.
func (s *Scans) Close(id uuid.UUID) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.open[id]
	if !ok {
		return State{}, ErrScanNotOpen
	}
	s.end(id, o)
	return *o.final, nil
}

func (s *Scans) end(id uuid.UUID, o *session) {
	if o.final != nil {
		return
	}
	o.proxy.close()
	if err := s.root.RemoveAll(id.String()); err != nil {
		s.logger.Error("remove the socket of a scan", "scan", id, "error", err)
	}
	final, target := o.proxy.record.state(o.proxy.scan.hosts(), true), o.proxy.scan.Target
	o.proxy, o.final, o.seen = nil, &final, s.now()
	s.setPace(target)
	s.logger.Info("scan closed", "scan", id, "sent", final.Sent, "blocked", final.BlockedTotal)
}

// sweep closes the scans that the worker no longer asks about, and forgets
// the closed ones.
func (s *Scans) sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, o := range s.open {
		if s.now().Sub(o.seen) < Lease {
			continue
		}
		if o.final == nil {
			s.logger.Warn("nobody asked about a scan: closing it", "scan", id)
			s.end(id, o)
		}
		delete(s.open, id)
	}
}

// Run looks after the leases until the context ends, and then closes every
// scan.
func (s *Scans) Run(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.sweep()
		case <-ctx.Done():
			s.mu.Lock()
			defer s.mu.Unlock()
			for id, o := range s.open {
				s.end(id, o)
			}
			return
		}
	}
}

type opened struct {
	Certificate string `json:"certificate"`
}

// Handler answers the worker.
func (s *Scans) Handler() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, do func(r *http.Request, id uuid.UUID) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			id, err := uuid.Parse(r.PathValue("id"))
			if err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxScan)
			out, err := do(r, id)
			if err != nil {
				status := http.StatusInternalServerError
				for _, e := range controlErrors {
					if errors.Is(err, e.err) {
						status = e.status
					}
				}
				s.logger.Warn("control request failed", "method", r.Method, "scan", id, "error", err)
				http.Error(w, http.StatusText(status), status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	handle("PUT /scans/{id}", func(r *http.Request, id uuid.UUID) (any, error) {
		var sent wire
		dec := json.NewDecoder(r.Body)
		// A rule that this gateway does not know must not be left out.
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sent); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidScan, err)
		}
		cert, err := s.Open(r.Context(), id, sent.scan())
		return opened{Certificate: string(cert)}, err
	})
	handle("GET /scans/{id}", func(_ *http.Request, id uuid.UUID) (any, error) { return s.State(id) })
	handle("DELETE /scans/{id}", func(_ *http.Request, id uuid.UUID) (any, error) { return s.Close(id) })
	return mux
}

var controlErrors = []struct {
	err    error
	status int
}{
	{ErrInvalidScan, http.StatusUnprocessableEntity},
	{ErrScanOpen, http.StatusConflict},
	{ErrTooManyScans, http.StatusTooManyRequests},
	{ErrScanNotOpen, http.StatusNotFound},
}

// Control opens and closes the access of scans, from the worker.
type Control struct{ http *http.Client }

// NewControl returns a client of the gateway on its control socket.
func NewControl(socket string) *Control { return &Control{http: onSocket(socket)} }

func (c *Control) call(ctx context.Context, method string, id uuid.UUID, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	resp, err := ask(ctx, c.http, method, "/scans/"+id.String(), body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		for _, e := range controlErrors {
			if resp.StatusCode == e.status {
				return e.err
			}
		}
		return fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxFinalState)).Decode(out); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil
}

// Open gives a scan access to its scope, through the ScanSocket of its
// folder in ScansDir. It returns the certificate, in PEM, that the tool has
// to trust. The access ends when it is closed, or a Lease after the last
// time State was asked for.
func (c *Control) Open(ctx context.Context, id uuid.UUID, scan Scan) ([]byte, error) {
	var out opened
	err := c.call(ctx, http.MethodPut, id, toWire(scan), &out)
	return []byte(out.Certificate), err
}

// State returns what has happened in an open scan, without the groups of
// blocked requests, and renews its lease.
func (c *Control) State(ctx context.Context, id uuid.UUID) (State, error) {
	var out State
	err := c.call(ctx, http.MethodGet, id, nil, &out)
	return out, err
}

// Close ends the access of a scan at once and returns all that happened.
func (c *Control) Close(ctx context.Context, id uuid.UUID) (State, error) {
	var out State
	err := c.call(ctx, http.MethodDelete, id, nil, &out)
	return out, err
}
