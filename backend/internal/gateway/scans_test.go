package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

func control(t *testing.T, s *Scans) *Control {
	t.Helper()
	path := filepath.Join(tempDir(t), "c.sock")
	l, err := Listen(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return NewControl(path)
}

func valid() Scan {
	return Scan{Mode: Passive, RequestsPerSecond: 10, Scope: scope.Scope{Hosts: []scope.Host{host("app.example.com", 80)}}}
}

func TestControl(t *testing.T) {
	w := newWorld()
	s := w.scans(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	c, id := control(t, s), uuid.New()

	if _, err := c.State(t.Context(), id); !errors.Is(err, ErrScanNotOpen) {
		t.Errorf("state before opening: %v", err)
	}
	scan := valid()
	scan.Approved = []Approval{{host("app.example.com", 80), netip.MustParseAddr("10.0.0.5")}}
	pem, err := c.Open(t.Context(), id, scan)
	if err != nil || !strings.HasPrefix(string(pem), "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("open: %q, %v", pem, err)
	}
	if got := s.open[id].proxy.scan; fmt.Sprint(got) != fmt.Sprint(scan) {
		t.Errorf("the gateway read %v, want %v", got, scan)
	}
	dir := filepath.Join(s.dir, id.String())
	for file, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, ScanSocket): 0o600} {
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v", file, info, err)
		}
	}
	if _, err := c.Open(t.Context(), id, scan); !errors.Is(err, ErrScanOpen) {
		t.Errorf("the same ID: %v", err)
	}

	// Asking keeps it open; not asking for a minute closes it.
	now = now.Add(50 * time.Second)
	if _, err := c.State(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	now = now.Add(50 * time.Second)
	s.sweep()
	if _, err := c.State(t.Context(), id); err != nil {
		t.Errorf("a scan that is asked about: %v", err)
	}
	now = now.Add(Lease)
	s.sweep()
	if _, err := c.Close(t.Context(), id); !errors.Is(err, ErrScanNotOpen) {
		t.Errorf("a forgotten scan: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("its folder is still there: %v", err)
	}

	// Closing twice gives the same, in case the first answer was lost.
	id = uuid.New()
	if _, err := c.Open(t.Context(), id, scan); err != nil {
		t.Fatal(err)
	}
	s.open[id].proxy.record.block("GET", "http://b.example/", ReasonHost)
	if st, err := c.State(t.Context(), id); err != nil || st.BlockedTotal != 1 || st.Blocked != nil {
		t.Errorf("state = %+v, %v", st, err)
	}
	for range 2 {
		if st, err := c.Close(t.Context(), id); err != nil || len(st.Blocked) != 1 {
			t.Errorf("close = %+v, %v", st, err)
		}
	}
	if _, err := c.State(t.Context(), id); !errors.Is(err, ErrScanNotOpen) {
		t.Errorf("state of a closed scan: %v", err)
	}

	// The closed ones do not count.
	for range maxScans {
		if _, err := c.Open(t.Context(), uuid.New(), scan); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Open(t.Context(), uuid.New(), scan); !errors.Is(err, ErrTooManyScans) {
		t.Errorf("one more: %v", err)
	}
}

// A scan that the gateway cannot read opens nothing.
// A login test during a scan: together they send no more than the target takes.
func TestOnePaceForEachTarget(t *testing.T) {
	s := newWorld().scans(t)
	target := uuid.New()
	open := func(target uuid.UUID, perSecond int) uuid.UUID {
		t.Helper()
		scan, id := valid(), uuid.New()
		scan.Target, scan.RequestsPerSecond = target, perSecond
		if _, err := s.Open(t.Context(), id, scan); err != nil {
			t.Fatal(err)
		}
		return id
	}
	shut := func(id uuid.UUID) {
		t.Helper()
		if _, err := s.Close(id); err != nil {
			t.Fatal(err)
		}
	}
	first, second, other := open(target, 10), open(target, 4), open(uuid.New(), 10)
	pace := s.open[first].proxy.limiter
	if s.open[second].proxy.limiter != pace || s.open[other].proxy.limiter == pace {
		t.Error("the limiter is not that of the target")
	}
	if pace.Limit() != 4 {
		t.Errorf("together: %v per second", pace.Limit())
	}
	shut(second)
	if pace.Limit() != 10 {
		t.Errorf("alone again: %v per second", pace.Limit())
	}
	shut(first)
	shut(other)
	if len(s.paces) != 0 {
		t.Errorf("%d limiters left", len(s.paces))
	}
}

func TestOpenInvalid(t *testing.T) {
	s := newWorld().scans(t)
	for name, change := range map[string]func(*Scan){
		"no mode":             func(s *Scan) { s.Mode = "" },
		"no speed":            func(s *Scan) { s.RequestsPerSecond = 0 },
		"too fast":            func(s *Scan) { s.RequestsPerSecond = 51 },
		"no hosts":            func(s *Scan) { s.Scope.Hosts = nil },
		"host in capitals":    func(s *Scan) { s.Scope.Hosts[0].Name = "APP.example.com" },
		"no port":             func(s *Scan) { s.Scope.Hosts[0].Port = 0 },
		"path with a slash":   func(s *Scan) { s.Scope.Excluded = []string{"/admin/"} },
		"path not absolute":   func(s *Scan) { s.Scope.Allowed = []string{"app"} },
		"approval of another": func(s *Scan) { s.Approved = []Approval{{host("b.example", 80), netip.MustParseAddr("10.0.0.5")}} },
		"approval of nothing": func(s *Scan) { s.Approved = []Approval{{Host: host("app.example.com", 80)}} },
	} {
		scan := valid()
		change(&scan)
		if _, err := s.Open(t.Context(), uuid.New(), scan); !errors.Is(err, ErrInvalidScan) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for body, want := range map[string]int{
		`{"mode":"passive","requests_per_second":1,"scope":{"hosts":[{"host":"a.example","port":80}]}}`:              200,
		`{"mode":"passive","requests_per_second":1,"scope":{"hosts":[{"host":"a.example","port":80}]},"new_rule":1}`: 422,
		`{`: 422,
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "PUT", "/scans/"+uuid.NewString(), strings.NewReader(body)))
		if rec.Code != want {
			t.Errorf("%s = %d, want %d", body, rec.Code, want)
		}
	}
	if len(s.open) != 1 {
		t.Errorf("%d scans open", len(s.open))
	}
}

func TestNewScansCleansItsFolder(t *testing.T) {
	dir := tempDir(t)
	if err := os.MkdirAll(filepath.Join(dir, uuid.NewString()), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := NewScans(dir, Network{}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("left: %v, %v", left, err)
	}
}

// What a scan records is bounded, and the total stays exact.
func TestRecordLimits(t *testing.T) {
	r := newRecord(nil, "")
	for i := range maxGroups + 10 {
		r.block("GET", fmt.Sprintf("http://b.example/%d", i), ReasonHost)
	}
	r.block(strings.Repeat("X", 100), "http://b.example/0", ReasonHost)
	r.block("GET", "http://b.example/0", ReasonHost)
	h := host("a.example", 80)
	for i := range maxNotApproved + 10 {
		r.problem(h, ReasonAddressNotApproved, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}))
	}
	st := r.state([]scope.Host{h}, true)
	if len(st.Blocked) != maxGroups || st.BlockedTotal != maxGroups+12 || st.Blocked[0].Count != 2 {
		t.Errorf("%d groups, %d in total, %d in the first", len(st.Blocked), st.BlockedTotal, st.Blocked[0].Count)
	}
	if len(st.Problems) != 1 || len(st.Problems[0].Addresses) != maxNotApproved {
		t.Errorf("problems = %v", st.Problems)
	}
	// What is kept is a copy: a part of a long text would hold all of it.
	long := strings.Repeat("u", maxRecordedURL+1)
	if kept := cut(long, maxRecordedURL); unsafe.StringData(kept) == unsafe.StringData(long) {
		t.Error("the record holds the whole URL")
	}
	r = newRecord(nil, "")
	r.block(strings.Repeat("X", 100), strings.Repeat("u", 5000), ReasonHost)
	if b := r.state(nil, true).Blocked[0]; len(b.Method) != maxMethod || len(b.URL) != maxRecordedURL {
		t.Errorf("method of %d bytes and URL of %d", len(b.Method), len(b.URL))
	}
}
