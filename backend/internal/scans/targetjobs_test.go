package scans

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
)

// fakeDNS says that the portal has a private address and the rest public ones.
type fakeDNS struct{}

func (fakeDNS) Resolve(_ context.Context, hosts []string) (gateway.Answer, error) {
	out := gateway.Answer{Addresses: map[string][]netip.Addr{}}
	for _, h := range hosts {
		out.Addresses[h] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		if h == portal.Name {
			out.Addresses[h] = []netip.Addr{portalAddress}
		}
	}
	return out, nil
}

var (
	shop          = scope.Host{Name: "shop.example.com", Port: 443}
	portal        = scope.Host{Name: "portal.example.com", Port: 8080}
	portalAddress = netip.MustParseAddr("10.20.4.15")
)

// fakeAccess is the scope-gateway: it keeps what it was asked to open, and
// says what the test wants.
type fakeAccess struct {
	mu                      sync.Mutex
	opened                  []gateway.Scan
	open                    map[uuid.UUID]bool
	closed                  chan uuid.UUID
	state                   gateway.State
	openErr, stateErr, lost error
}

func (a *fakeAccess) Open(_ context.Context, id uuid.UUID, scan gateway.Scan) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.openErr != nil {
		return nil, a.openErr
	}
	a.opened, a.open[id] = append(a.opened, scan), true
	return []byte("certificate"), nil
}

func (a *fakeAccess) State(_ context.Context, id uuid.UUID) (gateway.State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.open[id] {
		return gateway.State{}, gateway.ErrScanNotOpen
	}
	st := a.state
	st.Blocked, st.Pages = nil, nil
	return st, a.stateErr
}

func (a *fakeAccess) Close(_ context.Context, id uuid.UUID) (gateway.State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lost != nil {
		return gateway.State{}, a.lost
	}
	if a.open[id] {
		a.open[id] = false
		select {
		case a.closed <- id:
		default:
		}
	}
	return a.state, nil
}

func (a *fakeAccess) set(change func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change()
}

// targetTool returns the outcome or the error of the test. session is what it
// says while it runs, and codes the numbers of its one-time codes.
type targetTool struct {
	fakeTool
	out     *Outcome
	err     error
	jobs    []ToolJob
	session *engine.Session
	codes   []int64
}

func (t *targetTool) Spec(job ToolJob) (jobs.Spec, error) {
	return jobs.Spec{
		Image: "zap:1", Mounts: []jobs.Mount{{Volume: "scans", Subpath: job.Target.Access.String(), Target: "/scan"}},
		Limits: jobs.Limits{NanoCPUs: 1e9, MemoryBytes: 256 << 20},
	}, nil
}

func (t *targetTool) Parse(_ context.Context, job ToolJob, _ jobs.Result) (Outcome, error) {
	t.jobs = append(t.jobs, job)
	return *t.out, t.err
}

func (t *targetTool) Progress(stdout []byte) (Progress, bool) {
	return Progress{Phase: string(stdout), URLs: 7, Session: t.session}, true
}

func (t *targetTool) Codes([]byte) []int64 { return t.codes }

type targetFixture struct {
	*schedFixture
	targets *targets.Service
	access  *fakeAccess
	tool    *targetTool
	// key is the one of the credentials.
	key *secrets.Box
	// as is the test user of the next scans of scan.
	as *uuid.UUID
	// ticking is the clock while a job runs, which reads it.
	ticking sync.Mutex
}

// tick moves the clock while a job runs.
func (f *targetFixture) tick(d time.Duration) {
	f.ticking.Lock()
	defer f.ticking.Unlock()
	f.clock = f.clock.Add(d)
}

func testKey(t *testing.T, b byte) *secrets.Box {
	t.Helper()
	k, err := secrets.New(slices.Repeat([]byte{b}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newTargetFixture(t *testing.T) *targetFixture {
	t.Helper()
	f := &targetFixture{
		key:          testKey(t, 1),
		schedFixture: newSchedFixture(t), access: &fakeAccess{open: map[uuid.UUID]bool{}, closed: make(chan uuid.UUID, 10)},
		tool: &targetTool{fakeTool: fakeTool{name: "zap", timeout: 4 * time.Hour}, out: &Outcome{Dynamic: &Dynamic{}}},
	}
	f.targets = targets.NewService(f.pool, fakeDNS{})
	f.svc.cfg.OnTargets, f.svc.cfg.Box = []string{"zap"}, f.key
	f.sched = f.scheduler()
	f.box.returns(jobs.Result{}, nil)
	f.access.state = gateway.State{Sent: 12, BlockedTotal: 3}
	return f
}

// scheduler returns one of a worker that has just started.
func (f *targetFixture) scheduler() *Scheduler {
	f.t.Helper()
	s, err := NewTargetScheduler(f.pool, f.box, f.access, f.key, []Tool{f.tool}, SchedulerConfig{Concurrency: 1}, slog.New(slog.DiscardHandler))
	if err != nil {
		f.t.Fatal(err)
	}
	s.watchEvery = 10 * time.Millisecond
	s.now = func() time.Time {
		f.ticking.Lock()
		defer f.ticking.Unlock()
		return f.clock
	}
	return s
}

func (f *targetFixture) add(name string, hosts ...scope.Host) targets.Target {
	f.t.Helper()
	in := targets.Input{
		Name: name, StartURL: "https://" + shop.Name + "/", MaxRequestsPerSec: 10,
		Scope: scope.Scope{Hosts: append([]scope.Host{shop}, hosts...), Excluded: []string{"/logout"}},
	}
	tg, err := f.targets.Add(f.ctx, f.manager, f.project, in, testMeta)
	if err != nil {
		f.t.Fatal(err)
	}
	return tg
}

func (f *targetFixture) authorised(name string, hosts ...scope.Host) targets.Target {
	f.t.Helper()
	tg := f.add(name, hosts...)
	tg, err := f.targets.Authorise(f.ctx, f.manager, f.project, tg.ID, tg.Version, "Contract 14", testMeta)
	if err != nil {
		f.t.Fatal(err)
	}
	return tg
}

// approve approves the address of the portal, and returns its ID.
func (f *targetFixture) approve() uuid.UUID {
	f.t.Helper()
	l, err := f.targets.PrivateAddresses(f.ctx, f.admin, nil, 0)
	if err != nil || len(l.Pending) != 1 {
		f.t.Fatalf("pending: %+v, %v", l, err)
	}
	if _, err := f.targets.Approve(f.ctx, f.admin, l.Pending[0].ID, testMeta); err != nil {
		f.t.Fatal(err)
	}
	return l.Pending[0].ID
}

func (f *targetFixture) launchOn(tg targets.Target, intensity string) Scan {
	f.t.Helper()
	f.clock = f.clock.Add(time.Hour)
	s, err := f.svc.Launch(f.ctx, f.analyst, f.project, Launch{
		Mode: ModeBlackBox, TargetID: &tg.ID, Intensity: intensity, AcceptChanges: intensity == IntensityFull, Tools: []string{"zap"},
	}, testMeta)
	if err != nil {
		f.t.Fatalf("launch: %v", err)
	}
	return s
}

func TestLaunchOnTargetRefusals(t *testing.T) {
	f := newTargetFixture(t)
	ok := f.authorised("shop")
	launch := func(p auth.Principal, change func(*Launch)) error {
		l := Launch{Mode: ModeBlackBox, TargetID: &ok.ID, Intensity: IntensityPassive, Tools: []string{"zap"}}
		change(&l)
		_, err := f.svc.Launch(f.ctx, p, f.project, l, testMeta)
		return err
	}
	same := func(*Launch) {}
	on := func(tg targets.Target) func(*Launch) { return func(l *Launch) { l.TargetID = &tg.ID } }
	upload := f.upload(f.project, "ready")
	for name, c := range map[string]struct {
		change func(*Launch)
		want   error
	}{
		"no target":           {func(l *Launch) { l.TargetID = nil }, ErrInvalid},
		"an upload too":       {func(l *Launch) { l.UploadID = &upload }, ErrInvalid},
		"no intensity":        {func(l *Launch) { l.Intensity = "" }, ErrInvalid},
		"unknown intensity":   {func(l *Launch) { l.Intensity = "extreme" }, ErrInvalid},
		"a tool for code":     {func(l *Launch) { l.Tools = []string{"opengrep"} }, ErrToolUnavailable},
		"code with zap":       {func(l *Launch) { *l = Launch{Mode: ModeSAST, UploadID: &upload, Tools: []string{"zap"}} }, ErrToolUnavailable},
		"code without upload": {func(l *Launch) { *l = Launch{Mode: ModeSAST, Tools: []string{"opengrep"}} }, ErrInvalid},
		"code with a target": {func(l *Launch) {
			l.Mode, l.UploadID, l.Intensity, l.Tools = ModeSAST, &upload, "", []string{"opengrep"}
		}, ErrInvalid},
		"code with a target version": {func(l *Launch) {
			*l = Launch{Mode: ModeSAST, UploadID: &upload, TargetVersion: &ok.Version, Tools: []string{"opengrep"}}
		}, ErrInvalid},
		"another version": {func(l *Launch) { l.TargetVersion = new(ok.Version + 1) }, targets.ErrChanged},
		"code with intensity": {func(l *Launch) {
			l.Mode, l.UploadID, l.TargetID, l.Tools = ModeSAST, &upload, nil, []string{"opengrep"}
		}, ErrInvalid},
		"full, not confirmed":  {func(l *Launch) { l.Intensity = IntensityFull }, ErrNotConfirmed},
		"unknown target":       {func(l *Launch) { l.TargetID = new(uuid.New()) }, targets.ErrNotFound},
		"not authorised":       {on(f.add("new")), targets.ErrNotAuthorised},
		"address not approved": {on(f.authorised("portal", portal)), targets.ErrNotApproved},
	} {
		wantErr(t, name, launch(f.analyst, c.change), c.want)
	}
	wantErr(t, "viewer", launch(f.viewer, same), projects.ErrForbidden)
	wantErr(t, "outsider", launch(f.outsider, same), projects.ErrNotFound)
	// The target of another project does not exist here (SEC-31).
	_, err := f.svc.Launch(f.ctx, f.outsider, f.other, Launch{Mode: ModeBlackBox, TargetID: &ok.ID, Intensity: IntensityPassive, Tools: []string{"zap"}}, testMeta)
	wantErr(t, "another project's target", err, targets.ErrNotFound)

	unchecked := f.authorised("old")
	if _, err := f.pool.Exec(f.ctx, `UPDATE target_hosts SET checked_at = NULL, resolved = false WHERE target_id = $1`, unchecked.ID); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "never looked up", launch(f.analyst, on(unchecked)), targets.ErrNotChecked)
	if n := len(f.audit(f.project)); n != 0 {
		t.Errorf("%d audit events", n)
	}
	for _, p := range []auth.Principal{f.analyst, f.manager, f.admin} {
		if err := launch(p, same); err != nil {
			t.Errorf("%s: %v", p.Username, err)
		}
	}
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "archived", launch(f.manager, same), projects.ErrArchived)
}

func TestScanKeepsItsTarget(t *testing.T) {
	f := newTargetFixture(t)
	tg := f.authorised("shop")
	s := f.launchOn(tg, IntensityFull)
	want := TargetCopy{
		ID: tg.ID, Name: "shop", StartURL: tg.StartURL, Scope: tg.Scope, MaxRequestsPerSec: 10,
		Authorisation: Authorisation{
			ID: tg.Authorisation.ID, Reference: "Contract 14", RecordedBy: User{ID: f.manager.UserID, Username: "manager"}, RecordedAt: tg.Authorisation.RecordedAt,
		},
	}
	check := func(step string, s Scan) {
		t.Helper()
		if s.Target == nil {
			t.Fatalf("%s: %+v", step, s)
		}
		got := *s.Target
		if !got.Authorisation.RecordedAt.Equal(want.Authorisation.RecordedAt) {
			t.Errorf("%s: recorded at %v", step, got.Authorisation.RecordedAt)
		}
		got.Authorisation.RecordedAt = want.Authorisation.RecordedAt
		if !slices.Equal(got.Scope.Hosts, want.Scope.Hosts) || !slices.Equal(got.Scope.Excluded, want.Scope.Excluded) || len(got.Scope.Allowed) != 0 {
			t.Errorf("%s: scope %+v", step, got.Scope)
		}
		got.Scope = want.Scope
		if !reflect.DeepEqual(got, want) || s.Intensity != IntensityFull || s.Mode != ModeBlackBox || s.UploadFileName != "" {
			t.Errorf("%s: %+v, want %+v", step, got, want)
		}
	}
	check("launched", s)
	events := f.audit(f.project)
	if len(events) != 1 {
		t.Fatalf("%d audit events", len(events))
	}
	if d := details(t, events[0]); d["target_id"] != tg.ID.String() || d["target_name"] != "shop" || d["intensity"] != "full" ||
		d["authorisation_id"] != tg.Authorisation.ID.String() || d["mode"] != "black_box" || d["upload_id"] != nil {
		t.Errorf("audit = %v", d)
	}

	// It is in use, but it can be edited: the scan does not notice.
	wantErr(t, "delete while queued", f.targets.Delete(f.ctx, f.manager, f.project, tg.ID, testMeta), targets.ErrInUse)
	in := tg.Input
	in.Name, in.MaxRequestsPerSec, in.Scope = "changed", 50, scope.Scope{Hosts: []scope.Host{shop, {Name: "other.example.com", Port: 443}}}
	if _, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, true, testMeta); err != nil {
		t.Fatal(err)
	}
	check("target changed", f.get(s.ID))
	f.sched.Process(f.ctx, f.claim())
	if len(f.access.opened) != 1 {
		t.Fatal("not opened")
	}
	if g := f.access.opened[0]; g.Mode != gateway.Full || g.RequestsPerSecond != 10 || !slices.Equal(g.Scope.Hosts, tg.Scope.Hosts) ||
		!slices.Equal(g.Scope.Excluded, []string{"/logout"}) || len(g.Approved) != 0 {
		t.Errorf("opened %+v", g)
	}
	if err := f.targets.Delete(f.ctx, f.manager, f.project, tg.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	check("target deleted", f.get(s.ID))
	all := f.scans(f.viewer, &f.project, Filter{Modes: []string{ModeBlackBox}})
	if all.Total != 1 || all.Scans[0].Target == nil {
		t.Errorf("by mode: %+v", all)
	}
	if all = f.scans(f.viewer, &f.project, Filter{Modes: []string{ModeSAST}}); all.Total != 0 || len(all.Scans) != 0 {
		t.Errorf("by the other mode: %+v", all)
	}
}

func TestScansOfTarget(t *testing.T) {
	f := newTargetFixture(t)
	shopTarget, lab := f.authorised("shop"), f.authorised("lab")
	last := func(p auth.Principal, id uuid.UUID) *targets.Scan {
		t.Helper()
		tg, err := f.targets.Get(f.ctx, p, f.project, id)
		if err != nil {
			t.Fatal(err)
		}
		return tg.LastScan
	}
	if got := last(f.viewer, shopTarget.ID); got != nil {
		t.Errorf("never scanned: %+v", got)
	}
	first := f.launchOn(shopTarget, IntensityPassive)
	other := f.launchOn(lab, IntensityPassive)
	second := f.launchOn(shopTarget, IntensityPassive)
	list, err := f.targets.List(f.ctx, f.viewer, f.project)
	if err != nil {
		t.Fatal(err)
	}
	want := map[uuid.UUID]Scan{shopTarget.ID: second, lab.ID: other}
	if len(list) != len(want) {
		t.Fatalf("targets: %+v", list)
	}
	for _, tg := range list {
		if w := want[tg.ID]; tg.LastScan == nil || tg.LastScan.ID != w.ID || int64(tg.LastScan.Number) != int64(w.Number) || !tg.LastScan.CreatedAt.Equal(w.CreatedAt) {
			t.Errorf("last scan of %s: %+v", tg.Name, tg.LastScan)
		}
	}

	of := func(p auth.Principal, project uuid.UUID, id uuid.UUID) []uuid.UUID {
		t.Helper()
		l := f.scans(p, &project, Filter{TargetID: &id})
		if int(l.Total) != len(l.Scans) {
			t.Errorf("total %d of %d", l.Total, len(l.Scans))
		}
		ids := []uuid.UUID{}
		for _, s := range l.Scans {
			ids = append(ids, s.ID)
		}
		return ids
	}
	for name, p := range map[string]auth.Principal{"viewer": f.viewer, "analyst": f.analyst, "manager": f.manager, "admin": f.admin} {
		if got := of(p, f.project, shopTarget.ID); !slices.Equal(got, []uuid.UUID{second.ID, first.ID}) {
			t.Errorf("%s: %v", name, got)
		}
	}
	// The target of another project gives nothing of it.
	if got := of(f.outsider, f.other, shopTarget.ID); len(got) != 0 {
		t.Errorf("from another project: %v", got)
	}
	if _, err := f.svc.List(f.ctx, f.outsider, f.project, Filter{TargetID: &shopTarget.ID}); err == nil {
		t.Error("an outsider listed the scans")
	}
}

func TestTargetJobOutcomes(t *testing.T) {
	one := []Finding{sampleDAST()}
	start := func(why gateway.Reason) []gateway.Problem { return []gateway.Problem{{Host: shop, Reason: why}} }
	other := []gateway.Problem{{Host: portal, Reason: gateway.ReasonCertificate}}
	for name, c := range map[string]struct {
		out      Outcome
		err      error
		res      jobs.Result
		problems []gateway.Problem
		want     string // reason, or done
		findings int    // -1: not kept
		partial  bool
	}{
		"done":                         {out: Outcome{Findings: one, Dynamic: &Dynamic{URLs: 5}}, want: "done", findings: 1},
		"out of time":                  {out: Outcome{Findings: one, Dynamic: &Dynamic{URLs: 5, Partial: JobFailTimeout}}, want: JobFailTimeout, findings: 1, partial: true},
		"out of time without findings": {out: Outcome{Dynamic: &Dynamic{URLs: 5, Partial: JobFailTimeout}}, want: JobFailTimeout, partial: true},
		"out of space":                 {out: Outcome{Findings: one, Dynamic: &Dynamic{Partial: JobFailOutOfMemory}}, want: JobFailOutOfMemory, findings: -1},
		"zap stopped answering":        {out: Outcome{Findings: one, Dynamic: &Dynamic{Partial: JobFailToolError}}, want: JobFailToolError, findings: -1},
		"stopped by docker's limit":    {res: jobs.Result{TimedOut: true}, want: JobFailTimeout, findings: -1},
		"bad output":                   {err: errors.New("no end"), want: JobFailToolError, findings: -1},
		"too much output":              {err: ErrOutputTooLarge, want: JobFailOutputTooLarge, findings: -1},
		"output of a tool for code":    {out: Outcome{Findings: one}, want: JobFailToolError, findings: -1},
		"no answer":                    {out: Outcome{Dynamic: &Dynamic{Unreached: "unreachable"}}, problems: start(gateway.ReasonUnreachable), want: JobFailUnreachable, findings: -1},
		"unknown name":                 {out: Outcome{Dynamic: &Dynamic{Unreached: "unresolved"}}, problems: start(gateway.ReasonUnresolved), want: JobFailUnreachable, findings: -1},
		"bad certificate":              {out: Outcome{Dynamic: &Dynamic{Unreached: "invalid_certificate"}}, problems: start(gateway.ReasonCertificate), want: JobFailCertificate, findings: -1},
		"the certificate of another":   {out: Outcome{Dynamic: &Dynamic{Unreached: "invalid_certificate"}}, problems: other, want: JobFailUnreachable, findings: -1},
		"another did not answer":       {out: Outcome{Findings: one, Dynamic: &Dynamic{}}, problems: other, want: "done", findings: 1},
		"address of whisker":           {out: Outcome{Findings: one, Dynamic: &Dynamic{}}, problems: start(gateway.ReasonAddress), want: JobFailAddress, findings: -1},
		// Docker says it too when only a browser was killed.
		"a browser out of memory": {out: Outcome{Findings: one, Dynamic: &Dynamic{}}, res: jobs.Result{OOMKilled: true}, want: "done", findings: 1},
		"zap out of memory":       {err: errors.New("no end"), res: jobs.Result{OOMKilled: true}, want: JobFailOutOfMemory, findings: -1},
		"killed":                  {res: jobs.Result{OOMKilled: true, ExitCode: 137}, want: JobFailOutOfMemory, findings: -1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTargetFixture(t)
			s := f.launchOn(f.authorised("shop", portalApproved(f)...), IntensityPassive)
			*f.tool.out, f.tool.err = c.out, c.err
			f.box.returns(c.res, nil)
			f.access.state.Problems = c.problems
			f.access.state.Blocked = []gateway.Blocked{
				{Method: "GET", URL: "https://cdn.example.com/a.js", Reason: gateway.ReasonHost, Count: 2},
				{URL: "", Reason: gateway.ReasonMalformed, Count: 1},
			}
			f.access.state.StartError = 403
			f.sched.Process(f.ctx, f.claim())
			got := f.get(s.ID)
			j := got.Jobs[0]
			status, reason := StatusFailed, c.want
			if c.want == "done" {
				status, reason = StatusDone, ""
			}
			if j.Status != status || (reason != "" && (j.FailReason == nil || *j.FailReason != reason)) || j.Partial != c.partial || got.Status != status {
				t.Fatalf("scan %+v, job %+v, reason %v", got, j, deref(j.FailReason))
			}
			if kept := c.findings >= 0; (j.Findings != nil) != kept || (kept && int(*j.Findings) != c.findings) || f.countFindings(s.ID) != max(c.findings, 0) {
				t.Errorf("findings %v, %d stored", deref(j.Findings), f.countFindings(s.ID))
			}
			if j.Requests == nil || *j.Requests != (Requests{Sent: 12, Blocked: 3}) {
				t.Errorf("requests = %+v", j.Requests)
			}
			if j.StartError == nil || *j.StartError != 403 {
				t.Errorf("start error = %v", deref(j.StartError))
			}
			if f.access.opened[0].Start != got.Target.StartURL {
				t.Errorf("start URL = %q", f.access.opened[0].Start)
			}
			if c.partial && (j.URLs == nil || *j.URLs != 5) {
				t.Errorf("URLs = %v", deref(j.URLs))
			}
			page, err := f.svc.BlockedRequests(f.ctx, f.viewer, f.project, s.ID, nil, 50, 0)
			if err != nil || page.Total != 2 || page.Requests[0] != (Blocked{"GET", "https://cdn.example.com/a.js", "host_not_allowed", 2}) {
				t.Errorf("blocked = %+v, %v", page, err)
			}
			if f.access.open[f.box.access()] {
				t.Error("the access is still open")
			}
		})
	}
}

// portalApproved is the portal, whose address is approved for every target
// that the test adds.
func portalApproved(f *targetFixture) []scope.Host {
	f.t.Helper()
	if _, err := f.pool.Exec(f.ctx, `CREATE FUNCTION approve() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			NEW.status := 'approved'; NEW.decided_by := NEW.requested_by; NEW.decided_at := NEW.requested_at; RETURN NEW; END $$;
		CREATE TRIGGER approve BEFORE INSERT ON target_addresses FOR EACH ROW EXECUTE FUNCTION approve()`); err != nil {
		f.t.Fatal(err)
	}
	return []scope.Host{portal}
}

func deref[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

// access is the one of the last job that ran.
func (s *fakeSandbox) access() uuid.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uuid.MustParse(s.runs[len(s.runs)-1].Mounts[0].Subpath)
}

// running makes the job run until it is stopped, and process handles it.
func (f *targetFixture) running(job ToolJob) (stopped <-chan struct{}) {
	f.t.Helper()
	started, done := make(chan jobs.Spec, 1), make(chan struct{})
	f.box.mu.Lock()
	f.box.run = func(ctx context.Context, spec jobs.Spec) (jobs.Result, error) {
		started <- spec
		<-ctx.Done()
		return jobs.Result{}, ctx.Err()
	}
	f.box.mu.Unlock()
	sched := f.sched
	go func() {
		defer close(done)
		sched.Process(f.ctx, job)
	}()
	spec := <-started
	spec.Watch([]byte("crawling"))
	return done
}

func wait(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: nothing happened", what)
	}
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 1000 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: nothing happened", what)
}

func TestProgressAndCancel(t *testing.T) {
	f := newTargetFixture(t)
	s := f.launchOn(f.authorised("shop"), IntensityPassive)
	f.access.state.Blocked = []gateway.Blocked{{Method: "POST", URL: "https://shop.example.com/a\x00" + strings.Repeat("ñ", 1200), Reason: gateway.ReasonMethod, Count: 3}}
	done := f.running(f.claim())
	until(t, "progress", func() bool {
		j := f.get(s.ID).Jobs[0]
		return j.Phase != nil && *j.Phase == "crawling" && *j.URLs == 7 && j.Requests != nil && *j.Requests == Requests{Sent: 12, Blocked: 3}
	})
	f.access.set(func() { f.access.state.Sent = 20 })
	if _, err := f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	wait(t, "cancel", done)
	if len(f.access.closed) != 1 {
		t.Errorf("closed %d times", len(f.access.closed))
	}
	got := f.get(s.ID)
	if j := got.Jobs[0]; got.Status != StatusCancelled || j.Status != StatusCancelled || j.Requests.Sent != 20 || j.Findings != nil {
		t.Errorf("after cancelling: %+v", got)
	}
	page, err := f.svc.BlockedRequests(f.ctx, f.viewer, f.project, s.ID, nil, 50, 0)
	if err != nil || page.Total != 1 || len(page.Requests[0].URL) > MaxURL || !strings.Contains(page.Requests[0].URL, "a\uFFFD") {
		t.Errorf("blocked = %+v, %v", page, err)
	}
}

// The traffic stops when the scan is cancelled, and not when Docker removes
// the container.
func TestCancelStopsTheTrafficFirst(t *testing.T) {
	f := newTargetFixture(t)
	s := f.launchOn(f.authorised("shop"), IntensityPassive)
	release := make(chan struct{})
	f.box.run = func(context.Context, jobs.Spec) (jobs.Result, error) {
		<-release
		return jobs.Result{}, context.Canceled
	}
	done := make(chan struct{})
	job := f.claim()
	go func() { defer close(done); f.sched.Process(f.ctx, job) }()
	until(t, "open", func() bool { f.access.mu.Lock(); defer f.access.mu.Unlock(); return len(f.access.opened) == 1 })
	if _, err := f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.access.closed:
	case <-time.After(10 * time.Second):
		t.Error("the access is open while the container ends")
	}
	close(release)
	wait(t, "the end", done)
}

func TestRevokingAnApprovalCancelsItsScans(t *testing.T) {
	f := newTargetFixture(t)
	tg, other := f.authorised("portal", portal), f.authorised("shop")
	id := f.approve()
	running, queued, unrelated := f.launchOn(tg, IntensityPassive), f.launchOn(tg, IntensityPassive), f.launchOn(other, IntensityPassive)
	done := f.running(f.claim())
	if g := f.access.opened[0]; len(g.Approved) != 1 || g.Approved[0] != (gateway.Approval{Host: portal, Address: portalAddress}) {
		t.Errorf("approved = %+v", g.Approved)
	}
	if _, err := f.targets.Revoke(f.ctx, f.admin, id, testMeta); err != nil {
		t.Fatal(err)
	}
	wait(t, "revoke", done)
	for _, s := range []Scan{running, queued} {
		if got := f.get(s.ID); got.Status != StatusCancelled || got.CancelledBy == nil || *got.CancelledBy != f.admin.UserID || got.Jobs[0].Status != StatusCancelled {
			t.Errorf("scan %d: %+v", s.Number, got)
		}
	}
	if got := f.get(unrelated.ID); got.Status != StatusQueued {
		t.Errorf("a scan of another target: %+v", got)
	}
	cancelled := 0
	for _, e := range f.audit(f.project) {
		if e.Action == "scan_cancelled" {
			cancelled++
		}
	}
	if cancelled != 2 {
		t.Errorf("%d cancellations in the audit log", cancelled)
	}
	_, err := f.svc.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeBlackBox, TargetID: &tg.ID, Intensity: IntensityPassive, Tools: []string{"zap"}}, testMeta)
	wantErr(t, "launch after revoking", err, targets.ErrNotApproved)
}

// Black box scans do not sign in: a sign-in host is not theirs to reach, and
// what is decided about it does not touch them (F-008).
func TestBlackBoxScansLeaveSignInHostsOut(t *testing.T) {
	f := newTargetFixture(t)
	update := func(tg targets.Target, hosts, signIn []scope.Host) targets.Target {
		t.Helper()
		in := tg.Input
		in.Scope.Hosts, in.Scope.SignIn = hosts, signIn
		tg, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, true, testMeta)
		if err != nil {
			t.Fatal(err)
		}
		if tg, err = f.targets.Authorise(f.ctx, f.manager, f.project, tg.ID, tg.Version, "", testMeta); err != nil {
			t.Fatal(err)
		}
		return tg
	}
	tg := update(f.add("shop"), []scope.Host{shop}, []scope.Host{portal})
	s := f.launchOn(tg, IntensityPassive) // with its address waiting
	if len(s.Target.Scope.SignIn) != 0 {
		t.Errorf("copy = %+v", s.Target.Scope)
	}
	id := f.approve()
	f.sched.Process(f.ctx, f.claim())
	if g := f.access.opened[0]; !slices.Equal(g.Scope.Hosts, []scope.Host{shop}) || len(g.Scope.SignIn) != 0 || len(g.Approved) != 0 {
		t.Errorf("opened %+v", g)
	}
	queued := f.launchOn(tg, IntensityPassive)
	if _, err := f.targets.Revoke(f.ctx, f.admin, id, testMeta); err != nil {
		t.Fatal(err)
	}
	if got := f.get(queued.ID); got.Status != StatusQueued {
		t.Errorf("revoking a sign-in host: %+v", got)
	}

	// A scan from when it was an allowed host still attacks it.
	both := f.authorised("both", portal)
	id = f.approve()
	old := f.launchOn(both, IntensityPassive)
	both = update(both, []scope.Host{shop}, []scope.Host{portal})
	later := f.launchOn(both, IntensityPassive)
	if _, err := f.targets.Revoke(f.ctx, f.admin, id, testMeta); err != nil {
		t.Fatal(err)
	}
	if a, b := f.get(old.ID).Status, f.get(later.ID).Status; a != StatusCancelled || b != StatusQueued {
		t.Errorf("old %s, later %s", a, b)
	}
}

// What a scan launched while the host was an allowed one may do once the host
// is only for signing in: use the approval it had, never one to sign in.
func TestApprovalsToSignInAreNotToTest(t *testing.T) {
	for name, approvedBefore := range map[string]bool{"approved to test": true, "approved to sign in": false} {
		t.Run(name, func(t *testing.T) {
			f := newTargetFixture(t)
			tg := f.authorised("both", portal)
			id := f.approve()
			s := f.launchOn(tg, IntensityFull)
			in := tg.Input
			in.Scope.Hosts, in.Scope.SignIn = []scope.Host{shop}, []scope.Host{portal}
			tg, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, false, testMeta)
			if err != nil {
				t.Fatal(err)
			}
			if !approvedBefore {
				// As if its address had appeared after the scan was launched.
				if _, err := f.pool.Exec(f.ctx, "UPDATE target_addresses SET status = 'pending', decided_by = NULL, decided_at = NULL WHERE id = $1", id); err != nil {
					t.Fatal(err)
				}
				f.approve()
			}
			f.sched.Process(f.ctx, f.claim())
			g := f.access.opened[0]
			if want := map[bool]int{true: 1, false: 0}[approvedBefore]; len(g.Approved) != want || !slices.Contains(g.Scope.Hosts, portal) {
				t.Errorf("scan %d opened %+v", s.Number, g)
			}
		})
	}
}

func TestNewAddressStopsTheScan(t *testing.T) {
	f := newTargetFixture(t)
	tg := f.authorised("shop")
	s := f.launchOn(tg, IntensityPassive)
	done := f.running(f.claim())
	moved := netip.MustParseAddr("192.168.1.9")
	f.access.set(func() {
		f.access.state.Problems = []gateway.Problem{{Host: shop, Reason: gateway.ReasonAddressNotApproved, Addresses: []netip.Addr{moved}}}
	})
	wait(t, "new address", done)
	if j := f.get(s.ID).Jobs[0]; j.Status != StatusFailed || *j.FailReason != JobFailAddress {
		t.Fatalf("job %+v", j)
	}
	l, err := f.targets.PrivateAddresses(f.ctx, f.admin, nil, 0)
	if err != nil || len(l.Pending) != 1 || l.Pending[0].Address != moved || l.Pending[0].Host != shop || l.Pending[0].RequestedBy.Username != "analyst" {
		t.Fatalf("asked for %+v, %v", l.Pending, err)
	}
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	last := all[len(all)-1]
	if d := details(t, last); last.Action != "private_address_requested" || last.ActorUserID != nil || d["scan_id"] != s.ID.String() || d["address"] != moved.String() {
		t.Errorf("audit = %s %v", last.Action, d)
	}
	// Nobody approved it, so the next one is refused at once.
	_, err = f.svc.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeBlackBox, TargetID: &tg.ID, Intensity: IntensityPassive, Tools: []string{"zap"}}, testMeta)
	wantErr(t, "launch again", err, targets.ErrNotApproved)
	if n, err := targets.AskForFound(f.ctx, f.pool, targets.Found{
		ProjectID: f.project, TargetID: tg.ID, ScanID: s.ID, LaunchedBy: f.analyst.UserID, Host: shop, Addresses: []netip.Addr{moved},
	}, f.clock); err != nil || n != 0 {
		t.Errorf("asked again: %d, %v", n, err)
	}
}

func TestWorkerRestart(t *testing.T) {
	f := newTargetFixture(t)
	s := f.launchOn(f.authorised("shop"), IntensityPassive)
	old := f.claim()
	f.noClaim()
	// While its worker says that it goes on, nobody takes it.
	done := f.running(old)
	f.tick(time.Hour)
	until(t, "still there", func() bool { return f.jobRow(s.ID, "zap").SeenAt.Equal(f.clock) })
	f.noClaim()
	// It was wrong to think that the worker was gone, so it has to stop.
	f.tick(time.Minute)
	if _, err := f.pool.Exec(f.ctx, `UPDATE scan_jobs SET started_at = $1`, f.clock.Add(-10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	wait(t, "taken over", done)
	if j := f.jobRow(s.ID, "zap"); j.Status != "running" || f.get(s.ID).Status != StatusRunning {
		t.Fatalf("job %+v", j)
	}
	f.sched = f.scheduler()
	f.clock = f.clock.Add(unseenFor + time.Second)
	again := f.claim()
	if again.ID != old.ID || f.jobRow(s.ID, "zap").Phase != nil {
		t.Fatalf("claimed %+v", again)
	}
	f.box.returns(jobs.Result{}, nil)
	f.box.leftovers[again.ID.String()] = 1
	f.sched.Process(f.ctx, again)
	if got := f.get(s.ID); got.Status != StatusDone || len(f.box.leftovers) != 0 {
		t.Errorf("after the restart: %+v", got)
	}
}

func TestGatewayProblemsRequeue(t *testing.T) {
	down := fmt.Errorf("%w: no socket", gateway.ErrUnavailable)
	for name, c := range map[string]struct {
		change func(f *targetFixture)
		failed string
	}{
		"down":                {change: func(f *targetFixture) { f.access.openErr = down }},
		"too many scans":      {change: func(f *targetFixture) { f.access.openErr = gateway.ErrTooManyScans }},
		"refuses the scope":   {change: func(f *targetFixture) { f.access.openErr = gateway.ErrInvalidScan }, failed: JobFailToolError},
		"stopped meanwhile":   {change: func(f *targetFixture) { f.access.lost = gateway.ErrScanNotOpen }},
		"stopped at the end":  {change: func(f *targetFixture) { f.access.lost = down }},
		"networks not known":  {change: func(f *targetFixture) { unreached(f, gateway.ReasonGateway) }},
		"docker down":         {change: func(f *targetFixture) { f.box.returns(jobs.Result{}, jobs.ErrDocker) }},
		"job cannot be built": {change: func(f *targetFixture) { f.box.returns(jobs.Result{}, errors.New("no limits")) }, failed: JobFailToolError},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTargetFixture(t)
			s := f.launchOn(f.authorised("shop"), IntensityPassive)
			c.change(f)
			f.sched.Process(f.ctx, f.claim())
			j := f.jobRow(s.ID, "zap")
			if c.failed != "" {
				if j.Status != "failed" || *j.FailReason != c.failed {
					t.Fatalf("job %+v", j)
				}
				return
			}
			if j.Status != "queued" || !j.RunAfter.Equal(f.clock.Add(time.Minute)) || f.countFindings(s.ID) != 0 {
				t.Fatalf("job %+v", j)
			}
			f.noClaim()
			f.clock = f.clock.Add(time.Minute)
			f.access.openErr, f.access.lost, f.access.state.Problems = nil, nil, nil
			*f.tool.out = Outcome{Dynamic: &Dynamic{}}
			f.box.returns(jobs.Result{}, nil)
			f.sched.Process(f.ctx, f.claim())
			if got := f.get(s.ID); got.Status != StatusDone {
				t.Fatalf("after it came back: %+v", got)
			}
		})
	}
}

func unreached(f *targetFixture, why gateway.Reason) {
	f.access.state.Problems = []gateway.Problem{{Host: shop, Reason: why}}
	*f.tool.out = Outcome{Dynamic: &Dynamic{Unreached: string(why)}}
}

// The gateway ends the access of a running scan, for example because it
// started again.
func TestAccessLostWhileRunning(t *testing.T) {
	f := newTargetFixture(t)
	s := f.launchOn(f.authorised("shop"), IntensityPassive)
	done := f.running(f.claim())
	f.access.set(func() { clear(f.access.open); f.access.lost = gateway.ErrScanNotOpen })
	wait(t, "lost", done)
	if j := f.jobRow(s.ID, "zap"); j.Status != "queued" {
		t.Errorf("job %+v", j)
	}
}

func TestShutdownRequeuesTargetJobs(t *testing.T) {
	f := newTargetFixture(t)
	s := f.launchOn(f.authorised("shop"), IntensityPassive)
	var stop context.CancelFunc
	root := f.ctx
	f.ctx, stop = context.WithCancel(root)
	done := f.running(f.claim())
	for deadline := time.Now().Add(5 * time.Second); f.jobRow(s.ID, "zap").Phase == nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no progress")
		}
	}
	stop()
	wait(t, "stop", done)
	f.ctx = root
	if j := f.jobRow(s.ID, "zap"); j.Status != "queued" || j.Phase != nil || j.Urls != nil || j.RequestsSent != nil || !j.RunAfter.Equal(f.clock) || len(f.access.closed) != 1 {
		t.Errorf("job %+v, closed %d", j, len(f.access.closed))
	}
}

func TestTargetsTakeTurns(t *testing.T) {
	f := newTargetFixture(t)
	a, b := f.authorised("a"), f.authorised("b")
	code := f.launch(f.upload(f.project, "ready"), "opengrep")
	first, second, other := f.launchOn(a, IntensityPassive), f.launchOn(a, IntensityPassive), f.launchOn(b, IntensityPassive)
	j := f.claim()
	if k := f.claim(); j.ScanID != first.ID || k.ScanID != other.ID {
		t.Fatalf("claimed %v and %v", j.ScanID, k.ScanID)
	}
	f.noClaim()
	f.sched.Process(f.ctx, j)
	if j = f.claim(); j.ScanID != second.ID {
		t.Errorf("then %v", j.ScanID)
	}
	// Each scheduler has its own queue.
	onCode, err := NewScheduler(f.pool, f.box, []Tool{fakeTool{name: "opengrep", timeout: time.Minute}}, SchedulerConfig{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if j, ok, err := onCode.Claim(f.ctx); err != nil || !ok || j.ScanID != code.ID || j.CodeVolume != docker.CodeVolumeName(code.UploadID) {
		t.Errorf("code: %+v, %v, %v", j, ok, err)
	}
	if _, err := NewTargetScheduler(f.pool, f.box, nil, nil, nil, SchedulerConfig{}, nil); err == nil {
		t.Error("a scheduler without a gateway")
	}
}

func TestBlockedRequests(t *testing.T) {
	f := newTargetFixture(t)
	s := f.launchOn(f.authorised("shop"), IntensityPassive)
	for i := range 5 {
		why := gateway.ReasonHost
		if i%2 == 1 {
			why = gateway.ReasonPath
		}
		f.access.state.Blocked = append(f.access.state.Blocked, gateway.Blocked{Method: "GET", URL: fmt.Sprintf("http://x.example/%d", i), Reason: why, Count: int64(i + 1)})
	}
	f.sched.Process(f.ctx, f.claim())
	list := func(reasons []string, limit, offset int32) string {
		t.Helper()
		page, err := f.svc.BlockedRequests(f.ctx, f.viewer, f.project, s.ID, reasons, limit, offset)
		if err != nil {
			t.Fatal(err)
		}
		var urls []string
		for _, r := range page.Requests {
			urls = append(urls, strings.TrimPrefix(r.URL, "http://x.example/"))
		}
		return fmt.Sprintf("%s of %d, %s", strings.Join(urls, " "), page.Total, strings.Join(page.Reasons, " "))
	}
	for _, c := range []struct {
		reasons       []string
		limit, offset int32
		want          string
	}{
		{nil, 50, 0, "0 1 2 3 4 of 5"}, {nil, 2, 2, "2 3 of 5"}, {[]string{"path_not_allowed"}, 50, 0, "1 3 of 2"},
		{[]string{"path_not_allowed", "host_not_allowed"}, 1, 0, "0 of 5"}, {[]string{"malformed"}, 50, 0, " of 0"},
	} {
		if got, want := list(c.reasons, c.limit, c.offset), c.want+", host_not_allowed path_not_allowed"; got != want {
			t.Errorf("%v %d+%d = %q, want %q", c.reasons, c.offset, c.limit, got, want)
		}
	}
	_, err := f.svc.BlockedRequests(f.ctx, f.outsider, f.project, s.ID, nil, 50, 0)
	wantErr(t, "outsider", err, projects.ErrNotFound)
	_, err = f.svc.BlockedRequests(f.ctx, f.outsider, f.other, s.ID, nil, 50, 0)
	wantErr(t, "through another project", err, ErrNotFound)
	code := f.launch(f.upload(f.project, "ready"), "opengrep")
	if page, err := f.svc.BlockedRequests(f.ctx, f.viewer, f.project, code.ID, nil, 50, 0); err != nil || page.Total != 0 || page.Requests == nil || page.Reasons == nil {
		t.Errorf("of code: %+v, %v", page, err)
	}
}

// at is a finding of a rule, in the URLs given.
func at(rule string, passive bool, urls ...string) Finding {
	f := sampleDAST()
	f.RuleID = rule
	f.HTTP = &HTTP{
		Method: "GET", URL: urls[0], Passive: passive, URLs: urls, URLTotal: len(urls) + 2, Evidence: "<b>",
		Request:  HTTPMessage{Text: "GET / HTTP/1.1"},
		Response: HTTPMessage{Text: "HTTP/1.1 200 OK", Cut: true, BinaryType: "image/png", BinarySize: 9},
	}
	return f
}

// scan runs a scan of the target. The pages that answer are those of the
// given URLs.
func (f *targetFixture) scan(tg targets.Target, partial bool, rules string, answered []string, fs ...Finding) Scan {
	f.t.Helper()
	s := f.launchOn(tg, IntensityFull)
	if f.as != nil {
		// Without a login test, which these tests are not about.
		f.exec(`UPDATE scans s SET mode = 'gray_box', test_user_id = u.id, test_user_name = u.name, test_user_method = u.method
			FROM target_test_users u WHERE s.id = $1 AND u.id = $2`, s.ID, *f.as)
	}
	*f.tool.out = Outcome{Findings: fs, Dynamic: &Dynamic{Rules: strings.Fields(rules)}}
	if f.as != nil {
		f.tool.out.Dynamic.Session = &engine.Session{State: engine.SessionSignedIn}
	}
	if partial {
		f.tool.out.Dynamic.Partial = JobFailTimeout
	}
	f.access.state.Pages = nil
	for _, u := range answered {
		l, _ := scope.Locate(u)
		f.access.state.Pages = append(f.access.state.Pages, l.PageID())
	}
	f.sched.Process(f.ctx, f.claim())
	if got := f.get(s.ID); got.Jobs[0].Findings == nil {
		f.t.Fatalf("scan: %+v", got.Jobs[0])
	}
	return s
}

func (f *targetFixture) want(step string, tg targets.Target, lines ...string) {
	f.t.Helper()
	rows, err := f.pool.Query(f.ctx, `SELECT format('%s %s %s-%s', f.rule_id, v.status, a.number, b.number)
		FROM vulnerabilities v JOIN findings f ON f.id = v.cvss40_finding_id JOIN scans a ON a.id = v.first_scan_id JOIN scans b ON b.id = v.last_scan_id
		WHERE v.target_id = $1 ORDER BY 1`, tg.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		got = append(got, s)
	}
	if !slices.Equal(got, lines) {
		f.t.Fatalf("%s: %q, want %q", step, got, lines)
	}
}

func TestVulnerabilitiesOfTargets(t *testing.T) {
	f := newTargetFixture(t)
	a, b := f.authorised("a"), f.authorised("b")
	const home, order, search = "https://shop.example.com/", "https://shop.example.com/orders/1", "https://shop.example.com/search?q=1"
	header, xss := at("10020", true, home, search), at("40012", false, order)
	all := []string{home, order, search}
	const both = "10020 40012"

	f.scan(a, false, both, all, header, xss)
	f.scan(b, false, both, all, header)
	f.want("first", a, "10020 open 1-1", "40012 open 1-1")
	f.want("the same in another target", b, "10020 open 2-2")

	// What each new scan asks the gateway about.
	f.scan(a, false, "10020", all, header)
	if pages := f.access.opened[len(f.access.opened)-1].Pages; len(pages) != 3 {
		t.Errorf("pages asked for: %q", pages)
	}
	f.want("a rule that did not run", a, "10020 open 1-3", "40012 open 1-1")
	f.scan(a, false, both, []string{home, search}, header)
	f.want("a page that did not answer", a, "10020 open 1-4", "40012 open 1-1")
	f.scan(a, true, both, all)
	f.want("partial", a, "10020 open 1-4", "40012 open 1-1")
	f.scan(a, false, both, nil)
	f.want("nothing answered", a, "10020 open 1-4", "40012 open 1-1")
	// Another order is the same page, and one of the pages is enough.
	f.scan(a, false, both, []string{"https://shop.example.com/orders/77", search})
	f.want("gone", a, "10020 fixed 1-4", "40012 fixed 1-1")
	f.want("only in its target", b, "10020 open 2-2")
	f.scan(a, true, both, nil, xss)
	f.want("back in a partial scan", a, "10020 fixed 1-4", "40012 open 1-8")
	// Partial results count as earlier ones, to know what is new.
	c := f.authorised("c")
	f.scan(c, true, both, nil, header)
	newest := f.scan(c, true, both, nil, header, xss)
	if ids, err := f.q.NewestComparableScans(f.ctx, []uuid.UUID{f.project}); err != nil ||
		!slices.Contains(ids, sqlc.NewestComparableScansRow{ID: newest.ID}) {
		t.Errorf("newest scans: %v, %v", ids, err)
	}

	// A scan of code does not touch them, nor they it.
	onCode, err := NewScheduler(f.pool, f.box, []Tool{fakeTool{name: "opengrep", timeout: time.Minute}}, SchedulerConfig{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	onCode.now = f.sched.now
	f.launch(f.upload(f.project, "ready"), "opengrep")
	j, _, _ := onCode.Claim(f.ctx)
	f.box.returns(stdout("findings=0"), nil)
	onCode.Process(f.ctx, j)
	f.want("after code", a, "10020 fixed 1-4", "40012 open 1-8")

	var urls []string
	var total int32
	var binary string
	if err := f.pool.QueryRow(f.ctx, `SELECT e.urls, e.urls_total, e.response_binary_type FROM finding_evidence e JOIN findings f ON f.id = e.finding_id
		WHERE f.rule_id = '10020' ORDER BY f.created_at DESC LIMIT 1`).Scan(&urls, &total, &binary); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(urls, []string{home, search}) || total != 4 || binary != "image/png" {
		t.Errorf("evidence: %q, %d, %s", urls, total, binary)
	}
}

func TestPages(t *testing.T) {
	urls := [][]string{{"http://a.example/1x", "http://a.example/2x", "http://a.example/3x"}, {"http://a.example/1x"}, {"bad"}, {"http://b.example/"}}
	if got := pages(urls, 10); len(got) != 4 {
		t.Errorf("pages = %q", got)
	}
	// Every vulnerability has one before any has two.
	b, _ := scope.Locate("http://b.example/")
	if got := pages(urls, 2); len(got) != 2 || got[1] != b.PageID() {
		t.Errorf("two pages = %q", got)
	}
	if got := pages(nil, 2); got != nil {
		t.Errorf("no pages = %q", got)
	}
}

// signInMigration goes back before sign-in hosts. They are not left as hosts
// that scans may attack.
func (f *targetFixture) signInMigration() {
	f.t.Helper()
	tg := f.add("old", portal)
	in := tg.Input
	in.Scope.Hosts, in.Scope.SignIn = []scope.Host{shop}, []scope.Host{portal}
	if _, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, false, testMeta); err != nil {
		f.t.Fatal(err)
	}
	m, err := db.NewMigrator(f.pool)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.DownTo(f.ctx, 20); err != nil {
		f.t.Fatal(err)
	}
	if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
		f.t.Fatal(err)
	}
	if tg, err = f.targets.Get(f.ctx, f.manager, f.project, tg.ID); err != nil || !slices.Equal(tg.Scope.Hosts, []scope.Host{shop}) || len(tg.Scope.SignIn) != 0 {
		f.t.Errorf("down and up: %+v, %v", tg.Scope, err)
	}
}

func TestTargetsMigrationDownAndUp(t *testing.T) {
	v := newVulnFixture(t)
	v.scan("opengrep", found(sampleFinding(0)))
	v.scan("trivy-sca", found(cve("CVE-1", 7, 6)))
	before := v.state(v.project)
	f := &targetFixture{
		key: testKey(t, 1), schedFixture: v.schedFixture, access: &fakeAccess{open: map[uuid.UUID]bool{}, closed: make(chan uuid.UUID, 10)},
		tool: &targetTool{fakeTool: fakeTool{name: "zap", timeout: time.Hour}, out: &Outcome{}},
	}
	f.targets, f.svc.cfg.OnTargets = targets.NewService(f.pool, fakeDNS{}), []string{"zap"}
	onCode := f.sched
	f.sched = f.scheduler()
	f.scan(f.authorised("shop"), true, "", nil, at("10020", true, "https://shop.example.com/"))
	f.signInMigration()
	m, err := db.NewMigrator(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.DownTo(f.ctx, 17); err != nil {
		t.Fatal(err)
	}
	v.want("down", strings.Split(before, "\n")...)
	if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	v.want("up", strings.Split(before, "\n")...)
	f.sched = onCode
	v.scan("opengrep", found(sampleFinding(0)))
}

// The start of a host that did not resolve when its target was saved.
func TestNewAddressOfAnUnknownHost(t *testing.T) {
	f := newTargetFixture(t)
	tg := f.authorised("shop")
	old, moved := netip.MustParseAddr("10.9.9.9"), netip.MustParseAddr("192.168.1.9")
	for _, sql := range []string{
		`UPDATE target_hosts SET resolved = false`,
		`INSERT INTO target_addresses (target_id, host, port, address, requested_by, requested_at) SELECT id, 'shop.example.com', 443, '10.9.9.9', created_by, now() FROM targets`,
	} {
		if _, err := f.pool.Exec(f.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	s := f.launchOn(tg, IntensityPassive)
	f.access.state.Problems = []gateway.Problem{{Host: shop, Reason: gateway.ReasonAddressNotApproved, Addresses: []netip.Addr{moved}}}
	f.sched.Process(f.ctx, f.claim())
	if j := f.get(s.ID).Jobs[0]; j.FailReason == nil || *j.FailReason != JobFailAddress {
		t.Fatalf("job %+v", j)
	}
	launch := Launch{Mode: ModeBlackBox, TargetID: &tg.ID, Intensity: IntensityPassive, Tools: []string{"zap"}}
	_, err := f.svc.Launch(f.ctx, f.analyst, f.project, launch, testMeta)
	wantErr(t, "launch again", err, targets.ErrNotApproved)
	// The address that it had before is not what stops it.
	if _, err := f.pool.Exec(f.ctx, `UPDATE target_addresses SET status = 'approved', decided_by = requested_by, decided_at = now() WHERE address = $1`, moved); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Launch(f.ctx, f.analyst, f.project, launch, testMeta); err != nil {
		t.Errorf("%s still counts: %v", old, err)
	}
}

// The database fails when the outcome of a scan is recorded.
func TestOutcomeRecordedLater(t *testing.T) {
	for name, c := range map[string]struct {
		code   string // SQLSTATE
		times  int
		want   Status
		reason string
	}{
		"it comes back":    {"57P01", 3, StatusDone, ""},
		"it takes no data": {"23514", 1 << 20, StatusFailed, JobFailToolError},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTargetFixture(t)
			s := f.launchOn(f.authorised("shop"), IntensityPassive)
			*f.tool.out = Outcome{Findings: []Finding{sampleDAST()}, Dynamic: &Dynamic{}}
			if _, err := f.pool.Exec(f.ctx, fmt.Sprintf(`CREATE SEQUENCE tries;
				CREATE FUNCTION broken() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
					IF nextval('tries') <= %d THEN RAISE EXCEPTION 'broken' USING ERRCODE = '%s'; END IF;
					RETURN NEW;
				END $$;
				CREATE TRIGGER broken BEFORE INSERT ON findings FOR EACH ROW EXECUTE FUNCTION broken()`, c.times, c.code)); err != nil {
				t.Fatal(err)
			}
			f.sched.Process(f.ctx, f.claim())
			j := f.get(s.ID).Jobs[0]
			if j.Status != c.want || (c.reason != "" && *j.FailReason != c.reason) || j.Requests == nil && c.want == StatusDone {
				t.Errorf("job %+v", j)
			}
			if n := len(f.access.opened); n != 1 {
				t.Errorf("scanned %d times", n)
			}
		})
	}
}

// After an outage of the database, a worker does not take its own jobs.
func TestOwnJobsAreNotTakenOver(t *testing.T) {
	f := newTargetFixture(t)
	f.launchOn(f.authorised("shop"), IntensityPassive)
	job := f.claim()
	f.tick(unseenFor + time.Second)
	f.sched.own.Store(job.ID, true)
	f.noClaim()
	f.sched.own.Delete(job.ID)
	f.claim()
}
