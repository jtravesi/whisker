package logintests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

const (
	password = "Password-Value-1" //nolint:gosec // G101: only in these tests
	seed     = "JBSWY3DPEHPK3PXP"
	keyPEM   = "PEM-Value-2"
)

var (
	meta    = auth.RequestMeta{RequestID: "req-1"}
	app     = scope.Host{Name: "staging.example.com", Port: 443}
	login   = scope.Host{Name: "login.example.com", Port: 443}
	private = scope.Host{Name: "portal.internal.example.com", Port: 443}
	address = netip.MustParseAddr("10.20.4.15")
)

type dns struct{}

func (dns) Resolve(_ context.Context, names []string) (gateway.Answer, error) {
	out := gateway.Answer{Addresses: map[string][]netip.Addr{}}
	for _, n := range names {
		out.Addresses[n] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		if n == private.Name {
			out.Addresses[n] = []netip.Addr{address}
		}
	}
	return out, nil
}

type opener struct{ ends time.Time }

func (o opener) Open(context.Context, []byte, signin.Secret) (signin.OpenedCertificate, error) {
	return signin.OpenedCertificate{PEM: keyPEM, Subject: "CN=a", Issuer: "CN=b", NotAfter: o.ends}, nil
}

// sandbox runs do in the place of a container.
type sandbox struct {
	spec jobs.Spec
	do   func(ctx context.Context, spec jobs.Spec) (jobs.Result, error)
	runs int
}

func (s *sandbox) Run(ctx context.Context, spec jobs.Spec) (jobs.Result, error) {
	s.spec = spec
	s.runs++
	return s.do(ctx, spec)
}

func (s *sandbox) Cleanup(context.Context, string, time.Duration) (int, error) { return 1, nil }

// access is the scope-gateway.
type access struct {
	mu      sync.Mutex
	scan    gateway.Scan
	open    map[uuid.UUID]bool
	closed  int
	final   gateway.State
	openErr error
	lost    bool
}

func (a *access) Open(_ context.Context, id uuid.UUID, s gateway.Scan) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.openErr == nil {
		a.scan, a.open[id] = s, true
	}
	return nil, a.openErr
}

func (a *access) State(_ context.Context, id uuid.UUID) (gateway.State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.open[id] || a.lost {
		return gateway.State{}, gateway.ErrScanNotOpen
	}
	return gateway.State{}, nil
}

func (a *access) Close(_ context.Context, id uuid.UUID) (gateway.State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.open[id] {
		a.open[id] = false
		a.closed++
	}
	return a.final, nil
}

type fixture struct {
	t                                         *testing.T
	ctx                                       context.Context
	pool                                      *pgxpool.Pool
	q                                         *sqlc.Queries
	projects                                  *projects.Service
	targets                                   *targets.Service
	users                                     *testusers.Service
	svc                                       *Service
	worker                                    *Worker
	box                                       *sandbox
	access                                    *access
	log                                       bytes.Buffer
	manager, analyst, viewer, outsider, admin auth.Principal
	project, other                            uuid.UUID
}

func key(t *testing.T, b byte) *secrets.Box {
	t.Helper()
	out, err := secrets.New(slices.Repeat([]byte{b}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	f := &fixture{
		t: t, ctx: t.Context(), pool: pool, q: sqlc.New(pool), projects: projects.NewService(pool), targets: targets.NewService(pool, dns{}),
		users: testusers.NewService(pool, key(t, 1), opener{time.Now().Add(time.Hour)}), svc: NewService(pool, key(t, 1)),
		box: &sandbox{}, access: &access{open: map[uuid.UUID]bool{}},
	}
	f.worker = f.newWorker(1)
	f.returns(passed())
	user := func(name string, role auth.Role) auth.Principal {
		u, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Username: name, GlobalRole: string(role), PasswordHash: "unused"})
		f.ok(err)
		return auth.Principal{UserID: u.ID, Username: u.Username, Role: role}
	}
	f.manager, f.analyst, f.viewer = user("manager", auth.RoleUser), user("analyst", auth.RoleUser), user("viewer", auth.RoleUser)
	f.outsider, f.admin = user("outsider", auth.RoleUser), user("root", auth.RoleAdmin)
	create := func(p auth.Principal, name string) uuid.UUID {
		v, err := f.projects.Create(f.ctx, p, projects.Settings{Name: &name}, nil, meta)
		f.ok(err)
		return v.ID
	}
	f.project, f.other = create(f.manager, "acme-webshop"), create(f.outsider, "billing-api")
	for u, r := range map[uuid.UUID]projects.Role{f.analyst.UserID: projects.RoleAnalyst, f.viewer.UserID: projects.RoleViewer} {
		_, err := f.projects.AddMember(f.ctx, f.manager, f.project, u, r, meta)
		f.ok(err)
	}
	return f
}

func (f *fixture) newWorker(b byte) *Worker {
	f.t.Helper()
	w, err := NewWorker(f.pool, key(f.t, b), f.box, f.access, Config{Image: "zap:1", NanoCPUs: 2e9, ScansVolume: "scans"}, slog.New(slog.NewTextHandler(&f.log, nil)))
	f.ok(err)
	w.watchEvery = 10 * time.Millisecond
	return w
}

func (f *fixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) returns(out []byte) {
	f.box.do = func(context.Context, jobs.Spec) (jobs.Result, error) {
		r := jobs.Result{}
		r.Stdout = out
		return r, nil
	}
}

func passed() []byte {
	return write(progress(engine.StepOpen, engine.Done, 1200), progress(engine.StepCheck, engine.Done, 300), engine.Line{Result: &engine.Result{
		Status: engine.Passed, Step: engine.StepCheck, Proof: &engine.Proof{URL: "https://staging.example.com/account", Shows: "Sign out"},
	}})
}

func (f *fixture) target(project uuid.UUID, p auth.Principal, sc scope.Scope) targets.Target {
	f.t.Helper()
	t, err := f.targets.Add(f.ctx, p, project, targets.Input{
		Name: "staging-" + uuid.NewString()[:8], StartURL: "https://" + sc.Hosts[0].Name + "/", MaxRequestsPerSec: 10, Scope: sc,
	}, meta)
	f.ok(err)
	t, err = f.targets.Authorise(f.ctx, p, project, t.ID, t.Version, "Contract 14", meta)
	f.ok(err)
	return t
}

func page() signin.Input {
	return signin.Input{
		Name: "Customer", Method: signin.MethodPage,
		Settings:    signin.Settings{Username: "test@example.com", Page: &signin.Page{URL: "https://login.example.com/"}, TOTP: &signin.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}},
		Credentials: signin.Credentials{Password: password, TOTPSeed: seed},
	}
}

// customer is a test user that can sign in.
func (f *fixture) customer() (targets.Target, testusers.TestUser) {
	f.t.Helper()
	t := f.target(f.project, f.manager, scope.Scope{Hosts: []scope.Host{app}, SignIn: []scope.Host{login}})
	u, err := f.users.Add(f.ctx, f.manager, f.project, t.ID, page(), nil, meta)
	f.ok(err)
	return t, u
}

func (f *fixture) start(t targets.Target, u testusers.TestUser) Test {
	f.t.Helper()
	l, err := f.svc.Start(f.ctx, f.analyst, f.project, t.ID, u.ID, meta)
	f.ok(err)
	return l
}

func (f *fixture) get(t targets.Target, u testusers.TestUser) (Test, error) {
	return f.svc.Get(f.ctx, f.analyst, f.project, t.ID, u.ID)
}

// work runs all that waits.
func (f *fixture) work(ctx context.Context) int {
	f.t.Helper()
	n := 0
	for {
		j, more, err := f.worker.next(f.ctx)
		f.ok(err)
		if !more {
			return n
		}
		if j != nil {
			n++
			f.worker.process(ctx, *j)
		}
	}
}

// audits are the events about login tests, as "who action result reason".
func (f *fixture) audits() []string {
	f.t.Helper()
	all, err := f.q.ListAuditEvents(f.ctx)
	f.ok(err)
	var out []string
	for _, e := range all {
		if !strings.HasPrefix(e.Action, "login_test_") {
			continue
		}
		var d map[string]any
		f.ok(json.Unmarshal(e.Details, &d))
		if d["project_name"] != "acme-webshop" || d["test_user_name"] != "Customer" || d["target_name"] == "" || d["login_test_id"] == nil || *e.ProjectID != f.project {
			f.t.Errorf("%s: %v", e.Action, d)
		}
		who, reason := "nobody", ""
		if e.ActorUserID != nil {
			who = map[uuid.UUID]string{f.manager.UserID: "manager", f.analyst.UserID: "analyst", f.admin.UserID: "root"}[*e.ActorUserID]
		}
		if e.Reason != nil {
			reason = " " + *e.Reason
		}
		if d["result"] != nil {
			reason = fmt.Sprint(" ", d["result"], reason)
		}
		out = append(out, who+" "+strings.TrimPrefix(e.Action, "login_test_")+reason)
	}
	return out
}

func (f *fixture) wantAudits(want ...string) {
	f.t.Helper()
	if got := f.audits(); !slices.Equal(got, want) {
		f.t.Errorf("audit = %q, want %q", got, want)
	}
}

func wantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: err = %v, want %v", what, got, want)
	}
}

// everything is all that is stored, sent to the container or logged.
func (f *fixture) everything() string {
	f.t.Helper()
	var out strings.Builder
	for _, q := range []string{"SELECT coalesce(string_agg(l::text, ' '), '') FROM login_tests l", "SELECT coalesce(string_agg(a::text, ' '), '') FROM audit_log a"} {
		var s string
		f.ok(f.pool.QueryRow(f.ctx, q).Scan(&s))
		out.WriteString(s)
	}
	b, err := json.Marshal(jobs.ContainerSpec("stack", f.box.spec))
	f.ok(err)
	out.Write(b)
	out.WriteString(f.log.String())
	return out.String()
}

func TestLifeOfALoginTest(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	_, err := f.get(tg, u)
	wantErr(t, "never tested", err, ErrNotTested)
	l := f.start(tg, u)
	if l.Status != Queued || l.StartedBy != "analyst" || l.Ahead != 0 || states(l.Steps) != "pending pending pending pending pending" || l.StartedAt != nil || l.Outcome != nil {
		t.Fatalf("started = %+v", l)
	}
	_, err = f.svc.Start(f.ctx, f.manager, f.project, tg.ID, u.ID, meta)
	wantErr(t, "again", err, ErrActive)

	f.access.final.Needed = []gateway.Request{{Method: "POST", URL: "https://login.example.com/"}}
	if n := f.work(f.ctx); n != 1 {
		t.Fatalf("%d ran", n)
	}
	l, err = f.get(tg, u)
	if err != nil || l.Status != Passed || l.StartedAt == nil || l.FinishedAt == nil || l.HasPicture || l.Outcome.Proof.Shows != "Sign out" || len(l.Outcome.Needed) != 1 ||
		states(l.Steps) != "done pending pending pending done" || l.Steps[0].Millis != 1200 {
		t.Fatalf("ended = %+v %+v, %v", l, l.Outcome, err)
	}
	f.wantAudits("analyst started", "nobody finished passed")
	us, err := f.users.List(f.ctx, f.viewer, f.project, tg.ID)
	if err != nil || us[0].LastTest == nil || us[0].LastTest.Status != "passed" || us[0].LastTest.By != "analyst" || !us[0].LastTest.At.Equal(*l.FinishedAt) {
		t.Errorf("list = %+v, %v", us, err)
	}

	// What the gateway and the container got.
	s := f.access.scan
	if s.Mode != gateway.LoginTest || !slices.Equal(s.Scope.SignIn, []scope.Host{login}) || s.RequestsPerSecond != 10 || s.OwnConnections || s.ClientCertificate != nil || f.access.closed != 1 {
		t.Errorf("scan = %+v", s)
	}
	var creds map[string]string
	if err := json.Unmarshal(s.Handover, &creds); err != nil || creds["password"] != password || creds["totp_seed"] != seed {
		t.Errorf("handover: %v, %d credentials", err, len(creds))
	}
	spec := f.box.spec
	if spec.Kind != Kind || spec.Image != "zap:1" || len(spec.Mounts) != 1 || spec.Mounts[0].Subpath != l.ID.String() || !spec.Mounts[0].ReadOnly || spec.Limits.Timeout != TimeLimit || spec.Limits.MemoryBytes != memory {
		t.Errorf("spec = %+v", spec)
	}
	var cfg engine.Config
	if err := json.Unmarshal([]byte(strings.TrimPrefix(spec.Env[0], engine.ConfigEnv+"=")), &cfg); err != nil || cfg.Settings.Username != "test@example.com" || cfg.StartURL != tg.StartURL || cfg.Seconds != 170 {
		t.Errorf("config = %+v, %v", cfg, err)
	}
}

func TestStartRefusals(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	start := func(p auth.Principal, project, target, user uuid.UUID) error {
		_, err := f.svc.Start(f.ctx, p, project, target, user, meta)
		return err
	}
	wantErr(t, "viewer", start(f.viewer, f.project, tg.ID, u.ID), projects.ErrForbidden)
	wantErr(t, "outsider", start(f.outsider, f.project, tg.ID, u.ID), projects.ErrNotFound)
	// With the IDs of another project (SEC-31).
	wantErr(t, "another project", start(f.outsider, f.other, tg.ID, u.ID), targets.ErrNotFound)
	mine := f.target(f.project, f.manager, scope.Scope{Hosts: []scope.Host{app}})
	wantErr(t, "another target", start(f.analyst, f.project, mine.ID, u.ID), testusers.ErrNotFound)
	_, err := f.svc.Get(f.ctx, f.outsider, f.other, tg.ID, u.ID)
	wantErr(t, "get of another project", err, targets.ErrNotFound)
	_, err = f.svc.Get(f.ctx, f.viewer, f.project, tg.ID, u.ID)
	wantErr(t, "get as viewer", err, projects.ErrForbidden)
	_, err = f.svc.Picture(f.ctx, f.viewer, f.project, tg.ID, u.ID)
	wantErr(t, "picture as viewer", err, projects.ErrForbidden)
	wantErr(t, "cancel as viewer", f.svc.Cancel(f.ctx, f.viewer, f.project, tg.ID, u.ID, meta), projects.ErrForbidden)
	wantErr(t, "cancel another project", f.svc.Cancel(f.ctx, f.outsider, f.other, tg.ID, u.ID, meta), targets.ErrNotFound)
	wantErr(t, "cancel another target", f.svc.Cancel(f.ctx, f.analyst, f.project, mine.ID, u.ID, meta), testusers.ErrNotFound)

	// A private sign-in host stops it, but no black box scan.
	in := page()
	in.Settings.Page.URL = "https://" + private.Name + "/"
	waits := f.target(f.project, f.manager, scope.Scope{Hosts: []scope.Host{app}, SignIn: []scope.Host{private}})
	w, err := f.users.Add(f.ctx, f.manager, f.project, waits.ID, in, nil, meta)
	f.ok(err)
	wantErr(t, "scannable", waits.Scannable(), nil)
	wantErr(t, "not approved", start(f.analyst, f.project, waits.ID, w.ID), targets.ErrNotApproved)

	// Its login page is not in the target any more.
	next := tg.Input
	next.Scope.SignIn = nil
	_, err = f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, next, false, meta)
	f.ok(err)
	wantErr(t, "outdated", start(f.analyst, f.project, tg.ID, u.ID), testusers.ErrOutdated)
	next.Scope.SignIn = []scope.Host{login}
	_, err = f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version+1, next, true, meta)
	f.ok(err)
	wantErr(t, "not authorised", start(f.analyst, f.project, tg.ID, u.ID), targets.ErrNotAuthorised)
	_, err = f.targets.Authorise(f.ctx, f.manager, f.project, tg.ID, tg.Version+2, "Contract 15", meta)
	f.ok(err)
	f.svc.box = key(t, 2)
	wantErr(t, "another key", start(f.analyst, f.project, tg.ID, u.ID), testusers.ErrUnreadable)
	f.svc.box = key(t, 1)

	cert, err := f.users.Add(f.ctx, f.manager, f.project, tg.ID, signin.Input{
		Name: "Partner", Method: signin.MethodCertificate, Settings: signin.Settings{Certificate: &signin.Certificate{Hosts: []scope.Host{app}}},
	}, &testusers.File{Content: []byte("p12")}, meta)
	f.ok(err)
	f.svc.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	wantErr(t, "expired", start(f.analyst, f.project, tg.ID, cert.ID), testusers.ErrExpired)
	f.svc.now = time.Now
	_, err = f.projects.SetArchived(f.ctx, f.manager, f.project, true, meta)
	f.ok(err)
	wantErr(t, "archived", start(f.manager, f.project, tg.ID, u.ID), projects.ErrArchived)
	f.wantAudits()
	_, err = f.projects.SetArchived(f.ctx, f.manager, f.project, false, meta)
	f.ok(err)
	for _, p := range []auth.Principal{f.manager, f.admin} {
		if err := start(p, f.project, tg.ID, u.ID); err != nil {
			t.Errorf("%s: %v", p.Username, err)
		}
		f.work(f.ctx)
	}

	// The certificate goes to the gateway only.
	f.box.do = func(context.Context, jobs.Spec) (jobs.Result, error) {
		if c := f.access.scan.ClientCertificate; c == nil || string(c.PEM) != keyPEM || !slices.Equal(c.Hosts, []scope.Host{app}) || strings.Contains(string(f.access.scan.Handover), "PEM") {
			t.Errorf("certificate = %v", c)
		}
		return jobs.Result{}, nil
	}
	f.ok(start(f.analyst, f.project, tg.ID, cert.ID))
	if f.work(f.ctx) != 1 {
		t.Error("it did not run")
	}
}

func TestFailedLoginTest(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	n := u.Settings.TOTP.Counter(time.Now())
	code, err := u.Settings.TOTP.Code(seed, n)
	f.ok(err)
	f.access.final = gateway.State{Needed: []gateway.Request{{Method: "POST", URL: "https://login.example.com/" + password}}}
	fail := func(more ...engine.Line) []byte {
		return write(append(more, engine.Line{Result: &engine.Result{
			Status: engine.Failed, Step: engine.StepCode, Reason: engine.ReasonCode, Detail: "No " + password + " nor " + code.Reveal(),
			URL: "https://login.example.com/?s=" + seed, Picture: picture(t, 30, 20),
		}})...)
	}
	f.returns(fail(engine.Line{Code: n}, engine.Line{Code: n + 50}))
	f.start(tg, u)
	f.work(f.ctx)
	l, err := f.get(tg, u)
	if err != nil || l.Status != Failed || !l.HasPicture || l.Outcome.Reason != engine.ReasonCode || l.Outcome.Detail != "No [hidden] nor [hidden]" || states(l.Steps) != "pending pending pending failed pending" {
		t.Fatalf("%+v %+v, %v", l, l.Outcome, err)
	}
	if b, err := f.svc.Picture(f.ctx, f.manager, f.project, tg.ID, u.ID); err != nil || !bytes.HasPrefix(b, []byte("\x89PNG")) {
		t.Errorf("picture: %v", err)
	}
	f.wantAudits("analyst started", "nobody finished failed code_refused")
	// No credential anywhere, whatever the job writes (SEC-41).
	all := f.everything()
	for _, v := range []string{password, seed, code.Reveal()} {
		if strings.Contains(all, v) {
			t.Errorf("%s in %s", v, all)
		}
	}
	var stored int64
	f.ok(f.pool.QueryRow(f.ctx, "SELECT last_code FROM target_test_users WHERE id = $1", u.ID).Scan(&stored))
	if stored != n {
		t.Errorf("last code = %d, want %d", stored, n)
	}

	// The next one knows which code was used, and drops the picture.
	f.box.do = func(_ context.Context, spec jobs.Spec) (jobs.Result, error) {
		if !strings.Contains(spec.Env[0], fmt.Sprintf(`"last_code":%d`, n)) {
			t.Errorf("env = %s", spec.Env[0])
		}
		var r jobs.Result
		r.ExitCode, r.Stderr = 1, []byte("panic: "+password)
		return r, nil
	}
	f.start(tg, u)
	_, err = f.svc.Picture(f.ctx, f.manager, f.project, tg.ID, u.ID)
	wantErr(t, "old picture", err, ErrNotTested)
	f.work(f.ctx)
	if l, err := f.get(tg, u); err != nil || l.Status != Failed || l.Outcome.Reason != ReasonTool {
		t.Errorf("no result: %+v, %v", l, err)
	}
	if s := f.log.String(); !strings.Contains(s, "panic: [hidden]") || strings.Contains(s, password) {
		t.Errorf("log = %s", s)
	}
}

func TestToolProblems(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	for _, tt := range []struct {
		name  string
		setup func()
		want  engine.Reason
		state string
	}{
		{"no gateway", func() { f.access.openErr = gateway.ErrUnavailable }, ReasonTool, "pending pending pending pending pending"},
		{"no docker", func() {
			f.box.do = func(context.Context, jobs.Spec) (jobs.Result, error) { return jobs.Result{}, jobs.ErrDocker }
		}, ReasonTool, "pending pending pending pending pending"},
		{"access lost", func() {
			f.access.lost = true
			f.box.do = func(ctx context.Context, _ jobs.Spec) (jobs.Result, error) {
				<-ctx.Done()
				return jobs.Result{}, ctx.Err()
			}
		}, ReasonTool, "pending pending pending pending pending"},
		{"killed", func() {
			f.box.do = func(context.Context, jobs.Spec) (jobs.Result, error) {
				r := jobs.Result{TimedOut: true}
				r.Stdout = write(progress(engine.StepOpen, engine.Done, 5), progress(engine.StepUsername, engine.Running, 0))
				return r, nil
			}
		}, engine.ReasonTimeout, "done failed pending pending pending"},
	} {
		f.access.openErr, f.access.lost = nil, false
		tt.setup()
		f.start(tg, u)
		f.work(f.ctx)
		if l, err := f.get(tg, u); err != nil || l.Status != Failed || l.Outcome.Reason != tt.want || states(l.Steps) != tt.state {
			t.Errorf("%s: %+v %+v, %v", tt.name, l, l.Outcome, err)
		}
	}
}

// A host has a new private address: the test cannot know more, and the admins
// are asked for it.
func TestAddressNotApproved(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	f.returns(write(engine.Line{Result: &engine.Result{Status: engine.Failed, Step: engine.StepOpen, Reason: engine.ReasonPage, Gateway: "address_not_approved", Detail: "x"}}))
	f.access.final.Problems = []gateway.Problem{{Host: login, Reason: gateway.ReasonAddressNotApproved, Addresses: []netip.Addr{address}}}
	f.start(tg, u)
	f.work(f.ctx)
	if l, err := f.get(tg, u); err != nil || l.Outcome.Reason != ReasonAddress || l.Outcome.Detail != "" || states(l.Steps) != "failed pending pending pending pending" {
		t.Errorf("%+v %+v, %v", l, l.Outcome, err)
	}
	list, err := f.targets.PrivateAddresses(f.ctx, f.admin, nil, 0)
	if err != nil || len(list.Pending) != 1 || list.Pending[0].Address != address || !list.Pending[0].SignIn {
		t.Fatalf("asked = %+v, %v", list, err)
	}
	_, err = f.svc.Start(f.ctx, f.analyst, f.project, tg.ID, u.ID, meta)
	wantErr(t, "until it is approved", err, targets.ErrNotApproved)

	// Approved, the gateway knows it. Revoked, a test that waits is over.
	_, err = f.targets.Approve(f.ctx, f.admin, list.Pending[0].ID, meta)
	f.ok(err)
	f.access.final.Problems = nil
	f.returns(passed())
	f.start(tg, u)
	f.work(f.ctx)
	if want := []gateway.Approval{{Host: login, Address: address}}; !slices.Equal(f.access.scan.Approved, want) {
		t.Errorf("approved = %+v", f.access.scan.Approved)
	}
	f.start(tg, u)
	_, err = f.targets.Revoke(f.ctx, f.admin, list.Pending[0].ID, meta)
	f.ok(err)
	_, err = f.get(tg, u)
	wantErr(t, "revoked", err, ErrNotTested)
	if got := f.audits(); got[len(got)-1] != "root finished cancelled" {
		t.Errorf("audit = %q", got)
	}
}

// Nobody can approve an address that is never allowed, so nobody is asked.
func TestAddressNeverAllowed(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	f.returns(write(engine.Line{Result: &engine.Result{Status: engine.Failed, Step: engine.StepOpen, Reason: engine.ReasonPage}}))
	f.access.final.Problems = []gateway.Problem{{Host: login, Reason: gateway.ReasonAddress, Addresses: []netip.Addr{address}}}
	f.start(tg, u)
	f.work(f.ctx)
	if l, err := f.get(tg, u); err != nil || l.Outcome.Reason != engine.ReasonPage || l.Outcome.Gateway != "address_not_allowed" {
		t.Errorf("%+v %+v, %v", l, l.Outcome, err)
	}
	if list, err := f.targets.PrivateAddresses(f.ctx, f.admin, nil, 0); err != nil || len(list.Pending) != 0 {
		t.Errorf("asked = %+v, %v", list, err)
	}
}

func TestOneAtATime(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	in := page()
	in.Name = "Admin"
	second, err := f.users.Add(f.ctx, f.manager, f.project, tg.ID, in, nil, meta)
	f.ok(err)
	f.start(tg, u)
	if l := f.start(tg, second); l.Ahead != 1 {
		t.Errorf("ahead = %d", l.Ahead)
	}
	j, _, err := f.worker.next(f.ctx)
	if err != nil || j == nil || j.TestUserID != u.ID {
		t.Fatalf("first = %+v, %v", j, err)
	}
	if l, err := f.get(tg, second); err != nil || l.Status != Queued || l.Ahead != 1 {
		t.Errorf("second = %+v, %v", l, err)
	}
	// Neither this worker nor another takes the second one.
	for _, w := range []*Worker{f.worker, f.newWorker(1)} {
		if j, more, err := w.next(f.ctx); j != nil || more || err != nil {
			t.Errorf("took %+v, %v", j, err)
		}
	}
	f.worker.process(f.ctx, *j)
	if n := f.work(f.ctx); n != 1 {
		t.Errorf("%d more ran", n)
	}

	// Its worker says nothing for a while: it failed, and does not run again.
	f.start(tg, u)
	if j, _, err = f.worker.next(f.ctx); err != nil || j == nil {
		t.Fatal(err)
	}
	runs := f.box.runs
	f.worker.now = func() time.Time { return time.Now().Add(unseenFor + time.Second) }
	if n := f.work(f.ctx); n != 0 || f.box.runs != runs {
		t.Errorf("%d ran", n)
	}
	if l, err := f.get(tg, u); err != nil || l.Status != Failed || l.Outcome.Reason != ReasonTool {
		t.Errorf("lost = %+v, %v", l, err)
	}
	// The worker that comes back changes nothing.
	f.worker.process(f.ctx, *j)
	if l, err := f.get(tg, u); err != nil || l.Status != Failed {
		t.Errorf("came back = %+v, %v", l, err)
	}
}

// What a job says cannot make whisker use an old code again.
func TestLastCodeNeverGoesBack(t *testing.T) {
	f := newFixture(t)
	_, u := f.customer()
	for _, c := range [][2]int64{{50, 50}, {40, 50}, {51, 51}} {
		f.ok(sqlc.New(f.pool).SetLastCode(f.ctx, sqlc.SetLastCodeParams{ID: u.ID, LastCode: c[0]}))
		var got int64
		f.ok(f.pool.QueryRow(f.ctx, "SELECT last_code FROM target_test_users WHERE id = $1", u.ID).Scan(&got))
		if got != c[1] {
			t.Errorf("after %d: %d, want %d", c[0], got, c[1])
		}
	}
}

// A login test could end the session of a scan, or use its one-time code.
func TestNotWhileAScanUsesIt(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	start := func() error { _, err := f.svc.Start(f.ctx, f.analyst, f.project, tg.ID, u.ID, meta); return err }
	for _, c := range []struct {
		status string
		want   error
	}{{"queued", testusers.ErrInUse}, {"running", testusers.ErrInUse}, {"cancelled", nil}} {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO scans (id, project_id, number, mode, status, target_id, target, intensity, test_user_id, test_user_name, test_user_method, tools, launched_by, created_at, started_at, finished_at, cancelled_by)
			VALUES ($1, $2, 1, 'gray_box', $3, $4, '{}', 'passive', $5, 'Customer', 'login_page', '{zap}', $6, now(), CASE $3 WHEN 'running' THEN now() END, CASE $3 WHEN 'cancelled' THEN now() END, CASE $3 WHEN 'cancelled' THEN $6::uuid END)`,
			uuid.New(), f.project, c.status, tg.ID, u.ID, f.analyst.UserID)
		f.ok(err)
		wantErr(t, c.status, start(), c.want)
		_, err = f.pool.Exec(f.ctx, "DELETE FROM scans")
		f.ok(err)
	}
}

func TestCancel(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	cancel := func() error { return f.svc.Cancel(f.ctx, f.analyst, f.project, tg.ID, u.ID, meta) }
	wantErr(t, "nothing", cancel(), ErrNotTested)
	f.start(tg, u)
	f.ok(cancel())
	if n := f.work(f.ctx); n != 0 {
		t.Errorf("%d ran", n)
	}
	// While it runs: the container ends, and the access before it.
	f.box.do = func(ctx context.Context, spec jobs.Spec) (jobs.Result, error) {
		spec.Watch(write(progress(engine.StepOpen, engine.Running, 0), engine.Line{Code: u.Settings.TOTP.Counter(time.Now())}))
		for l, err := f.get(tg, u); l.Steps[0].State != engine.Running; l, err = f.get(tg, u) {
			if err != nil || ctx.Err() != nil {
				t.Errorf("running = %+v, %v", l, err)
				return jobs.Result{}, ctx.Err()
			}
			time.Sleep(5 * time.Millisecond)
		}
		if l, err := f.get(tg, u); err != nil || l.Status != Running {
			t.Errorf("running = %+v, %v", l, err)
		}
		f.ok(cancel())
		<-ctx.Done()
		f.access.mu.Lock()
		defer f.access.mu.Unlock()
		return jobs.Result{}, ctx.Err()
	}
	f.start(tg, u)
	f.work(f.ctx)
	_, err := f.get(tg, u)
	wantErr(t, "cancelled", err, ErrNotTested)
	if f.access.closed != 1 {
		t.Errorf("%d accesses closed", f.access.closed)
	}
	// The code was used, even if nobody waited for the end.
	var stored int64
	f.ok(f.pool.QueryRow(f.ctx, "SELECT last_code FROM target_test_users WHERE id = $1", u.ID).Scan(&stored))
	if stored == 0 {
		t.Error("the code is not stored")
	}
	f.returns(passed())
	f.start(tg, u)
	f.work(f.ctx)
	wantErr(t, "finished", cancel(), ErrFinished)
	f.wantAudits("analyst started", "analyst finished cancelled", "analyst started", "analyst finished cancelled", "analyst started", "nobody finished passed")
}

func TestWorkerStops(t *testing.T) {
	f := newFixture(t)
	tg, u := f.customer()
	ctx, stop := context.WithCancel(f.ctx)
	f.box.do = func(ctx context.Context, _ jobs.Spec) (jobs.Result, error) {
		stop()
		<-ctx.Done()
		return jobs.Result{}, ctx.Err()
	}
	f.start(tg, u)
	f.worker.poll = time.Millisecond
	before := u.Settings.TOTP.Counter(time.Now())
	f.worker.Run(ctx)
	if l, err := f.get(tg, u); err != nil || l.Status != Failed || l.Outcome.Reason != ReasonTool || f.access.closed != 1 {
		t.Errorf("%+v, %v", l, err)
	}
	// Nobody knows if it used a code, so the one of then is not used again.
	var stored int64
	f.ok(f.pool.QueryRow(f.ctx, "SELECT last_code FROM target_test_users WHERE id = $1", u.ID).Scan(&stored))
	if stored < before {
		t.Errorf("last code = %d, want %d or later", stored, before)
	}
	if unseenFor <= gateway.Lease {
		t.Error("another test could start while the gateway still lets this one through")
	}
}

// What a test tried is gone: so is its result, and it stops if it runs.
func TestChanges(t *testing.T) {
	f := newFixture(t)
	for _, tt := range []struct {
		name string
		// active: only a test that waits or runs is over.
		stays, active bool
		change        func(tg targets.Target, u testusers.TestUser) error
	}{
		{"name of the test user", false, false, func(tg targets.Target, u testusers.TestUser) error {
			in := page()
			in.Name, in.Credentials = "Shopper", signin.Credentials{}
			_, err := f.users.Update(f.ctx, f.manager, f.project, tg.ID, u.ID, u.Version, in, nil, meta)
			return err
		}},
		{"nothing of the test user", true, false, func(tg targets.Target, u testusers.TestUser) error {
			in := page()
			in.Credentials = signin.Credentials{}
			_, err := f.users.Update(f.ctx, f.manager, f.project, tg.ID, u.ID, u.Version, in, nil, meta)
			return err
		}},
		{"start URL", false, false, func(tg targets.Target, _ testusers.TestUser) error {
			tg.StartURL += "shop"
			_, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, tg.Input, false, meta)
			return err
		}},
		{"sign-in hosts", false, false, func(tg targets.Target, _ testusers.TestUser) error {
			tg.Scope.SignIn = append(tg.Scope.SignIn, scope.Host{Name: "sso.example.com", Port: 443})
			_, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, tg.Input, true, meta)
			return err
		}},
		{"speed", true, false, func(tg targets.Target, _ testusers.TestUser) error {
			tg.MaxRequestsPerSec = 20
			_, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, tg.Input, false, meta)
			return err
		}},
		{"paths that end the authorisation", true, true, func(tg targets.Target, _ testusers.TestUser) error {
			tg.Scope.Excluded = nil
			_, err := f.targets.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, tg.Input, true, meta)
			return err
		}},
	} {
		for _, ended := range []bool{false, true} {
			tg := f.target(f.project, f.manager, scope.Scope{Hosts: []scope.Host{app}, SignIn: []scope.Host{login}, Excluded: []string{"/logout"}})
			u, err := f.users.Add(f.ctx, f.manager, f.project, tg.ID, page(), nil, meta)
			f.ok(err)
			f.start(tg, u)
			if ended {
				f.work(f.ctx)
			}
			f.ok(tt.change(tg, u))
			_, err = f.get(tg, u)
			if want := tt.stays && (ended || !tt.active); (err == nil) != want {
				t.Errorf("%s, ended %v: %v", tt.name, ended, err)
			}
			if err == nil && !ended {
				f.ok(f.svc.Cancel(f.ctx, f.analyst, f.project, tg.ID, u.ID, meta))
			}
		}
	}
	// Deleted with their test in the queue.
	tg, u := f.customer()
	f.start(tg, u)
	f.ok(f.users.Delete(f.ctx, f.manager, f.project, tg.ID, u.ID, meta))
	tg, u = f.customer()
	f.start(tg, u)
	f.ok(f.targets.Delete(f.ctx, f.manager, f.project, tg.ID, meta))
	if got := f.audits(); !slices.Equal(got[len(got)-4:], []string{"analyst started", "manager finished cancelled", "analyst started", "manager finished cancelled"}) {
		t.Errorf("audit = %q", got)
	}

	// Something that nobody saved here is not right when its turn comes.
	tg, u = f.customer()
	f.start(tg, u)
	f.worker = f.newWorker(2)
	if n := f.work(f.ctx); n != 0 {
		t.Errorf("%d ran with another key", n)
	}
	_, err := f.get(tg, u)
	wantErr(t, "with another key", err, ErrNotTested)
}
