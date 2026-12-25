package scans

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

const (
	password = "Password-Value-1"
	loginURL = "https://portal.example.com:8080/login"
	// needed is what the login test recorded.
	needed = `{"status": "passed", "step": "check_session", "needed": [{"method": "POST", "url": "` + loginURL + `"}]}`
)

type opener struct{ until time.Time }

func (o opener) Open(context.Context, []byte, signin.Secret) (signin.OpenedCertificate, error) {
	return signin.OpenedCertificate{PEM: "Key-Value-1", Subject: "CN=a", Issuer: "CN=b", NotAfter: o.until}, nil
}

// grayFixture has a target that signs in on a host apart, with a private
// address, and a test user whose login test passed.
type grayFixture struct {
	*targetFixture
	users *testusers.Service
	tg    targets.Target
	user  testusers.TestUser
	// address is the approval of the sign-in host.
	address uuid.UUID
}

func newGrayFixture(t *testing.T) *grayFixture {
	t.Helper()
	f := &grayFixture{targetFixture: newTargetFixture(t)}
	f.users = testusers.NewService(f.pool, f.key, opener{f.clock.Add(24 * time.Hour)})
	f.tg = f.signingIn("shop")
	f.address = f.approve()
	f.user = f.customer(f.tg)
	f.tested(f.user, "passed")
	return f
}

func (f *grayFixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *grayFixture) signingIn(name string) targets.Target {
	f.t.Helper()
	tg, err := f.targets.Add(f.ctx, f.manager, f.project, targets.Input{
		Name: name, StartURL: "https://" + shop.Name + "/", MaxRequestsPerSec: 10,
		Scope: scope.Scope{Hosts: []scope.Host{shop}, SignIn: []scope.Host{portal}, Excluded: []string{"/logout"}},
	}, testMeta)
	f.ok(err)
	tg, err = f.targets.Authorise(f.ctx, f.manager, f.project, tg.ID, tg.Version, "Contract 14", testMeta)
	f.ok(err)
	return tg
}

func (f *grayFixture) customer(tg targets.Target) testusers.TestUser {
	f.t.Helper()
	u, err := f.users.Add(f.ctx, f.manager, f.project, tg.ID, customerInput(), nil, testMeta)
	f.ok(err)
	return u
}

func customerInput() signin.Input {
	return signin.Input{
		Name: "Customer", Method: signin.MethodPage,
		Settings:    signin.Settings{Username: "test@example.com", Page: &signin.Page{URL: loginURL}, TOTP: &signin.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}},
		Credentials: signin.Credentials{Password: password, TOTPSeed: "JBSWY3DPEHPK3PXP"},
	}
}

// tested leaves the last login test of a test user as if it had ended so.
func (f *grayFixture) tested(u testusers.TestUser, status string) {
	f.t.Helper()
	_, _ = f.pool.Exec(f.ctx, "DELETE FROM login_tests WHERE test_user_id = $1", u.ID)
	switch status {
	case "":
	case "queued":
		f.exec(`INSERT INTO login_tests (test_user_id, id, started_by, created_at, steps) VALUES ($1, $2, $3, now(), '[]')`, u.ID, uuid.New(), f.analyst.UserID)
	default:
		f.exec(`INSERT INTO login_tests (test_user_id, id, status, started_by, created_at, started_at, finished_at, steps, result)
			VALUES ($1, $2, $3, $4, now(), now(), now(), '[]', $5)`, u.ID, uuid.New(), status, f.analyst.UserID, needed)
	}
}

func (f *grayFixture) launchAs(p auth.Principal, change func(*Launch)) (Scan, error) {
	l := Launch{Mode: ModeGrayBox, TargetID: &f.tg.ID, TestUserID: &f.user.ID, Intensity: IntensityPassive, Tools: []string{"zap"}}
	if change != nil {
		change(&l)
	}
	return f.svc.Launch(f.ctx, p, f.project, l, testMeta)
}

func (f *grayFixture) gray() Scan {
	f.t.Helper()
	f.clock = f.clock.Add(time.Hour)
	s, err := f.launchAs(f.analyst, nil)
	f.ok(err)
	return s
}

func (f *grayFixture) lastCode() (n int64) {
	f.t.Helper()
	f.ok(f.pool.QueryRow(f.ctx, "SELECT last_code FROM target_test_users WHERE id = $1", f.user.ID).Scan(&n))
	return n
}

func TestLaunchGrayBoxRefusals(t *testing.T) {
	f := newGrayFixture(t)
	other := f.authorised("other")
	stranger := f.testUser(other, 1, "Stranger")
	for name, c := range map[string]struct {
		change func(*Launch)
		want   error
	}{
		"no test user":          {func(l *Launch) { l.TestUserID = nil }, ErrInvalid},
		"no target":             {func(l *Launch) { l.TargetID = nil }, ErrInvalid},
		"black box with one":    {func(l *Launch) { l.Mode = ModeBlackBox }, ErrInvalid},
		"no intensity":          {func(l *Launch) { l.Intensity = "" }, ErrInvalid},
		"a tool for code":       {func(l *Launch) { l.Tools = []string{"opengrep"} }, ErrToolUnavailable},
		"full, not confirmed":   {func(l *Launch) { l.Intensity = IntensityFull }, ErrNotConfirmed},
		"another version":       {func(l *Launch) { l.TargetVersion = new(f.tg.Version + 1) }, targets.ErrChanged},
		"another test user now": {func(l *Launch) { l.TestUserVersion = new(f.user.Version + 1) }, testusers.ErrChanged},
		"version of nobody": {func(l *Launch) {
			l.Mode, l.TestUserID, l.TestUserVersion = ModeBlackBox, nil, &f.user.Version
		}, ErrInvalid},
		"unknown target":        {func(l *Launch) { l.TargetID = new(uuid.New()) }, targets.ErrNotFound},
		"unknown test user":     {func(l *Launch) { l.TestUserID = new(uuid.New()) }, testusers.ErrNotFound},
		"one of another target": {func(l *Launch) { l.TestUserID = &stranger }, testusers.ErrNotFound},
	} {
		_, err := f.launchAs(f.analyst, c.change)
		wantErr(t, name, err, c.want)
	}
	_, err := f.launchAs(f.viewer, nil)
	wantErr(t, "viewer", err, projects.ErrForbidden)
	_, err = f.launchAs(f.outsider, nil)
	wantErr(t, "outsider", err, projects.ErrNotFound)
	// With the IDs of another project (SEC-31).
	_, err = f.svc.Launch(f.ctx, f.outsider, f.other, Launch{Mode: ModeGrayBox, TargetID: &f.tg.ID, TestUserID: &f.user.ID, Intensity: IntensityPassive, Tools: []string{"zap"}}, testMeta)
	wantErr(t, "another project", err, targets.ErrNotFound)

	for _, status := range []string{"", "queued", "failed", "not_confirmed"} {
		f.tested(f.user, status)
		_, err = f.launchAs(f.analyst, nil)
		wantErr(t, "login test "+status, err, ErrLoginTest)
	}
	f.tested(f.user, "passed")

	f.svc.cfg.Box = testKey(t, 2)
	_, err = f.launchAs(f.analyst, nil)
	wantErr(t, "another key", err, testusers.ErrUnreadable)
	f.svc.cfg.Box = nil
	_, err = f.launchAs(f.analyst, nil)
	wantErr(t, "without a key", err, ErrInvalid)
	f.svc.cfg.Box = f.key

	cert, err := f.users.Add(f.ctx, f.manager, f.project, f.tg.ID, signin.Input{
		Name: "Partner", Method: signin.MethodCertificate, Settings: signin.Settings{Certificate: &signin.Certificate{Hosts: []scope.Host{shop}}},
	}, &testusers.File{Content: []byte("p12")}, testMeta)
	f.ok(err)
	f.tested(cert, "passed")
	f.clock = f.clock.Add(48 * time.Hour)
	_, err = f.launchAs(f.analyst, func(l *Launch) { l.TestUserID = &cert.ID })
	wantErr(t, "expired", err, testusers.ErrExpired)

	// A sign-in host whose address nobody approved stops it, and the page of
	// a login that is not in the target any more. Black box scans go on.
	waits := f.signingIn("waits")
	u := f.customer(waits)
	f.tested(u, "passed")
	on := func(l *Launch) { l.TargetID, l.TestUserID = &waits.ID, &u.ID }
	_, err = f.launchAs(f.analyst, on)
	wantErr(t, "address not approved", err, targets.ErrNotApproved)
	in := waits.Input
	in.Scope.SignIn = nil
	waits, err = f.targets.Update(f.ctx, f.manager, f.project, waits.ID, waits.Version, in, false, testMeta)
	f.ok(err)
	f.tested(u, "passed")
	_, err = f.launchAs(f.analyst, on)
	wantErr(t, "outdated", err, testusers.ErrOutdated)
	if n := len(f.audit(f.project)); n != 0 {
		t.Errorf("%d audit events", n)
	}
	f.launchOn(waits, IntensityPassive)

	for _, p := range []auth.Principal{f.analyst, f.manager, f.admin} {
		if _, err := f.launchAs(p, nil); err != nil {
			t.Errorf("%s: %v", p.Username, err)
		}
	}
	_, err = f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta)
	f.ok(err)
	_, err = f.launchAs(f.manager, nil)
	wantErr(t, "archived", err, projects.ErrArchived)
}

func TestLifeOfAGrayBoxScan(t *testing.T) {
	f := newGrayFixture(t)
	s := f.gray()
	if s.Mode != ModeGrayBox || s.TestUser == nil || *s.TestUser != (TestUser{ID: f.user.ID, Name: "Customer", Method: "login_page"}) || !slices.Equal(s.Target.Scope.SignIn, []scope.Host{portal}) {
		t.Fatalf("launched %+v", s)
	}
	events := f.audit(f.project)
	if d := details(t, events[0]); d["mode"] != "gray_box" || d["test_user_id"] != f.user.ID.String() || d["test_user_name"] != "Customer" || d["method"] != "login_page" {
		t.Errorf("audit = %v", d)
	}

	// Nobody changes the test user while the scan needs it.
	inUse := func(step string, want error) {
		t.Helper()
		in := customerInput()
		in.Settings.Username = "other@example.com"
		_, err := f.users.Update(f.ctx, f.manager, f.project, f.tg.ID, f.user.ID, f.user.Version, in, nil, testMeta)
		wantErr(t, step+": edit", err, want)
		wantErr(t, step+": delete", f.users.Delete(f.ctx, f.manager, f.project, f.tg.ID, f.user.ID, testMeta), want)
		all, err := f.users.List(f.ctx, f.viewer, f.project, f.tg.ID)
		f.ok(err)
		if len(all) > 0 && (all[0].UsedBy != nil) != (want != nil) {
			t.Errorf("%s: %+v", step, all[0])
		}
	}
	inUse("queued", testusers.ErrInUse)

	// The target can change, and that deletes the login test. The scan goes on
	// as it was launched.
	in := f.tg.Input
	in.Scope.Hosts, in.MaxRequestsPerSec = []scope.Host{shop, {Name: "other.example.com", Port: 443}}, 50
	_, err := f.targets.Update(f.ctx, f.manager, f.project, f.tg.ID, f.tg.Version, in, true, testMeta)
	f.ok(err)

	now := f.clock.Unix() / 30
	code, err := f.user.Settings.TOTP.Code("JBSWY3DPEHPK3PXP", now)
	f.ok(err)
	f.access.state.Blocked = []gateway.Blocked{{Method: "GET", URL: "https://cdn.example.com/" + password + "/" + code.Reveal(), Reason: gateway.ReasonHost, Count: 1}}
	unsure := at("10020", true, "https://shop.example.com/")
	unsure.HTTP.Unsure = true
	f.tool.out = &Outcome{Findings: []Finding{unsure, at("40012", false, "https://shop.example.com/a")}, Dynamic: &Dynamic{Session: &engine.Session{State: engine.SessionSignedIn, Renewals: 5, LostSeconds: 40}}}
	f.tool.codes = []int64{now, 9_000_000_000}
	job := f.claim()
	inUse("running", testusers.ErrInUse)
	f.sched.Process(f.ctx, job)

	g := f.access.opened[0]
	if g.Mode != gateway.Passive || g.RequestsPerSecond != 10 || !slices.Equal(g.Scope.Hosts, []scope.Host{shop}) || !slices.Equal(g.Scope.SignIn, []scope.Host{portal}) ||
		len(g.Approved) != 1 || g.Approved[0] != (gateway.Approval{Host: portal, Address: portalAddress}) ||
		!slices.Equal(g.Needed, []gateway.Request{{Method: "POST", URL: loginURL}}) || !strings.Contains(string(g.Handover), password) {
		t.Errorf("opened %+v", g)
	}
	sign := f.tool.jobs[0].Target.SignIn
	if c := sign.Config; c.Method != signin.MethodPage || c.StartURL != f.tg.StartURL || len(c.Scope.SignIn) != 1 || c.Seconds != 170 || strings.Contains(fmt.Sprintf("%+v", c), password) {
		t.Errorf("config = %+v", c)
	}
	if got := sign.Hide.Hide(password + " " + code.Reveal()); got != "[hidden] [hidden]" {
		t.Errorf("hidden = %q", got)
	}
	got := f.get(s.ID)
	if j := got.Jobs[0]; got.Status != StatusDone || *j.Findings != 2 || j.Session == nil || *j.Session != (engine.Session{State: engine.SessionSignedIn, Renewals: 5, LostSeconds: 40}) || j.SignIn != nil {
		t.Errorf("ended %+v, %+v", got, got.Jobs[0].Session)
	}
	var sure, not int
	f.ok(f.pool.QueryRow(f.ctx, "SELECT count(*) FILTER (WHERE NOT session_lost), count(*) FILTER (WHERE session_lost) FROM finding_evidence").Scan(&sure, &not))
	if sure != 1 || not != 1 {
		t.Errorf("%d findings with a session and %d without", sure, not)
	}
	page, err := f.svc.BlockedRequests(f.ctx, f.viewer, f.project, s.ID, nil, 50, 0)
	if err != nil || page.Requests[0].URL != "https://cdn.example.com/[hidden]/[hidden]" {
		t.Errorf("blocked = %+v, %v", page, err)
	}
	if n := f.lastCode(); n != now {
		t.Errorf("last code %d, want %d", n, now)
	}
	inUse("ended", nil)

	// The scan keeps who it was.
	if got = f.get(s.ID); got.TestUser == nil || got.TestUser.Name != "Customer" {
		t.Errorf("deleted test user: %+v", got.TestUser)
	}
}

func TestFullGrayBoxScan(t *testing.T) {
	f := newGrayFixture(t)
	_, err := f.launchAs(f.analyst, func(l *Launch) { l.Intensity, l.AcceptChanges = IntensityFull, true })
	f.ok(err)
	f.sched.Process(f.ctx, f.claim())
	// It may send anything, so the gateway needs no list.
	if g := f.access.opened[0]; g.Mode != gateway.Full || len(g.Needed) != 0 {
		t.Errorf("opened %+v", g)
	}
}

func TestGrayBoxFailures(t *testing.T) {
	one := []Finding{at("40012", false, "https://shop.example.com/a")}
	sso := scope.Host{Name: "sso.example.com", Port: 443}
	refused := func(h *scope.Host) *engine.Result {
		return &engine.Result{Status: engine.Failed, Step: engine.StepCheck, Reason: engine.ReasonHost, Host: h, Detail: "no"}
	}
	blocked := []gateway.Blocked{{Method: "GET", URL: "https://sso.example.com/", Reason: gateway.ReasonHost, Count: 1}}
	lost := &engine.Session{State: engine.SessionLost, Renewals: 2}
	for name, c := range map[string]struct {
		out      Outcome
		blocked  []gateway.Blocked
		want     string
		findings int // -1: not kept
		signIn   *engine.Result
		session  *engine.Session
	}{
		"session lost":        {out: Outcome{Findings: one, Dynamic: &Dynamic{Partial: JobFailSession, Session: lost}}, want: JobFailSession, findings: 1, session: lost},
		"could not sign in":   {out: Outcome{Dynamic: &Dynamic{SignIn: refused(&sso), Session: lost}}, blocked: blocked, want: JobFailSignIn, findings: -1, signIn: refused(&sso), session: lost},
		"a host that it made": {out: Outcome{Findings: one, Dynamic: &Dynamic{SignIn: refused(&sso)}}, want: JobFailSignIn, findings: -1, signIn: refused(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGrayFixture(t)
			s := f.gray()
			*f.tool.out, f.access.state.Blocked = c.out, c.blocked
			f.sched.Process(f.ctx, f.claim())
			j := f.get(s.ID).Jobs[0]
			if j.Status != StatusFailed || deref(j.FailReason) != c.want || j.Partial != (c.findings >= 0) || (j.Findings != nil) != (c.findings >= 0) || f.countFindings(s.ID) != max(c.findings, 0) {
				t.Fatalf("job %+v, reason %v", j, deref(j.FailReason))
			}
			same := func(what string, got, want any) {
				a, _ := json.Marshal(got)
				b, _ := json.Marshal(want)
				if string(a) != string(b) {
					t.Errorf("%s = %s, want %s", what, a, b)
				}
			}
			same("sign in", j.SignIn, c.signIn)
			same("session", j.Session, c.session)
		})
	}
}

func TestGrayBoxLogHidesCredentials(t *testing.T) {
	f := newGrayFixture(t)
	var log bytes.Buffer
	f.sched.logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.gray()
	f.box.returns(jobs.Result{Stderr: []byte(strings.Repeat("a", maxLoggedStderr-5) + password)}, nil)
	f.sched.Process(f.ctx, f.claim())
	if !strings.Contains(log.String(), "stderr=aaa") || strings.Contains(log.String(), password[:5]) {
		t.Errorf("log: %s", log.String())
	}
}

// What can happen since the scan was launched. No request is sent.
func TestGrayBoxCannotStart(t *testing.T) {
	f := newGrayFixture(t)
	ended := func(step string, want engine.Reason) {
		t.Helper()
		id := f.gray().ID
		f.sched.Process(f.ctx, f.claim())
		if j := f.get(id).Jobs[0]; deref(j.FailReason) != JobFailSignIn || j.SignIn == nil || j.SignIn.Reason != want || len(f.access.opened) != 0 {
			t.Errorf("%s: %+v %+v", step, j, j.SignIn)
		}
	}
	f.sched.box = testKey(t, 2)
	ended("another key", ReasonUnreadable)
	f.sched.box = f.key

	cert, err := f.users.Add(f.ctx, f.manager, f.project, f.tg.ID, signin.Input{
		Name: "Partner", Method: signin.MethodCertificate, Settings: signin.Settings{Certificate: &signin.Certificate{Hosts: []scope.Host{shop}}},
	}, &testusers.File{Content: []byte("p12")}, testMeta)
	f.ok(err)
	f.tested(cert, "passed")
	f.user = cert
	f.gray()
	f.sched.Process(f.ctx, f.claim())
	if c := f.access.opened[0].ClientCertificate; c == nil || string(c.PEM) != "Key-Value-1" || !slices.Equal(c.Hosts, []scope.Host{shop}) || strings.Contains(string(f.access.opened[0].Handover), "Key-Value") {
		t.Errorf("certificate = %+v", c)
	}
	f.access.opened = nil
	_, err = f.launchAs(f.analyst, nil)
	f.ok(err)
	f.clock = f.clock.Add(48 * time.Hour)
	f.sched.Process(f.ctx, f.claim())
	if j := f.scans(f.viewer, &f.project, Filter{Limit: 1}).Scans[0].Jobs[0]; j.SignIn == nil || j.SignIn.Reason != ReasonExpired || len(f.access.opened) != 0 {
		t.Errorf("expired: %+v", j)
	}
}

func TestCancelWhileItSignsIn(t *testing.T) {
	f := newGrayFixture(t)
	s := f.gray()
	n := f.clock.Unix() / 30
	f.tool.codes, f.tool.session = []int64{n}, &engine.Session{State: engine.SessionSigningIn}
	done := f.running(f.claim())
	until(t, "session", func() bool {
		j := f.get(s.ID).Jobs[0]
		return j.Session != nil && j.Session.State == engine.SessionSigningIn && f.lastCode() == n
	})
	_, err := f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta)
	f.ok(err)
	wait(t, "cancel", done)
	if got := f.get(s.ID); got.Status != StatusCancelled || got.Jobs[0].Findings != nil {
		t.Errorf("after cancelling: %+v", got)
	}
}

// A cancelled job goes on until its worker sees it. Until then its test user is
// in use, and no other scan of the target starts.
func TestCancelledScanIsStillStopping(t *testing.T) {
	f := newGrayFixture(t)
	check := func(step string, want bool) {
		t.Helper()
		u, err := testusers.Load(f.ctx, sqlc.New(f.pool), f.key, f.tg.ID, f.user.ID, f.clock)
		if err != nil || (u.UsedBy != nil) != want {
			t.Errorf("%s: used by %+v, %v", step, u.UsedBy, err)
		}
	}
	cancel := func(s Scan) {
		t.Helper()
		_, err := f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta)
		f.ok(err)
	}
	cancel(f.gray())
	check("cancelled in the queue", false)

	s := f.gray()
	job := f.claim()
	cancel(s)
	check("stopping", true)
	if u, err := testusers.Load(f.ctx, sqlc.New(f.pool), f.key, f.tg.ID, f.user.ID, f.clock); err != nil || *u.UsedBy != (testusers.UsedBy{ID: s.ID, Number: s.Number, Status: "cancelled"}) {
		t.Errorf("used by %+v, %v", u.UsedBy, err)
	}
	now := f.clock
	black := f.launchOn(f.tg, IntensityPassive)
	f.clock = now // launching moves it an hour
	f.noClaim()
	f.box.run = func(ctx context.Context, _ jobs.Spec) (jobs.Result, error) {
		<-ctx.Done()
		return jobs.Result{}, ctx.Err()
	}
	f.sched.Process(f.ctx, job)
	check("stopped", false)
	if got := f.claim(); got.ScanID != black.ID {
		t.Errorf("claimed %+v", got)
	}
	cancel(black)

	// Its worker is gone.
	f.exec("UPDATE scan_jobs SET seen_at = NULL")
	s = f.gray()
	f.claim()
	cancel(s)
	check("without its worker", true)
	f.clock = f.clock.Add(unseenFor + time.Second)
	check("later", false)
}

// A worker that stops leaves the scan for the next one, which does not use the
// same code again.
func TestGrayBoxWorkerStops(t *testing.T) {
	f := newGrayFixture(t)
	s := f.gray()
	n := f.clock.Unix() / 30
	ctx, stop := context.WithCancel(f.ctx)
	f.box.run = func(ctx context.Context, spec jobs.Spec) (jobs.Result, error) {
		spec.Watch([]byte("crawling"))
		stop()
		<-ctx.Done()
		return jobs.Result{}, ctx.Err()
	}
	f.tool.session = &engine.Session{State: engine.SessionSignedIn}
	f.sched.Process(ctx, f.claim())
	if j := f.jobRow(s.ID, "zap"); j.Status != "queued" || j.Session != nil || f.lastCode() != n {
		t.Fatalf("job %+v, last code %d", j, f.lastCode())
	}
	f.box.returns(jobs.Result{}, nil)
	f.tool.out = &Outcome{Dynamic: &Dynamic{Session: f.tool.session}}
	f.sched = f.scheduler()
	f.clock = f.clock.Add(time.Minute)
	f.sched.Process(f.ctx, f.claim())
	if got := f.get(s.ID); got.Status != StatusDone || f.tool.jobs[0].Target.SignIn.Config.LastCode != n {
		t.Errorf("after the restart: %+v", got)
	}
}

func TestGatewayNotReadyToSignIn(t *testing.T) {
	f := newGrayFixture(t)
	s := f.gray()
	f.tool.out.Dynamic.SignIn = &engine.Result{Status: engine.Failed, Step: engine.StepOpen, Reason: engine.ReasonPage}
	f.access.state.Problems = []gateway.Problem{{Host: portal, Reason: gateway.ReasonGateway}}
	f.sched.Process(f.ctx, f.claim())
	if j := f.jobRow(s.ID, "zap"); j.Status != "queued" {
		t.Errorf("job %+v", j)
	}
}

func TestRevokingASignInHost(t *testing.T) {
	f := newGrayFixture(t)
	gray := f.gray()
	black := f.launchOn(f.tg, IntensityPassive)
	_, err := f.targets.Revoke(f.ctx, f.admin, f.address, testMeta)
	f.ok(err)
	if a, b := f.get(gray.ID).Status, f.get(black.ID).Status; a != StatusCancelled || b != StatusQueued {
		t.Errorf("gray box %s, black box %s", a, b)
	}
}

// Without a session for a while, or without knowing it, a scan cannot say that
// something is gone.
func TestTimeWithoutASessionFixesNothing(t *testing.T) {
	f := newTargetFixture(t)
	tg := f.authorised("shop")
	customer := f.testUser(tg, 1, "Customer")
	f.as = &customer
	const home = "https://shop.example.com/"
	f.scan(tg, false, "10020", []string{home}, at("10020", true, home))
	for name, session := range map[string]*engine.Session{"lost for a while": {State: engine.SessionSignedIn, LostSeconds: 1}, "not known": nil} {
		s := f.launchOn(tg, IntensityFull)
		f.exec(`UPDATE scans s SET mode = 'gray_box', test_user_id = u.id, test_user_name = u.name, test_user_method = u.method
			FROM target_test_users u WHERE s.id = $1 AND u.id = $2`, s.ID, customer)
		*f.tool.out = Outcome{Dynamic: &Dynamic{Rules: []string{"10020"}, Session: session}}
		f.sched.Process(f.ctx, f.claim())
		f.who(name, tg, "10020 open: Customer@1-1")
	}
	f.scan(tg, false, "10020", []string{home})
	f.who("with a session", tg, "10020 fixed: Customer@1-1 gone")
}

func TestGrayBoxMigrationDownAndUp(t *testing.T) {
	f := newGrayFixture(t)
	session := &engine.Session{State: engine.SessionLost}
	first, second := f.gray(), f.gray()
	f.tool.out = &Outcome{Findings: []Finding{at("40012", false, "https://shop.example.com/a")}, Dynamic: &Dynamic{Partial: JobFailSession, Session: session}}
	f.sched.Process(f.ctx, f.claim())
	f.tool.out = &Outcome{Dynamic: &Dynamic{SignIn: &engine.Result{Status: engine.Failed, Reason: engine.ReasonCredentials}, Session: session}}
	f.sched.Process(f.ctx, f.claim())
	f.exec("UPDATE scan_jobs SET phase = 'signing_in'")
	m, err := db.NewMigrator(f.pool)
	f.ok(err)
	defer func() { _ = m.Close() }()
	f.ok(errors.Join(m.DownTo(f.ctx, 24), m.Up(f.ctx, slog.New(slog.DiscardHandler))))
	for id, want := range map[uuid.UUID]string{first.ID: JobFailTimeout, second.ID: JobFailToolError} {
		if j := f.get(id).Jobs[0]; deref(j.FailReason) != want || j.Session != nil || j.Phase != nil {
			t.Errorf("down and up: %+v, want %s", j, want)
		}
	}
}
