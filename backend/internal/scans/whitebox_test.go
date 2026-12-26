package scans

import (
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

// whiteFixture has a scheduler for the code besides the one for targets.
type whiteFixture struct {
	*grayFixture
	code   *Scheduler
	onCode *Outcome
}

var whiteTools = []string{"opengrep", "trivy-secrets", "zap"}

func newWhiteFixture(t *testing.T) *whiteFixture {
	t.Helper()
	f := &whiteFixture{grayFixture: newGrayFixture(t), onCode: &Outcome{}}
	f.svc.cfg.Available = []string{"opengrep", "trivy-sca", "trivy-secrets"}
	f.svc.cfg.Correlated = []string{"opengrep", "zap"}
	f.sched.cfg.After = []string{"opengrep", "trivy-secrets"}
	var tools []Tool
	for _, name := range f.svc.cfg.Available {
		tools = append(tools, scriptedTool{fakeTool{name: name, timeout: time.Minute}, f.onCode})
	}
	var err error
	f.code, err = NewScheduler(f.pool, f.box, tools, SchedulerConfig{}, slog.New(slog.DiscardHandler))
	f.ok(err)
	f.code.now = f.sched.now
	return f
}

func (f *whiteFixture) launchWhite(p auth.Principal, change func(*Launch)) (Scan, error) {
	upload := f.upload(f.project, "ready")
	l := Launch{Mode: ModeWhiteBox, UploadID: &upload, TargetID: &f.tg.ID, Intensity: IntensityPassive, Tools: whiteTools}
	if change != nil {
		change(&l)
	}
	return f.svc.Launch(f.ctx, p, f.project, l, testMeta)
}

// onTheCode runs the next job of a tool of the code.
func (f *whiteFixture) onTheCode(want string, out Outcome) {
	f.t.Helper()
	f.code.names = []string{want}
	j, ok, err := f.code.Claim(f.ctx)
	if err != nil || !ok || j.Tool != want || j.Target != nil {
		f.t.Fatalf("claim: %+v, %v, %v, want %s", j, ok, err, want)
	}
	*f.onCode = out
	f.code.Process(f.ctx, j)
}

// white runs a whole white box scan. The pages of the target all answer.
func (f *whiteFixture) white(as *uuid.UUID, onCode, onTarget []Finding) Scan {
	f.t.Helper()
	f.clock = f.clock.Add(time.Hour)
	s, err := f.launchWhite(f.analyst, func(l *Launch) { l.TestUserID, l.Tools = as, []string{"opengrep", "zap"} })
	f.ok(err)
	f.onTheCode("opengrep", found(onCode...))
	f.onTheTarget(onTarget...)
	if got := f.get(s.ID); got.Status != StatusDone {
		f.t.Fatalf("scan: %+v", got)
	}
	return s
}

const page = "https://shop.example.com/a"

func (f *whiteFixture) onTheTarget(fs ...Finding) {
	f.t.Helper()
	*f.tool.out = Outcome{Findings: fs, Dynamic: &Dynamic{Rules: []string{"40018"}}}
	l, _ := scope.Locate(page)
	f.access.state.Pages = []string{l.PageID()}
	f.sched.Process(f.ctx, f.claim())
}

// all describes the vulnerabilities of the project: the rule, the status, the
// first and last scans, and the modes that found them.
func (f *whiteFixture) all(step string, want ...string) {
	f.t.Helper()
	var got []string
	f.ok(f.pool.QueryRow(f.ctx, `SELECT COALESCE(array_agg(format('%s %s %s-%s %s', f.rule_id, v.status, a.number, b.number, array_to_string(v.modes, '+')) ORDER BY f.rule_id), '{}')
		FROM vulnerabilities v JOIN findings f ON f.id = v.cvss40_finding_id JOIN scans a ON a.id = v.first_scan_id JOIN scans b ON b.id = v.last_scan_id
		WHERE v.project_id = $1`, f.project).Scan(&got))
	if !slices.Equal(got, want) {
		f.t.Fatalf("%s:\n got %q\nwant %q", step, got, want)
	}
}

func TestLaunchWhiteBoxRefusals(t *testing.T) {
	f := newWhiteFixture(t)
	elsewhere, used := f.upload(f.other, "ready"), f.upload(f.project, "ready")
	f.launch(used, "opengrep")
	other := f.signingIn("untested")
	f.approve()
	untested := f.customer(other)
	f.svc.cfg.NeedDatabase = []string{"trivy-sca"}
	events := len(f.audit(f.project))
	for name, c := range map[string]struct {
		change func(*Launch)
		want   error
	}{
		"no code":             {func(l *Launch) { l.UploadID = nil }, ErrInvalid},
		"no target":           {func(l *Launch) { l.TargetID = nil }, ErrInvalid},
		"no intensity":        {func(l *Launch) { l.Intensity = "" }, ErrInvalid},
		"without Opengrep":    {func(l *Launch) { l.Tools = []string{"zap", "trivy-secrets"} }, ErrInvalid},
		"without ZAP":         {func(l *Launch) { l.Tools = []string{"opengrep"} }, ErrInvalid},
		"no such tool":        {func(l *Launch) { l.Tools = append(slices.Clone(l.Tools), "nuclei") }, ErrToolUnavailable},
		"no database":         {func(l *Launch) { l.Tools = append(slices.Clone(l.Tools), "trivy-sca") }, ErrToolUnavailable},
		"version of nobody":   {func(l *Launch) { l.TestUserVersion = new(int32(1)) }, ErrInvalid},
		"full, not confirmed": {func(l *Launch) { l.Intensity = IntensityFull }, ErrNotConfirmed},
		"code of another":     {func(l *Launch) { l.UploadID = &elsewhere }, ErrUploadNotFound},
		"code used":           {func(l *Launch) { l.UploadID = &used }, ErrUploadUsed},
		"unknown target":      {func(l *Launch) { l.TargetID = new(uuid.New()) }, targets.ErrNotFound},
		"target changed":      {func(l *Launch) { l.TargetVersion = new(f.tg.Version + 1) }, targets.ErrChanged},
		"not authorised":      {func(l *Launch) { l.TargetID = new(f.add("new").ID) }, targets.ErrNotAuthorised},
		"unknown user":        {func(l *Launch) { l.TestUserID = new(uuid.New()) }, testusers.ErrNotFound},
		"user of another":     {func(l *Launch) { l.TestUserID = &untested.ID }, testusers.ErrNotFound},
		"user changed":        {func(l *Launch) { l.TestUserID, l.TestUserVersion = &f.user.ID, new(f.user.Version+1) }, testusers.ErrChanged},
		"user without a test": {func(l *Launch) { l.TargetID, l.TestUserID = &other.ID, &untested.ID }, ErrLoginTest},
		"in black box, a user": {func(l *Launch) {
			l.Mode, l.UploadID, l.TestUserID, l.Tools = ModeBlackBox, nil, &f.user.ID, []string{"zap"}
		}, ErrInvalid},
	} {
		_, err := f.launchWhite(f.analyst, c.change)
		wantErr(t, name, err, c.want)
	}
	_, err := f.launchWhite(f.viewer, nil)
	wantErr(t, "viewer", err, projects.ErrForbidden)
	_, err = f.launchWhite(f.outsider, nil)
	wantErr(t, "outsider", err, projects.ErrNotFound)
	if n := len(f.audit(f.project)); n != events {
		t.Errorf("%d more audit events", n-events)
	}
	// What is refused for its target does not use up its code.
	var free int
	f.ok(f.pool.QueryRow(f.ctx, `SELECT count(*) FROM code_uploads WHERE scan_launched_at IS NOT NULL`).Scan(&free))
	if free != 1 {
		t.Errorf("%d uploads used", free)
	}
}

func TestLifeOfAWhiteBoxScan(t *testing.T) {
	for name, signedIn := range map[string]bool{"without signing in": false, "as a test user": true} {
		t.Run(name, func(t *testing.T) {
			f := newWhiteFixture(t)
			s, err := f.launchWhite(f.analyst, func(l *Launch) {
				if signedIn {
					l.TestUserID = &f.user.ID
				}
			})
			f.ok(err)
			if s.Mode != ModeWhiteBox || s.UploadFileName != "app.zip" || s.Target == nil || s.Target.Name != "shop" || s.Intensity != IntensityPassive || (s.TestUser != nil) != signedIn {
				t.Errorf("scan = %+v", s)
			}
			// Only who signs in uses the sign-in hosts.
			if (len(s.Target.Scope.SignIn) > 0) != signedIn || (len(s.Target.SignInRequests) > 0) != signedIn {
				t.Errorf("target = %+v", s.Target)
			}
			details := string(f.audit(f.project)[0].Details)
			for _, want := range []string{"upload_id", "target_id", "authorisation_id", `"intensity": "passive"`, `"mode": "white_box"`} {
				if !strings.Contains(details, want) {
					t.Errorf("%s is not in the audit log: %s", want, details)
				}
			}
			if strings.Contains(details, "test_user_id") != signedIn {
				t.Errorf("audit log: %s", details)
			}

			// ZAP waits for both tools of the code.
			f.noClaim()
			f.onTheCode("opengrep", found(sampleFinding(1)))
			f.noClaim()
			f.onTheCode("trivy-secrets", found())
			f.onTheTarget(at("40018", false, page))
			got := f.get(s.ID)
			if got.Status != StatusDone || *got.Jobs[0].Findings != 1 || *got.Jobs[2].Findings != 1 {
				t.Errorf("scan = %+v", got)
			}
			if opened := f.access.opened[0]; (len(opened.Needed) > 0) != signedIn {
				t.Errorf("access = %+v", opened)
			}
			f.all("both sides", "40018 open 1-1 white_box", sampleFinding(1).RuleID+" open 1-1 white_box")
		})
	}
}

func TestZAPDoesNotWaitForever(t *testing.T) {
	f := newWhiteFixture(t)
	// The code is still being extracted.
	upload := f.upload(f.project, "extracting")
	f.exec(`INSERT INTO vulnerability_db (updated_at) VALUES (now())`)
	s, err := f.launchWhite(f.analyst, func(l *Launch) { l.UploadID, l.Tools = &upload, append([]string{"trivy-sca"}, whiteTools...) })
	f.ok(err)
	f.noClaim()
	f.setUpload(upload, "ready")

	// It starts although Opengrep failed and the dependencies are not done.
	f.exec(`UPDATE scan_jobs SET run_after = now() + interval '100 years' WHERE scan_id = $1 AND tool = 'trivy-sca'`, s.ID)
	f.box.returns(jobs.Result{TimedOut: true}, nil)
	f.onTheCode("opengrep", Outcome{})
	f.box.returns(jobs.Result{}, nil)
	f.onTheCode("trivy-secrets", found())
	f.onTheTarget(at("40018", false, page))
	f.exec(`UPDATE scan_jobs SET run_after = NULL WHERE scan_id = $1`, s.ID)
	f.onTheCode("trivy-sca", found())
	got := f.get(s.ID)
	if got.Status != StatusFailed || deref(got.Jobs[1].FailReason) != JobFailTimeout {
		t.Errorf("scan = %+v", got)
	}
	f.all("what ZAP found", "40018 open 1-1 white_box")

	// The next scan of the target takes its turn, and cancelling ends the wait.
	first, err := f.launchWhite(f.analyst, nil)
	f.ok(err)
	next := f.launchOn(f.tg, IntensityPassive)
	f.noClaim()
	_, err = f.svc.Cancel(f.ctx, f.analyst, f.project, first.ID, testMeta)
	f.ok(err)
	if j := f.claim(); j.ScanID != next.ID {
		t.Errorf("claimed a job of %s", j.ScanID)
	}
	if _, ok, err := f.code.Claim(f.ctx); ok || err != nil {
		t.Errorf("a cancelled job was claimed: %v", err)
	}
}

func TestVulnerabilitiesAcrossModes(t *testing.T) {
	f := newWhiteFixture(t)
	code, flaw := sampleFinding(1), at("40018", false, page)
	rule := code.RuleID
	news := func(step string, wantCode, wantTarget bool) {
		t.Helper()
		rows, err := f.q.NewestComparableScans(f.ctx, []uuid.UUID{f.project})
		f.ok(err)
		var onCode, onTarget bool
		for _, r := range rows {
			onCode, onTarget = onCode || r.OfCode, onTarget || !r.OfCode
		}
		if onCode != wantCode || onTarget != wantTarget || len(rows) > 2 {
			t.Errorf("%s: %+v", step, rows)
		}
	}
	sast := func(fs ...Finding) {
		t.Helper()
		f.clock = f.clock.Add(time.Hour)
		f.launch(f.upload(f.project, "ready"), "opengrep")
		f.onTheCode("opengrep", found(fs...))
	}

	f.white(nil, []Finding{code}, []Finding{flaw})
	news("the first one", false, false)
	sast(code)
	f.all("found by code too", "40018 open 1-1 white_box", rule+" open 1-2 white_box+sast")
	// The newest of the code is not the newest of the target.
	news("newer code", true, false)
	f.launchOn(f.tg, IntensityPassive)
	f.onTheTarget(flaw)
	f.all("found by black box too", "40018 open 1-3 white_box+black_box", rule+" open 1-2 white_box+sast")
	news("newer target", true, true)

	// Each side is fixed by the scans that can tell.
	sast()
	f.all("gone from the code", "40018 open 1-3 white_box+black_box", rule+" fixed 1-2 white_box+sast")
	f.white(nil, []Finding{code}, nil)
	f.all("gone from the target", "40018 fixed 1-3 white_box+black_box", rule+" open 1-5 white_box+sast")
	f.white(&f.user.ID, nil, []Finding{flaw})
	f.all("only for a test user", "40018 open 1-6 white_box+black_box", rule+" fixed 1-5 white_box+sast")
	// That is not a scan of the target like the others.
	news("signed in", true, true)

	// A scan that comes late still says its mode.
	f.clock = f.clock.Add(time.Hour)
	_, err := f.launchWhite(f.analyst, func(l *Launch) { l.Tools = []string{"opengrep", "zap"} })
	f.ok(err)
	f.exec(`UPDATE scans SET number = 99 WHERE number = 6`)
	f.exec(`UPDATE vulnerabilities SET modes = '{sast}' WHERE category = 'sast'`)
	f.onTheCode("opengrep", found(code))
	f.all("late", "40018 open 1-99 white_box+black_box", rule+" fixed 1-5 sast+white_box")
}

func TestWhiteBoxMigrationDownAndUp(t *testing.T) {
	f := newWhiteFixture(t)
	code, other, flaw := sampleFinding(1), sampleFinding(2), at("40018", false, page)
	f.launch(f.upload(f.project, "ready"), "opengrep")
	f.onTheCode("opengrep", found(code))
	f.launchOn(f.tg, IntensityPassive)
	f.onTheTarget(flaw)
	worse := code
	worse.CVSS31Score, worse.CVSS40Score = 9.9, 9.9
	f.white(nil, []Finding{worse, other}, []Finding{flaw})
	f.white(&f.user.ID, []Finding{worse}, []Finding{flaw})
	before := []string{"40018 open 2-4 black_box+white_box", code.RuleID + " open 1-4 sast+white_box"}
	f.who("before", f.tg, "40018 open: -@2-3 Customer@4-4")

	m, err := db.NewMigrator(f.pool)
	f.ok(err)
	defer func() { _ = m.Close() }()
	f.ok(m.DownTo(f.ctx, 28))
	f.who("down", f.tg, "40018 open: -@2-2")
	var left []string
	f.ok(f.pool.QueryRow(f.ctx, `SELECT array_agg(format('%s %s-%s %s', v.category, a.number, b.number, v.cvss40_score) ORDER BY v.category)
		FROM vulnerabilities v JOIN scans a ON a.id = v.first_scan_id JOIN scans b ON b.id = v.last_scan_id`).Scan(&left))
	if len(left) != 2 || !strings.HasPrefix(left[0], "dast 2-2") || !strings.HasPrefix(left[1], "sast 1-1") || strings.Contains(left[1], "9.9") {
		t.Errorf("down: %q (before: %q)", left, before)
	}
	f.ok(m.Up(f.ctx, slog.New(slog.DiscardHandler)))
	f.all("up", "40018 open 2-2 black_box", code.RuleID+" open 1-1 sast")

	// A worker of the earlier version cannot leave out the mode.
	if _, err := f.pool.Exec(f.ctx, `UPDATE vulnerabilities SET modes = NULL`); err == nil {
		t.Error("a vulnerability without modes")
	}
}
