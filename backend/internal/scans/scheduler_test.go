package scans

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// fakeTool is a scan tool whose Parse reads the finding count from stdout
// ("findings=N", a negative N for one invalid finding) and treats any exit
// code but 0 as an error.
type fakeTool struct {
	name    string
	timeout time.Duration
	// writable asks for a writable mount, which the scheduler must refuse.
	writable bool
	specErr  error
	quiet    bool
}

func (t fakeTool) Name() string           { return t.name }
func (t fakeTool) Timeout() time.Duration { return t.timeout }

func (t fakeTool) Spec(job ToolJob) (jobs.Spec, error) {
	if t.specErr != nil {
		return jobs.Spec{}, t.specErr
	}
	return jobs.Spec{
		DiscardStderr: t.quiet,
		Kind:          "spoofed",
		Image:         "tool:1",
		Cmd:           []string{"scan", CodePath},
		Mounts:        []jobs.Mount{{Volume: job.CodeVolume, Target: CodePath, ReadOnly: !t.writable}},
		Labels:        map[string]string{docker.LabelScanJob: "spoofed", "tool": t.name},
		Limits:        jobs.Limits{NanoCPUs: 1e9, MemoryBytes: 256 << 20, Timeout: 10 * t.timeout},
	}, nil
}

func (t fakeTool) Parse(_ context.Context, _ ToolJob, res jobs.Result) (Outcome, error) {
	if res.ExitCode != 0 {
		return Outcome{}, fmt.Errorf("exit code %d", res.ExitCode)
	}
	out := strings.TrimSpace(string(res.Stdout))
	switch out {
	case "sca":
		return Outcome{Findings: []Finding{sampleSCA()}, Manifests: new(3), DatabaseUpdatedAt: new(dbDate)}, nil
	case "secret":
		return Outcome{Findings: []Finding{sampleSecret()}}, nil
	case "context", "no context":
		return Outcome{Findings: contextFindings(out == "context")}, nil
	case "routes":
		return Outcome{Routes: sampleRoutes()}, nil
	case "secrets around":
		return Outcome{Findings: secretsAround()}, nil
	}
	if out == "huge" {
		return Outcome{}, ErrOutputTooLarge
	}
	var n int
	if _, err := fmt.Sscanf(out, "findings=%d", &n); err != nil {
		return Outcome{}, fmt.Errorf("bad output: %w", err)
	}
	if n < 0 {
		bad := sampleFinding(0)
		bad.StartLine = 0
		return Outcome{Findings: []Finding{bad}}, nil
	}
	fs := make([]Finding, n)
	for i := range fs {
		fs[i] = sampleFinding(i)
	}
	return Outcome{Findings: fs, Files: &Files{Scanned: 10, Skipped: 2, Errored: 1}}, nil
}

var dbDate = time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC)

func sampleSCA() Finding {
	f := sampleFinding(0)
	f.Category, f.CVSS40Estimated = CategorySCA, true
	f.StartLine, f.StartCol, f.EndLine, f.EndCol, f.Snippet = 0, 0, 0, 0, ""
	f.Dependency = &Dependency{Package: "lodash", InstalledVersion: "4.17.15", Ecosystem: "npm"}
	return f
}

func sampleSecret() Finding {
	f := sampleFinding(0)
	f.Category, f.SecretType = CategorySecrets, "npm access token"
	f.StartCol, f.EndCol, f.Snippet = 0, 0, ""
	return f
}

func sampleFinding(i int) Finding {
	return Finding{
		Category:    CategorySAST,
		ToolVersion: "2.2.0", RuleID: "py-test-rule", Title: "Test", Description: "Desc",
		CWE: []int{89}, OWASP: "A05:2025", Confidence: "medium",
		CVSS31Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSS31Score: 9.8,
		CVSS40Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", CVSS40Score: 9.3,
		File: fmt.Sprintf("app/f%d.py", i), StartLine: i + 1, StartCol: 1, EndLine: i + 1, EndCol: 8, Snippet: "eval(x)",
	}
}

type fakeSandbox struct {
	mu   sync.Mutex
	run  func(ctx context.Context, spec jobs.Spec) (jobs.Result, error)
	runs []jobs.Spec
	// leftovers are containers per scan job id, as RemoveJobs sees them.
	leftovers map[string]int
	removed   []string
	cleanups  map[string]time.Duration
}

func newSandbox() *fakeSandbox {
	return &fakeSandbox{leftovers: map[string]int{}, cleanups: map[string]time.Duration{}}
}

func (s *fakeSandbox) Run(ctx context.Context, spec jobs.Spec) (jobs.Result, error) {
	s.mu.Lock()
	s.runs = append(s.runs, spec)
	fn := s.run
	s.mu.Unlock()
	return fn(ctx, spec)
}

func (s *fakeSandbox) RemoveJobs(_ context.Context, key, value string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != docker.LabelScanJob {
		return 0, errors.New("unexpected label")
	}
	s.removed = append(s.removed, value)
	n := s.leftovers[value]
	delete(s.leftovers, value)
	return n, nil
}

func (s *fakeSandbox) Cleanup(_ context.Context, kind string, olderThan time.Duration) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanups[kind] = olderThan
	return 1, nil
}

func (s *fakeSandbox) returns(res jobs.Result, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.run = func(context.Context, jobs.Spec) (jobs.Result, error) { return res, err }
}

func stdout(s string) jobs.Result { return jobs.Result{Output: docker.Output{Stdout: []byte(s)}} }

type schedFixture struct {
	*fixture
	box   *fakeSandbox
	sched *Scheduler
}

func newSchedFixture(t *testing.T, tools ...Tool) *schedFixture {
	t.Helper()
	f := newFixture(t)
	if tools == nil {
		tools = []Tool{fakeTool{name: "opengrep", timeout: 30 * time.Minute}, fakeTool{name: "trivy-sca", timeout: 10 * time.Minute}}
	}
	box := newSandbox()
	sched, err := NewScheduler(f.pool, box, tools, SchedulerConfig{Concurrency: 2}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	sched.now = func() time.Time { return f.clock }
	sched.watchEvery = 10 * time.Millisecond
	return &schedFixture{fixture: f, box: box, sched: sched}
}

func (f *schedFixture) claim() ToolJob {
	f.t.Helper()
	j, ok, err := f.sched.Claim(f.ctx)
	if err != nil || !ok {
		f.t.Fatalf("claim: %v %v", ok, err)
	}
	return j
}

func (f *schedFixture) noClaim() {
	f.t.Helper()
	if j, ok, err := f.sched.Claim(f.ctx); err != nil || ok {
		f.t.Fatalf("unexpected claim: %+v %v", j, err)
	}
}

func TestNewSchedulerValidatesTools(t *testing.T) {
	pool := newFixture(t).pool
	for name, tools := range map[string][]Tool{
		"bad name":        {fakeTool{name: "Open Grep", timeout: time.Minute}},
		"extraction kind": {fakeTool{name: "extract", timeout: time.Minute}},
		"duplicate":       {fakeTool{name: "opengrep", timeout: time.Minute}, fakeTool{name: "opengrep", timeout: time.Minute}},
		"no timeout":      {fakeTool{name: "opengrep"}},
	} {
		if _, err := NewScheduler(pool, newSandbox(), tools, SchedulerConfig{}, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestClaimWaitsForExtractedCode(t *testing.T) {
	f := newSchedFixture(t, fakeTool{name: "opengrep", timeout: 30 * time.Minute})
	upload := f.upload(f.project, "uploaded")
	s := f.launch(upload, "opengrep", "trivy-sca")
	f.noClaim()
	f.setUpload(upload, "extracting")
	f.noClaim()
	f.setUpload(upload, "ready")

	j := f.claim()
	if j.ScanID != s.ID || j.Tool != "opengrep" || j.UploadID != upload || j.ProjectID != f.project ||
		j.CodeVolume != docker.CodeVolumeName(upload) || !j.StartedAt.Equal(f.clock) {
		t.Fatalf("job: %+v", j)
	}
	got := f.get(s.ID)
	if got.Status != StatusRunning || got.StartedAt == nil || got.Jobs[0].Status != StatusRunning {
		t.Fatalf("scan after the claim: %+v", got)
	}
	// trivy-sca is not registered here: its job is left alone.
	f.noClaim()
	if r := f.jobRow(s.ID, "trivy-sca"); r.Status != "queued" {
		t.Errorf("unregistered tool's job: %+v", r)
	}

	// Code deleted under a queued job: never claimed.
	other := f.upload(f.project, "ready")
	s2 := f.launch(other, "opengrep")
	f.setUpload(other, "deleted")
	f.noClaim()
	if r := f.jobRow(s2.ID, "opengrep"); r.Status != "queued" {
		t.Errorf("job of deleted code: %+v", r)
	}
}

func TestProcessOutcomes(t *testing.T) {
	cases := map[string]struct {
		res      jobs.Result
		status   string
		reason   string
		findings int32
	}{
		"done":              {stdout("findings=3\n"), "done", "", 3},
		"timeout":           {jobs.Result{TimedOut: true, ExitCode: 137}, "failed", JobFailTimeout, 0},
		"out of memory":     {jobs.Result{OOMKilled: true, ExitCode: 137}, "failed", JobFailOutOfMemory, 0},
		"output truncated":  {jobs.Result{Output: docker.Output{Stdout: []byte("findings=1"), StdoutTruncated: true}}, "failed", JobFailOutputTooLarge, 0},
		"parse: too large":  {stdout("huge"), "failed", JobFailOutputTooLarge, 0},
		"parse: bad exit":   {jobs.Result{ExitCode: 2}, "failed", JobFailToolError, 0},
		"parse: bad output": {stdout("garbage"), "failed", JobFailToolError, 0},
		"done, no findings": {stdout("findings=0"), "done", "", 0},
		"invalid finding":   {stdout("findings=-1"), "failed", JobFailToolError, 0},
		"too many findings": {stdout(fmt.Sprintf("findings=%d", MaxFindings+1)), "failed", JobFailOutputTooLarge, 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSchedFixture(t)
			s := f.launch(f.upload(f.project, "ready"), "opengrep")
			f.box.returns(c.res, nil)
			f.sched.Process(f.ctx, f.claim())

			r := f.jobRow(s.ID, "opengrep")
			if r.Status != c.status || r.StartedAt != nil || r.FinishedAt == nil {
				t.Fatalf("job: %+v", r)
			}
			if c.reason != "" && (r.FailReason == nil || *r.FailReason != c.reason) {
				t.Fatalf("reason: %v, want %s", r.FailReason, c.reason)
			}
			if c.status == "done" && (r.Findings == nil || *r.Findings != c.findings) {
				t.Fatalf("findings: %v", r.Findings)
			}
			if stored := f.countFindings(s.ID); int32(stored) != c.findings {
				t.Fatalf("%d findings stored, want %d", stored, c.findings)
			}
			if c.status == "done" && (r.FilesScanned == nil || *r.FilesScanned != 10 || *r.FilesSkipped != 2 || *r.FilesErrored != 1) {
				t.Fatalf("file counts: %v %v %v", r.FilesScanned, r.FilesSkipped, r.FilesErrored)
			}
			if c.status == "failed" && r.FilesScanned != nil {
				t.Fatalf("file counts on a failed job: %v", r.FilesScanned)
			}
			got := f.get(s.ID)
			wantStatus, wantReason := StatusDone, ""
			if c.status == "failed" {
				wantStatus, wantReason = StatusFailed, FailToolFailed
			}
			if got.Status != wantStatus || got.FinishedAt == nil || (wantReason != "") != (got.FailReason != nil) ||
				(got.FailReason != nil && *got.FailReason != wantReason) {
				t.Fatalf("scan: %+v", got)
			}
		})
	}
}

func TestFindingsStoredWithTheJob(t *testing.T) {
	f := newSchedFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	f.box.returns(stdout("findings=2"), nil)
	j := f.claim()
	f.sched.Process(f.ctx, j)
	rows := f.findings(s.ID)
	if len(rows) != 2 {
		t.Fatalf("%d findings", len(rows))
	}
	r := rows[0]
	if r.ScanJobID != j.ID || r.ProjectID != f.project || r.Tool != "opengrep" || r.ToolVersion != "2.2.0" ||
		r.RuleID != "py-test-rule" || len(r.Cwe) != 1 || r.Cwe[0] != 89 || r.Owasp == nil || *r.Owasp != "A05:2025" ||
		r.Cvss31Score != 9.8 || r.Cvss40Score != 9.3 || *r.FilePath != "app/f0.py" || *r.StartLine != 1 ||
		*r.Snippet != "eval(x)" || r.Category != "sast" || !r.CreatedAt.Equal(f.clock) {
		t.Fatalf("finding: %+v", r)
	}
}

// contextFindings are two in one file, at lines 6 and 12, and one in another.
func contextFindings(with bool) []Finding {
	fs := []Finding{sampleFinding(5), sampleFinding(11), sampleFinding(5)}
	for i := range fs {
		fs[i].File = "app/a.py"
		if with {
			fs[i].Context = &CodeContext{Before: []string{"b1", "b2", "b3"}, After: []string{"a1", "a2"}}
			fs[i].Flow = &Flow{
				Steps: []FlowStep{
					{StepSource, "app/a.py", 2, "s2"}, {StepMiddle, "app/b.py", 2, "b2"}, {StepMiddle, "app/a.py", 5, "s5"},
					{StepMiddle, "app/a.py", 9, "s9"}, {StepSink, "app/a.py", fs[i].StartLine, "sink"},
				},
				Params: []FlowParam{{"id", "path"}, {"q", "query"}},
			}
		}
	}
	fs[2].File = "app/b.py"
	return fs
}

// secretsAround has secrets in the lines 1 to 4, 6, 8 and 9 of app/a.py.
func secretsAround() []Finding {
	var fs []Finding
	for _, lines := range [][2]int{{1, 4}, {6, 6}, {8, 8}, {8, 9}, {9, 9}} {
		s := sampleSecret()
		s.File, s.StartLine, s.EndLine = "app/a.py", lines[0], lines[1]
		fs = append(fs, s)
	}
	return fs
}

// Whichever tool ends first, a line with a secret is not kept (SEC-42).
func TestSecretsAroundCodeAreHidden(t *testing.T) {
	outputs := map[string]string{"opengrep": "context", "trivy-sca": "secrets around"}
	for _, first := range []string{"opengrep", "trivy-sca"} {
		t.Run(first+" first", func(t *testing.T) {
			f := newSchedFixture(t, fakeTool{name: "opengrep", timeout: time.Minute}, fakeTool{name: "trivy-sca", timeout: time.Minute})
			s := f.launch(f.upload(f.project, "ready"), "opengrep", "trivy-sca")
			claimed := []ToolJob{f.claim(), f.claim()}
			if claimed[0].Tool != first {
				slices.Reverse(claimed)
			}
			for _, j := range claimed {
				f.box.returns(stdout(outputs[j.Tool]), nil)
				f.sched.Process(f.ctx, j)
			}
			got := map[string]string{}
			for _, r := range f.findings(s.ID) {
				if r.Category == "sast" {
					got[fmt.Sprintf("%s:%d", *r.FilePath, *r.StartLine)] = fmt.Sprintf("%q %s %q %v", r.ContextBefore, *r.Snippet, r.ContextAfter, r.ContextHidden)
				} else if r.ContextBefore != nil || r.ContextAfter != nil || r.ContextHidden != nil {
					t.Errorf("a secret has lines around it: %+v", r)
				}
			}
			want := map[string]string{
				"app/a.py:6":  `["" "" "b3"] eval(x) ["a1" ""] [3 4 8]`,
				"app/a.py:12": `["" "b2" "b3"] eval(x) ["a1" "a2"] [9]`,
				"app/b.py:6":  `["b1" "b2" "b3"] eval(x) ["a1" "a2"] []`,
			}
			if !maps.Equal(got, want) {
				t.Fatalf("got %v", got)
			}
			// The path of the value has the same secrets.
			clear(got)
			q := sqlc.New(f.pool)
			for _, r := range f.findings(s.ID) {
				if r.Category != "sast" {
					continue
				}
				steps, err := q.ListFindingFlow(f.ctx, r.ID)
				if err != nil {
					t.Fatal(err)
				}
				text := ""
				for _, s := range steps {
					if s.Hidden != (s.Code == "") {
						t.Errorf("hidden: %+v", s)
					}
					text += fmt.Sprintf("%s %s:%d %q ", s.Kind, s.FilePath, s.Line, s.Code)
				}
				params, err := q.ListFindingParams(f.ctx, r.ID)
				if err != nil || len(params) != 2 || params[0].Name != "id" || params[0].Place != "path" || params[1].Name != "q" {
					t.Errorf("parameters: %+v, %v", params, err)
				}
				got[fmt.Sprintf("%s:%d", *r.FilePath, *r.StartLine)] = text
			}
			const path = `source app/a.py:2 "" step app/b.py:2 "b2" step app/a.py:5 "s5" step app/a.py:9 "" sink app/a.py:`
			want = map[string]string{"app/a.py:6": path + `6 "" `, "app/a.py:12": path + `12 "sink" `, "app/b.py:6": path + `6 "" `}
			if !maps.Equal(got, want) {
				t.Fatalf("got %v", got)
			}
		})
	}
}

// The lines around and the path of the value are not part of what identifies a
// vulnerability.
func TestContextDoesNotChangeTheFingerprint(t *testing.T) {
	var got [2][]string
	for i, out := range []string{"no context", "context"} {
		f := newSchedFixture(t)
		s := f.launch(f.upload(f.project, "ready"), "opengrep")
		f.box.returns(stdout(out), nil)
		f.sched.Process(f.ctx, f.claim())
		for _, r := range f.findings(s.ID) {
			if (r.ContextBefore != nil) != (out == "context") || (r.ContextAfter != nil) != (out == "context") {
				t.Fatalf("%s: %+v", out, r)
			}
			got[i] = append(got[i], fmt.Sprintf("%s:%d %x", *r.FilePath, *r.StartLine, r.Fingerprint))
		}
		slices.Sort(got[i])
	}
	if len(got[0]) != 3 || !slices.Equal(got[0], got[1]) {
		t.Fatalf("got %v", got)
	}
}

// A file full of findings and secrets does not slow a scan down.
func TestHideSecretLinesScales(t *testing.T) {
	f := newSchedFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	j := f.claim()
	fs := make([]Finding, 0, 40000)
	for i := range 20000 {
		code, secret := contextFindings(true)[0], sampleSecret()
		code.StartLine, code.EndLine = 3*i+6, 3*i+6
		secret.File, secret.StartLine, secret.EndLine = code.File, 2*i+2, 2*i+2
		fs = append(fs, code, secret)
	}
	// And as many routes as there can be, each in a file with secrets.
	rs := make([]Route, MaxRoutes)
	for i := range rs {
		rs[i] = sampleRoutes().List[0]
		rs[i].Texts = slices.Repeat([]CodeLines{{fmt.Sprintf("app/%d.py", i), 1, 9}}, MaxRoutePlaces)
		secret := sampleSecret()
		secret.File, secret.StartLine, secret.EndLine = rs[i].Texts[0].File, 5, 5
		fs = append(fs, secret, secret)
	}
	rows := findingRows(j, fs, f.clock)
	tx, err := f.pool.Begin(f.ctx) // never committed: they have no vulnerabilities
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := rows.insert(f.ctx, sqlc.New(tx)); err != nil {
		t.Fatal(err)
	}
	if err := storeRoutes(f.ctx, sqlc.New(tx), s.ID, rs); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if n, err := sqlc.New(tx).HideSecretRoutes(f.ctx, s.ID); err != nil || n != MaxRoutes {
		t.Fatalf("%d routes hidden, %v", n, err)
	}
	n, err := sqlc.New(tx).HideSecretLines(f.ctx, s.ID)
	if err != nil || n < 10000 {
		t.Fatalf("%d hidden, %v", n, err)
	}
	if n, err := sqlc.New(tx).HideSecretSteps(f.ctx, s.ID); err != nil || n < 10000 {
		t.Fatalf("%d steps hidden, %v", n, err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	} else {
		t.Logf("took %s for %d findings", took, n)
	}
}

// sampleRoutes are 4 of 9 routes. The second one has its path in a line with a
// secret of secretsAround, and the third one, between two of them.
func sampleRoutes() *Routes {
	at := func(file string, from, to int) []CodeLines { return []CodeLines{{file, from, to}} }
	return &Routes{Total: 9, Resolved: 7, Partial: true, List: []Route{
		{Method: "GET", Path: "/a/:id", File: "app/a.py", Line: 5, Code: at("app/b.py", 1, 9), Texts: at("app/a.py", 5, 5), Params: []FlowParam{{"id", "path"}}},
		{Method: "POST", Path: "/x:key", File: "app/b.py", Line: 1, Code: at("app/b.py", 1, 9), Texts: append(at("app/b.py", 1, 1), at("app/a.py", 5, 6)...), Params: []FlowParam{{"key", "path"}, {"q", "query"}, {"b", "body"}}},
		{Method: "USE", Path: "/b", File: "app/a.py", Line: 7, Reason: RouteCode, Texts: at("app/a.py", 7, 7)},
		{Method: "ALL", Path: "x + 1", File: "app/a.py", Line: 6, Reason: RoutePath, Texts: at("app/b.py", 6, 6)},
	}}
}

func TestRoutesOfTheCode(t *testing.T) {
	outputs := map[string]string{"opengrep": "routes", "trivy-secrets": "secrets around"}
	for _, first := range []string{"opengrep", "trivy-secrets"} {
		t.Run(first+" first", func(t *testing.T) {
			f := newSchedFixture(t, fakeTool{name: "opengrep", timeout: time.Minute}, fakeTool{name: "trivy-secrets", timeout: time.Minute})
			f.svc.cfg.Available = append(slices.Clone(testTools), "trivy-secrets")
			upload := f.upload(f.project, "ready")
			s := f.launch(upload, "opengrep", "trivy-secrets")
			claimed := []ToolJob{f.claim(), f.claim()}
			if claimed[0].Tool != first {
				slices.Reverse(claimed)
			}
			routes := func(resolved *bool, limit, offset int32) RoutesPage {
				t.Helper()
				page, err := f.svc.CodeRoutes(f.ctx, f.viewer, f.project, s.ID, resolved, limit, offset)
				if err != nil {
					t.Fatal(err)
				}
				return page
			}
			for i, j := range claimed {
				f.box.returns(stdout(outputs[j.Tool]), nil)
				f.sched.Process(f.ctx, j)
				// A secret can still be in one of them.
				if page := routes(nil, 50, 0); i == 0 && first == "opengrep" && (page.State != RoutesPending || len(page.Routes) > 0 || page.Total > 0) {
					t.Fatalf("before the secrets: %+v", page)
				}
			}
			list := func(page RoutesPage) string {
				text := fmt.Sprintf("%s %d", page.State, page.Total)
				for _, r := range page.Routes {
					text += fmt.Sprintf(", %s %q %v %s:%d %q %v %v", r.Method, r.Path, r.Hidden, r.File, r.Line, r.Reason, r.Code, r.Params)
				}
				return text
			}
			const (
				a = `, GET "/a/:id" false app/a.py:5 "" [{app/b.py 1 9}] [{id path}]`
				b = `, POST "" true app/b.py:1 "" [{app/b.py 1 9}] [{q query} {b body}]`
				c = `, USE "/b" false app/a.py:7 "code" [] []`
				d = `, ALL "x + 1" false app/a.py:6 "path" [] []`
			)
			for _, x := range []struct{ got, want string }{
				{list(routes(nil, 50, 0)), "available 4" + a + b + c + d},
				{list(routes(nil, 2, 1)), "available 4" + b + c},
				{list(routes(new(true), 50, 0)), "available 2" + a + b},
				{list(routes(new(false), 50, 1)), "available 2" + d},
			} {
				if x.got != x.want {
					t.Errorf("got  %s\nwant %s", x.got, x.want)
				}
			}
			totals := func() Routes {
				for _, j := range f.get(s.ID).Jobs {
					if j.Tool == "opengrep" && j.Routes != nil {
						return *j.Routes
					} else if j.Tool != "opengrep" && j.Routes != nil {
						t.Errorf("routes of %s", j.Tool)
					}
				}
				return Routes{}
			}
			if got := totals(); got.Total != 9 || got.Resolved != 7 || !got.Partial {
				t.Errorf("totals: %+v", got)
			}
			_, err := f.svc.CodeRoutes(f.ctx, f.outsider, f.project, s.ID, nil, 50, 0)
			wantErr(t, "outsider", err, projects.ErrNotFound)
			_, err = f.svc.CodeRoutes(f.ctx, f.outsider, f.other, s.ID, nil, 50, 0)
			wantErr(t, "through another project", err, ErrNotFound)

			// They go with the code (SEC-43), and their number stays.
			if n, err := f.q.DeleteProjectCode(f.ctx, sqlc.DeleteProjectCodeParams{ProjectID: f.project, Now: f.clock}); err != nil || n != 1 {
				t.Fatalf("%d deleted, %v", n, err)
			}
			if got := list(routes(nil, 50, 0)); got != "deleted 0" {
				t.Errorf("deleted: %s", got)
			}
			if got := totals(); got.Total != 9 {
				t.Errorf("totals: %+v", got)
			}
			var left int
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM scan_routes`).Scan(&left); err != nil || left != 0 {
				t.Errorf("%d routes left, %v", left, err)
			}
		})
	}
}

func TestCheckRoutes(t *testing.T) {
	if err := CheckOutcome(Outcome{Routes: sampleRoutes()}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Routes){
		"few in total":    func(r *Routes) { r.Total = 3 },
		"many resolved":   func(r *Routes) { r.Resolved = 10 },
		"too many":        func(r *Routes) { r.List, r.Total = slices.Repeat(r.List, 2000), 8000 },
		"method":          func(r *Routes) { r.List[0].Method = "get" },
		"path":            func(r *Routes) { r.List[0].Path = strings.Repeat("a", MaxRoutePath+1) },
		"not text":        func(r *Routes) { r.List[0].Path = "\xff" },
		"file":            func(r *Routes) { r.List[0].File = "../a" },
		"line":            func(r *Routes) { r.List[0].Line = 0 },
		"reason":          func(r *Routes) { r.List[2].Reason = "x" },
		"no code":         func(r *Routes) { r.List[0].Code = nil },
		"code":            func(r *Routes) { r.List[0].Code[0].To = 0 },
		"texts":           func(r *Routes) { r.List[0].Texts = slices.Repeat(r.List[0].Texts, MaxRoutePlaces+1) },
		"parameter":       func(r *Routes) { r.List[0].Params[0].Name = "" },
		"many parameters": func(r *Routes) { r.List[0].Params = slices.Repeat(r.List[0].Params, MaxRouteParams+1) },
	} {
		r := sampleRoutes()
		change(r)
		if err := CheckOutcome(Outcome{Routes: r}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func sampleDAST() Finding {
	f := sampleFinding(0)
	f.Category, f.File, f.Snippet = CategoryDAST, "", ""
	f.StartLine, f.StartCol, f.EndLine, f.EndCol = 0, 0, 0, 0
	f.HTTP = &HTTP{Method: "GET", URL: "http://a.example/?q=1", Param: "q", URLs: []string{"http://a.example/?q=1"}, URLTotal: 1}
	return f
}

func sampleFlow() *Flow {
	return &Flow{Steps: []FlowStep{{StepSource, "a.js", 1, "req.query.q"}, {StepSink, "b.js", 2, "run(q)"}}, Params: []FlowParam{{"q", "query"}}}
}

func TestCheckOutcome(t *testing.T) {
	ok := sampleFinding(0)
	ok.Flow = sampleFlow()
	if err := CheckOutcome(Outcome{Findings: []Finding{ok}}); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Finding){
		"no rule":       func(f *Finding) { f.RuleID = "" },
		"no title":      func(f *Finding) { f.Title = "" },
		"long title":    func(f *Finding) { f.Title = strings.Repeat("t", MaxTitle+1) },
		"invalid utf-8": func(f *Finding) { f.Snippet = "a\xffb" },
		"nul":           func(f *Finding) { f.Snippet = "a\x00b" },
		"many lines around": func(f *Finding) {
			f.Context = &CodeContext{After: make([]string, MaxContextLines+1)}
		},
		"lines before the first": func(f *Finding) { f.Context = &CodeContext{Before: []string{"a"}} },
		"long line around": func(f *Finding) {
			f.Context = &CodeContext{After: []string{strings.Repeat("x", MaxContextLine+1)}}
		},
		"line break around": func(f *Finding) { f.Context = &CodeContext{After: []string{"a\nb"}} },
		"nul around":        func(f *Finding) { f.Context = &CodeContext{After: []string{"a\x00b"}} },
		"long snippet":      func(f *Finding) { f.Snippet = strings.Repeat("é", MaxSnippet/2+1) },
		"long path":         func(f *Finding) { f.File = strings.Repeat("a", MaxFilePath+1) },
		"no cwe":            func(f *Finding) { f.CWE = nil },
		"zero cwe":          func(f *Finding) { f.CWE = []int{0} },
		"bad owasp":         func(f *Finding) { f.OWASP = "A11:2025" },
		"bad confidence":    func(f *Finding) { f.Confidence = "sure" },
		"bad vector":        func(f *Finding) { f.CVSS40Vector = "CVSS:3.1/AV:N" },
		"score over 10":     func(f *Finding) { f.CVSS31Score = 10.5 },
		"line 0":            func(f *Finding) { f.StartLine = 0 },
		"path without a sink": func(f *Finding) {
			f.Flow = &Flow{Steps: []FlowStep{{StepSource, "a.js", 1, ""}, {StepMiddle, "a.js", 1, ""}}}
		},
		"path of one step": func(f *Finding) { f.Flow = &Flow{Steps: []FlowStep{{StepSource, "a.js", 1, ""}}} },
		"long path of a value": func(f *Finding) {
			f.Flow = sampleFlow()
			f.Flow.Steps = slices.Insert(f.Flow.Steps, 1, slices.Repeat([]FlowStep{{StepMiddle, "a.js", 1, ""}}, MaxFlowSteps+1)...)
		},
		"step outside":        func(f *Finding) { f.Flow = sampleFlow(); f.Flow.Steps[0].File = "../a.js" },
		"step in line 0":      func(f *Finding) { f.Flow = sampleFlow(); f.Flow.Steps[0].Line = 0 },
		"long step":           func(f *Finding) { f.Flow = sampleFlow(); f.Flow.Steps[0].Code = strings.Repeat("x", MaxContextLine+1) },
		"line break in step":  func(f *Finding) { f.Flow = sampleFlow(); f.Flow.Steps[0].Code = "a\nb" },
		"many parameters":     func(f *Finding) { f.Flow = sampleFlow(); f.Flow.Params = make([]FlowParam, MaxFlowParams+1) },
		"parameter no name":   func(f *Finding) { f.Flow = sampleFlow(); f.Flow.Params = []FlowParam{{"", "query"}} },
		"parameter elsewhere": func(f *Finding) { f.Flow = sampleFlow(); f.Flow.Params = []FlowParam{{"q", "file"}} },
		"end before start":    func(f *Finding) { f.StartLine, f.EndLine = 5, 4 },
		"column 0":            func(f *Finding) { f.EndCol = 0 },
		"no tool version":     func(f *Finding) { f.ToolVersion = "" },
		"long description":    func(f *Finding) { f.Description = strings.Repeat("d", MaxDescription+1) },
	}
	for name, mutate := range cases {
		bad := ok
		bad.CWE = append([]int(nil), ok.CWE...)
		mutate(&bad)
		if err := CheckOutcome(Outcome{Findings: []Finding{bad}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, tc := range map[string]struct {
		ok     Finding
		mutate func(*Finding)
	}{
		"no category":               {ok, func(f *Finding) { f.Category = "" }},
		"code with a package":       {ok, func(f *Finding) { f.Dependency = &Dependency{} }},
		"dependency without one":    {sampleSCA(), func(f *Finding) { f.Dependency = nil }},
		"dependency with a snippet": {sampleSCA(), func(f *Finding) { f.Snippet = "x" }},
		"no version":                {sampleSCA(), func(f *Finding) { f.Dependency = &Dependency{Package: "a", Ecosystem: "npm"} }},
		"bad ecosystem":             {sampleSCA(), func(f *Finding) { f.Dependency = &Dependency{Package: "a", InstalledVersion: "1", Ecosystem: "<b>"} }},
		"secret with lines around":  {sampleSecret(), func(f *Finding) { f.Context = &CodeContext{} }},
		"secret with a path":        {sampleSecret(), func(f *Finding) { f.Flow = sampleFlow() }},
		"secret with a snippet":     {sampleSecret(), func(f *Finding) { f.Snippet = "password = 1" }},
		"secret without type":       {sampleSecret(), func(f *Finding) { f.SecretType = "" }},
		"secret without line":       {sampleSecret(), func(f *Finding) { f.StartLine, f.EndLine = 0, 0 }},
		"code without a file":       {ok, func(f *Finding) { f.File = "" }},
		"code with a request":       {ok, func(f *Finding) { f.HTTP = &HTTP{} }},
		"dynamic without a request": {sampleDAST(), func(f *Finding) { f.HTTP = nil }},
		"dynamic with a file":       {sampleDAST(), func(f *Finding) { f.File = "a.js" }},
		"dynamic with a line":       {sampleDAST(), func(f *Finding) { f.StartLine, f.EndLine = 1, 1 }},
		"dynamic with a snippet":    {sampleDAST(), func(f *Finding) { f.Snippet = "x" }},
		"bad method":                {sampleDAST(), func(f *Finding) { f.HTTP.Method = "get /" }},
		"no URL":                    {sampleDAST(), func(f *Finding) { f.HTTP.URL = "" }},
		"long URL":                  {sampleDAST(), func(f *Finding) { f.HTTP.URL = strings.Repeat("a", MaxURL+1) }},
		"long parameter":            {sampleDAST(), func(f *Finding) { f.HTTP.Param = strings.Repeat("a", MaxParam+1) }},
		"long evidence":             {sampleDAST(), func(f *Finding) { f.HTTP.Evidence = strings.Repeat("a", MaxEvidence+1) }},
		"long request":              {sampleDAST(), func(f *Finding) { f.HTTP.Request.Text = strings.Repeat("ñ", MaxMessage/2+1) }},
		"nul in a response":         {sampleDAST(), func(f *Finding) { f.HTTP.Response.Text = "a\x00" }},
		"binary without a size":     {sampleDAST(), func(f *Finding) { f.HTTP.Response.BinaryType = "image/png" }},
		"no affected URLs":          {sampleDAST(), func(f *Finding) { f.HTTP.URLs = nil }},
		"fewer URLs than listed":    {sampleDAST(), func(f *Finding) { f.HTTP.URLTotal = 0 }},
		"too many URLs": {sampleDAST(), func(f *Finding) {
			f.HTTP.URLs, f.HTTP.URLTotal = slices.Repeat([]string{"http://a.example/"}, MaxURLs+1), MaxURLs+1
		}},
	} {
		if err := CheckOutcome(Outcome{Findings: []Finding{tc.ok}}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tc.mutate(&tc.ok)
		if err := CheckOutcome(Outcome{Findings: []Finding{tc.ok}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := CheckOutcome(Outcome{Manifests: new(-1)}); err == nil {
		t.Error("negative manifest count accepted")
	}
	if err := CheckOutcome(Outcome{Files: &Files{Scanned: -1}}); err == nil {
		t.Error("negative file count accepted")
	}
}

func TestDependencyAndSecretFindingsStored(t *testing.T) {
	f := newSchedFixture(t, fakeTool{name: "trivy-sca", timeout: time.Minute})
	run := func(out string) (Scan, sqlc.Finding) {
		t.Helper()
		s := f.launch(f.upload(f.project, "ready"), "trivy-sca")
		f.box.returns(stdout(out), nil)
		f.sched.Process(f.ctx, f.claim())
		rows := f.findings(s.ID)
		if len(rows) != 1 {
			t.Fatalf("%d findings", len(rows))
		}
		return f.get(s.ID), rows[0]
	}
	s, r := run("sca")
	if r.Category != "sca" || *r.Package != "lodash" || *r.InstalledVersion != "4.17.15" || *r.Ecosystem != "npm" || r.FixedVersion != nil ||
		r.StartLine != nil || r.Snippet != nil || !r.Cvss40Estimated || r.Cvss31Estimated {
		t.Fatalf("got %+v", r)
	}
	if j := s.Jobs[0]; j.Files != nil || j.Manifests == nil || *j.Manifests != 3 || j.DatabaseUpdatedAt == nil || !j.DatabaseUpdatedAt.Equal(dbDate) {
		t.Fatalf("job %+v", j)
	}
	s, r = run("secret")
	if r.Category != "secrets" || *r.SecretType != "npm access token" || *r.StartLine != 1 || r.StartCol != nil || r.Snippet != nil || r.Package != nil {
		t.Fatalf("got %+v", r)
	}
	if j := s.Jobs[0]; j.Manifests != nil || j.DatabaseUpdatedAt != nil {
		t.Fatalf("job %+v", j)
	}
	// The database refuses a secret's line even if the code lets it through.
	if _, err := f.pool.Exec(f.ctx, `UPDATE findings SET snippet = 'x' WHERE id = $1`, r.ID); err == nil {
		t.Fatal("a snippet was stored with a secret")
	}
}

func TestNotReadyToolIsRequeued(t *testing.T) {
	f := newSchedFixture(t, fakeTool{name: "trivy-sca", timeout: time.Minute, specErr: fmt.Errorf("%w: no database", ErrNotReady)})
	s := f.launch(f.upload(f.project, "ready"), "trivy-sca")
	f.sched.Process(f.ctx, f.claim())
	if r := f.jobRow(s.ID, "trivy-sca"); r.Status != "queued" || r.RunAfter == nil {
		t.Fatalf("job %+v", r)
	}
}

func TestStderrDiscarded(t *testing.T) {
	f := newSchedFixture(t, fakeTool{name: "trivy-sca", timeout: time.Minute, quiet: true})
	var log bytes.Buffer
	f.sched.logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.launch(f.upload(f.project, "ready"), "trivy-sca")
	res := stdout("nonsense")
	res.Stderr, res.ExitCode = []byte("hunter2"), 1
	f.box.returns(res, nil)
	f.sched.Process(f.ctx, f.claim())
	if !strings.Contains(log.String(), "scan job failed") || strings.Contains(log.String(), "hunter2") {
		t.Fatalf("log: %s", log.String())
	}
}

func TestSpecEnforcement(t *testing.T) {
	f := newSchedFixture(t, fakeTool{name: "opengrep", timeout: 30 * time.Minute, writable: true})
	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	f.box.returns(stdout("findings=0"), nil)
	j := f.claim()
	f.sched.Process(f.ctx, j)
	if len(f.box.runs) != 1 {
		t.Fatalf("runs: %d", len(f.box.runs))
	}
	spec := f.box.runs[0]
	if spec.Kind != "opengrep" || spec.Labels[docker.LabelScanJob] != j.ID.String() || spec.Labels["tool"] != "opengrep" {
		t.Errorf("kind and labels: %q %v", spec.Kind, spec.Labels)
	}
	for _, m := range spec.Mounts {
		if !m.ReadOnly {
			t.Errorf("writable mount: %+v", m)
		}
	}
	if spec.Limits.Timeout != 30*time.Minute {
		t.Errorf("timeout above the tool's: %v", spec.Limits.Timeout)
	}
	if f.get(s.ID).Status != StatusDone {
		t.Error("scan not done")
	}
}

func TestScanSettlesAfterItsLastJob(t *testing.T) {
	f := newSchedFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep", "trivy-sca")
	first, second := f.claim(), f.claim()
	f.box.returns(stdout("findings=2"), nil)
	f.sched.Process(f.ctx, first)
	if got := f.get(s.ID); got.Status != StatusRunning || got.FinishedAt != nil {
		t.Fatalf("scan settled with a job left: %+v", got)
	}
	f.box.returns(jobs.Result{ExitCode: 3}, nil)
	f.sched.Process(f.ctx, second)
	got := f.get(s.ID)
	if got.Status != StatusFailed || got.FailReason == nil || *got.FailReason != FailToolFailed {
		t.Fatalf("scan: %+v", got)
	}
	// The finished job's findings are kept.
	if r := f.jobRow(s.ID, first.Tool); r.Status != "done" || r.Findings == nil || *r.Findings != 2 {
		t.Errorf("finished job: %+v", r)
	}
}

func TestConcurrentLastJobsSettleOnce(t *testing.T) {
	for range 5 {
		f := newSchedFixture(t)
		s := f.launch(f.upload(f.project, "ready"), "opengrep", "trivy-sca")
		a, b := f.claim(), f.claim()
		f.box.returns(stdout("findings=1"), nil)
		var wg sync.WaitGroup
		wg.Go(func() { f.sched.Process(f.ctx, a) })
		wg.Go(func() { f.sched.Process(f.ctx, b) })
		wg.Wait()
		if got := f.get(s.ID); got.Status != StatusDone || got.FinishedAt == nil {
			t.Fatalf("scan after concurrent jobs: %+v", got)
		}
	}
}

func TestCancelStopsRunningJob(t *testing.T) {
	f := newSchedFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	started := make(chan struct{})
	var runErr error
	f.box.run = func(ctx context.Context, _ jobs.Spec) (jobs.Result, error) {
		close(started)
		<-ctx.Done() // the runner kills and removes the container
		runErr = ctx.Err()
		return jobs.Result{}, ctx.Err()
	}
	j := f.claim()
	done := make(chan struct{})
	go func() {
		f.sched.Process(f.ctx, j)
		close(done)
	}()
	<-started
	if _, err := f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("job not stopped after cancel")
	}
	if !errors.Is(runErr, context.Canceled) {
		t.Errorf("job context: %v", runErr)
	}
	got := f.get(s.ID)
	if got.Status != StatusCancelled || got.Jobs[0].Status != StatusCancelled {
		t.Fatalf("scan: %+v", got)
	}
	// Recording late is refused: the claim is gone.
	f.sched.finish(f.ctx, f.sched.logger, j, result{out: &Outcome{Findings: []Finding{sampleFinding(0)}}})
	if r := f.jobRow(s.ID, "opengrep"); r.Status != "cancelled" || r.Findings != nil {
		t.Errorf("late outcome overwrote the cancel: %+v", r)
	}
	if n := f.countFindings(s.ID); n != 0 {
		t.Errorf("late outcome stored %d findings", n)
	}
}

func TestInfrastructureFailuresRequeue(t *testing.T) {
	for name, err := range map[string]error{
		"docker down": fmt.Errorf("create: %w", jobs.ErrDocker),
		"refused":     fmt.Errorf("create: %w", jobs.ErrRefused),
	} {
		t.Run(name, func(t *testing.T) {
			f := newSchedFixture(t)
			s := f.launch(f.upload(f.project, "ready"), "opengrep")
			f.box.returns(jobs.Result{}, err)
			f.sched.Process(f.ctx, f.claim())
			r := f.jobRow(s.ID, "opengrep")
			if r.Status != "queued" || r.StartedAt != nil || r.RunAfter == nil || !r.RunAfter.Equal(f.clock.Add(time.Minute)) {
				t.Fatalf("job: %+v", r)
			}
			if got := f.get(s.ID); got.Status != StatusRunning {
				t.Fatalf("scan: %+v", got)
			}
			f.noClaim() // back-off
			f.clock = f.clock.Add(time.Minute)
			f.box.returns(stdout("findings=0"), nil)
			f.sched.Process(f.ctx, f.claim())
			if got := f.get(s.ID); got.Status != StatusDone {
				t.Fatalf("scan after recovery: %+v", got)
			}
		})
	}
}

func TestUnbuildableJobFails(t *testing.T) {
	// An error that is not Docker's (here, what Run says of a spec without
	// limits) would repeat forever: the job fails instead.
	f := newSchedFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	f.box.returns(jobs.Result{}, errors.New("job limits are required"))
	f.sched.Process(f.ctx, f.claim())
	r := f.jobRow(s.ID, "opengrep")
	if r.Status != "failed" || r.FailReason == nil || *r.FailReason != JobFailToolError {
		t.Fatalf("job: %+v", r)
	}
	if got := f.get(s.ID); got.Status != StatusFailed {
		t.Fatalf("scan: %+v", got)
	}
}

func TestShutdownRequeuesAtOnce(t *testing.T) {
	f := newSchedFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	ctx, cancel := context.WithCancel(f.ctx)
	f.box.run = func(ctx context.Context, _ jobs.Spec) (jobs.Result, error) {
		cancel()
		<-ctx.Done()
		return jobs.Result{}, ctx.Err()
	}
	j := f.claim()
	f.sched.Process(ctx, j)
	r := f.jobRow(s.ID, "opengrep")
	if r.Status != "queued" || r.RunAfter == nil || !r.RunAfter.Equal(f.clock) {
		t.Fatalf("job: %+v", r)
	}
}

func TestLeaseReclaim(t *testing.T) {
	f := newSchedFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	stale := f.claim()
	f.noClaim()
	// The worker stopped: after the longest timeout plus the margin the
	// job is claimed again, and its leftover container removed.
	f.clock = f.clock.Add(30*time.Minute + leaseMargin - time.Second)
	f.noClaim()
	f.clock = f.clock.Add(2 * time.Second)
	fresh := f.claim()
	if fresh.ID != stale.ID || fresh.StartedAt.Equal(stale.StartedAt) {
		t.Fatalf("reclaim: %+v", fresh)
	}
	f.box.leftovers[fresh.ID.String()] = 1
	f.box.returns(stdout("findings=4"), nil)
	f.sched.Process(f.ctx, fresh)
	if len(f.box.removed) != 1 || f.box.removed[0] != fresh.ID.String() || len(f.box.leftovers) != 0 {
		t.Errorf("leftovers: removed %v, left %v", f.box.removed, f.box.leftovers)
	}
	// The stale claim cannot record over the new outcome.
	f.sched.fail(f.ctx, f.sched.logger, stale, JobFailTimeout)
	if r := f.jobRow(s.ID, "opengrep"); r.Status != "done" || r.Findings == nil || *r.Findings != 4 {
		t.Errorf("stale outcome recorded: %+v", r)
	}
}

func TestSweepCleansEachToolAgainstItsTimeout(t *testing.T) {
	f := newSchedFixture(t)
	n, err := f.sched.Sweep(f.ctx)
	if err != nil || n != 2 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if f.box.cleanups["opengrep"] != 30*time.Minute+leaseMargin || f.box.cleanups["trivy-sca"] != 10*time.Minute+leaseMargin {
		t.Errorf("cleanups: %v", f.box.cleanups)
	}
}

func TestRunLoop(t *testing.T) {
	f := newSchedFixture(t)
	f.sched.poll = 10 * time.Millisecond
	ids := []uuid.UUID{
		f.launch(f.upload(f.project, "ready"), "opengrep", "trivy-sca").ID,
		f.launch(f.upload(f.project, "ready"), "opengrep").ID,
	}
	f.box.returns(stdout("findings=1"), nil)
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() {
		f.sched.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		all := true
		for _, id := range ids {
			if f.get(id).Status != StatusDone {
				all = false
			}
		}
		if all {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scans not done")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	// With no tools, Run only waits for the context.
	idle, err := NewScheduler(f.pool, f.box, nil, SchedulerConfig{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(f.ctx)
	cancel()
	idle.Run(ctx)
	if j, ok, err := idle.Claim(f.ctx); ok || err != nil {
		t.Errorf("claim with no tools: %+v %v", j, err)
	}
}
