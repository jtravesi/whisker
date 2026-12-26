package scans

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/jobs"
)

// scriptedTool returns the outcome of the running test step.
type scriptedTool struct {
	fakeTool
	out *Outcome
}

func (t scriptedTool) Parse(context.Context, ToolJob, jobs.Result) (Outcome, error) {
	return *t.out, nil
}

type vulnFixture struct {
	*schedFixture
	out *Outcome
}

func newVulnFixture(t *testing.T) *vulnFixture {
	t.Helper()
	out := &Outcome{}
	f := &vulnFixture{out: out}
	f.schedFixture = newSchedFixture(t,
		scriptedTool{fakeTool{name: "opengrep", timeout: time.Minute}, out},
		scriptedTool{fakeTool{name: "trivy-sca", timeout: time.Minute}, out})
	f.box.returns(jobs.Result{}, nil)
	return f
}

// scan runs a scan of the project with one tool and the given outcome.
func (f *vulnFixture) scan(tool string, out Outcome) Scan {
	f.t.Helper()
	f.clock = f.clock.Add(time.Hour)
	s := f.launch(f.upload(f.project, "ready"), tool)
	*f.out = out
	f.sched.Process(f.ctx, f.claim())
	if got := f.get(s.ID); got.Status != StatusDone {
		f.t.Fatalf("scan: %+v", got)
	}
	return s
}

// state describes the project's vulnerabilities, one per line, with the
// scans that found them first and last and their status changes.
func (f *vulnFixture) state(project uuid.UUID) string {
	f.t.Helper()
	rows, err := f.pool.Query(f.ctx, `
		SELECT format('%s %s %s-%s %s/%s %s', v.file_path, v.status, a.number, b.number, v.cvss31_score, v.cvss40_score,
			(SELECT string_agg(format('%s>%s@%s', e.from_status, e.to_status, s.number), ',' ORDER BY s.number)
			 FROM vulnerability_events e JOIN scans s ON s.id = e.scan_id WHERE e.vulnerability_id = v.id))
		FROM vulnerabilities v JOIN scans a ON a.id = v.first_scan_id JOIN scans b ON b.id = v.last_scan_id
		WHERE v.project_id = $1 ORDER BY 1`, project)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, strings.TrimSpace(s))
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return strings.Join(out, "\n")
}

func (f *vulnFixture) want(step string, lines ...string) {
	f.t.Helper()
	if got, want := f.state(f.project), strings.Join(lines, "\n"); got != want {
		f.t.Fatalf("%s:\n%s\nwant:\n%s", step, got, want)
	}
}

func found(fs ...Finding) Outcome { return Outcome{Findings: fs, Files: &Files{Scanned: 5}} }

func cve(id string, v31, v40 float64) Finding {
	f := sampleSCA()
	f.File, f.RuleID, f.CVSS31Score, f.CVSS40Score = "package-lock.json", id, v31, v40
	return f
}

func TestVulnerabilitiesAcrossScans(t *testing.T) {
	f := newVulnFixture(t)
	a, b := sampleFinding(0), sampleFinding(1)
	f.scan("opengrep", found(a, b))
	f.want("new", "app/f0.py open 1-1 9.8/9.3", "app/f1.py open 1-1 9.8/9.3")

	moved := a
	moved.StartLine, moved.EndLine = 40, 40
	f.scan("opengrep", found(moved))
	f.want("persistent and fixed", "app/f0.py open 1-2 9.8/9.3", "app/f1.py fixed 1-1 9.8/9.3 open>fixed@2")

	// Another tool's scan fixes nothing of Opengrep's.
	f.scan("trivy-sca", found(cve("CVE-1", 7, 6), cve("CVE-2", 5, 8)))
	f.want("another tool", "app/f0.py open 1-2 9.8/9.3", "app/f1.py fixed 1-1 9.8/9.3 open>fixed@2", "package-lock.json open 3-3 7.0/8.0")

	f.scan("opengrep", found(b))
	f.want("reopened", "app/f0.py fixed 1-2 9.8/9.3 open>fixed@4", "app/f1.py open 1-4 9.8/9.3 open>fixed@2,fixed>open@4",
		"package-lock.json open 3-3 7.0/8.0")

	// The score follows the newest scan.
	f.scan("trivy-sca", found(cve("CVE-1", 7, 6)))
	f.want("score", "app/f0.py fixed 1-2 9.8/9.3 open>fixed@4", "app/f1.py open 1-4 9.8/9.3 open>fixed@2,fixed>open@4",
		"package-lock.json open 3-5 7.0/6.0")

	// The same findings in another project are other vulnerabilities, and
	// deleting a project takes its own.
	if got := f.state(f.other); got != "" {
		t.Fatalf("other project: %s", got)
	}
	if n, err := f.q.DeleteProject(f.ctx, f.project); err != nil || n != 1 {
		t.Fatalf("delete project: %d %v", n, err)
	}
	f.want("project deleted")
}

// A finding that takes the place of another one is still its vulnerability,
// with its triage.
func TestFindingInPlaceOfAnother(t *testing.T) {
	f := newVulnFixture(t)
	generic, same := sampleFinding(0), sampleFinding(0)
	generic.RuleID, generic.Snippet = "js-sqli-string-building", "db.query(sql)"
	f.scan("opengrep", found(generic, sampleFinding(1)))
	if _, err := f.pool.Exec(f.ctx, "UPDATE vulnerabilities SET status = 'false-positive' WHERE file_path = 'app/f0.py'"); err != nil {
		t.Fatal(err)
	}

	same.RuleID, same.Title, same.Snippet = "express-sqli", "SQL query changed by the request", "sql"
	same.SameAs = &Identity{RuleID: generic.RuleID, Snippet: generic.Snippet, Line: generic.StartLine, Col: generic.StartCol}
	s := f.scan("opengrep", found(same, sampleFinding(1)))
	f.want("in its place", "app/f0.py false-positive 1-2 9.8/9.3", "app/f1.py open 1-2 9.8/9.3")
	var rule, title string
	if err := f.pool.QueryRow(f.ctx, "SELECT rule_id, title FROM findings WHERE scan_id = $1 AND file_path = 'app/f0.py'", s.ID).Scan(&rule, &title); err != nil {
		t.Fatal(err)
	}
	if rule != "express-sqli" || title != same.Title {
		t.Errorf("stored as %s, %q", rule, title)
	}

	// And back, if the value is no longer followed.
	f.scan("opengrep", found(generic, sampleFinding(1)))
	f.want("back", "app/f0.py false-positive 1-3 9.8/9.3", "app/f1.py open 1-3 9.8/9.3")
}

// Without following values between files, nothing is fixed in the files that
// needed it, and the scan says so.
func TestIncompleteFlowsFixNothing(t *testing.T) {
	f := newVulnFixture(t)
	f.scan("opengrep", found(sampleFinding(0), sampleFinding(1)))
	out := found()
	out.FlowsIncomplete, out.Unanalysed = true, []string{"app/f0.py"}
	s := f.scan("opengrep", out)
	f.want("incomplete", "app/f0.py open 1-1 9.8/9.3", "app/f1.py fixed 1-1 9.8/9.3 open>fixed@2")
	if j := f.get(s.ID).Jobs[0]; !j.FlowsIncomplete || j.Status != StatusDone {
		t.Fatalf("job: %+v", j)
	}
	s = f.scan("opengrep", found())
	if j := f.get(s.ID).Jobs[0]; j.FlowsIncomplete {
		t.Fatalf("job: %+v", j)
	}
	f.want("complete", "app/f0.py fixed 1-1 9.8/9.3 open>fixed@3", "app/f1.py fixed 1-1 9.8/9.3 open>fixed@2")
}

func TestUnfinishedToolsFixNothing(t *testing.T) {
	f := newVulnFixture(t)
	f.scan("opengrep", found(sampleFinding(0)))
	const open = "app/f0.py open 1-1 9.8/9.3"

	f.launch(f.upload(f.project, "ready"), "opengrep")
	f.box.returns(jobs.Result{TimedOut: true}, nil)
	f.sched.Process(f.ctx, f.claim())
	f.want("failed", open)

	s := f.launch(f.upload(f.project, "ready"), "opengrep")
	j := f.claim()
	if _, err := f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	f.sched.finish(f.ctx, f.sched.logger, j, result{out: &Outcome{Findings: []Finding{sampleFinding(1)}}})
	f.want("cancelled", open)
}

func TestFilesNotAnalysedFixNothing(t *testing.T) {
	f := newVulnFixture(t)
	scan := func(root string, out Outcome) {
		t.Helper()
		id := f.upload(f.project, "ready")
		if _, err := f.pool.Exec(f.ctx, `UPDATE code_uploads SET root_dir = NULLIF($1, '') WHERE id = $2`, root, id); err != nil {
			t.Fatal(err)
		}
		f.launch(id, "opengrep")
		*f.out = out
		f.sched.Process(f.ctx, f.claim())
	}
	in := func(root string, i int) Finding {
		x := sampleFinding(i)
		x.File = root + "/" + x.File
		return x
	}
	scan("shop-main", found(in("shop-main", 0), in("shop-main", 1), in("shop-main", 2)))
	out := found(in("shop-1.2", 2))
	out.Unanalysed = []string{"shop-1.2/app/f0.py"}
	scan("shop-1.2", out)
	f.want("other folder", "app/f0.py open 1-1 9.8/9.3", "app/f1.py fixed 1-1 9.8/9.3 open>fixed@2", "app/f2.py open 1-2 9.8/9.3")
	// A vulnerability found before the folder was known keeps it in its path.
	scan("", found(in("shop-1.2", 7), sampleFinding(0), sampleFinding(2)))
	out = found(sampleFinding(0), sampleFinding(2))
	out.Unanalysed = []string{"shop-1.2/app/f7.py"}
	scan("shop-1.2", out)
	if got := f.state(f.project); !strings.Contains(got, "shop-1.2/app/f7.py open 3-3") {
		t.Fatalf("fixed in a file not analysed:\n%s", got)
	}
}

func TestScansOfAProjectTakeTurnsPerTool(t *testing.T) {
	f := newVulnFixture(t)
	first := f.launch(f.upload(f.project, "uploaded"), "opengrep")
	second := f.launch(f.upload(f.project, "ready"), "opengrep", "trivy-sca")
	// Only the tool that no older scan waits for.
	if j := f.claim(); j.ScanID != second.ID || j.Tool != "trivy-sca" {
		t.Fatalf("claimed %+v", j)
	}
	f.noClaim()
	// Another project does not wait.
	up := f.upload(f.other, "ready")
	if _, err := f.svc.Launch(f.ctx, f.outsider, f.other, Launch{Mode: ModeSAST, UploadID: &up, Tools: []string{"opengrep"}}, testMeta); err != nil {
		t.Fatal(err)
	}
	if j := f.claim(); j.ProjectID != f.other {
		t.Fatalf("claimed %+v", j)
	}
	f.noClaim()
	if _, err := f.svc.Cancel(f.ctx, f.analyst, f.project, first.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	if j := f.claim(); j.ScanID != second.ID || j.Tool != "opengrep" {
		t.Fatalf("claimed %+v", j)
	}
}

// The upgrade from 0.1 groups what is stored as scanning it again would.
func TestMigrationGroupsOldFindings(t *testing.T) {
	f := newVulnFixture(t)
	a, b := sampleFinding(0), sampleFinding(1)
	twin := a
	twin.StartLine, twin.EndLine = 30, 30
	f.scan("opengrep", found(a, twin, b))
	f.scan("trivy-sca", found(cve("CVE-1", 7, 6), cve("CVE-2", 5, 8)))
	f.scan("opengrep", found(a))
	f.scan("opengrep", found(a, b))
	f.scan("trivy-sca", found())
	want, prints := f.state(f.project), f.fingerprints()
	if strings.Count(want, "\n") != 3 {
		t.Fatalf("state before:\n%s", want)
	}
	m, err := db.NewMigrator(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	migrate := func() {
		t.Helper()
		if err := m.DownTo(f.ctx, 9); err != nil {
			t.Fatal(err)
		}
		if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	}
	migrate()
	f.want("migrated", strings.Split(want, "\n")...)
	if !slices.Equal(f.fingerprints(), prints) {
		t.Fatal("the migration computes other fingerprints")
	}
	// A job with skipped files does not say which: it fixes nothing.
	if _, err := f.pool.Exec(f.ctx, `UPDATE scan_jobs SET files_skipped = 1 WHERE files_skipped IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	migrate()
	if got := f.state(f.project); strings.Contains(got, "fixed") {
		t.Fatalf("fixed by jobs with skipped files:\n%s", got)
	}
}

// A 0.1 worker that finishes a job during the upgrade must not leave
// findings without a fingerprint, which would block the next migration.
func TestOldWorkerDuringUpgrade(t *testing.T) {
	f := newVulnFixture(t)
	f.scan("opengrep", found(sampleFinding(0)))
	m, err := db.NewMigrator(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.DownTo(f.ctx, 11); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO findings SELECT (jsonb_populate_record(f, jsonb_build_object('id', gen_random_uuid(), 'fingerprint', NULL))).* FROM findings f`); err == nil || !strings.Contains(err.Error(), "findings_fingerprint_set") {
		t.Fatalf("a finding without a fingerprint during the upgrade: %v", err)
	}
	if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
}

// 0.1 ran a project's scans in parallel: one it left unfinished may finish
// after a newer one.
func TestLateScanChangesNothing(t *testing.T) {
	f := newVulnFixture(t)
	old := f.launch(f.upload(f.project, "ready"), "opengrep")
	late := f.claim()
	if _, err := f.pool.Exec(f.ctx, `UPDATE scan_jobs SET status = 'cancelled', started_at = NULL, finished_at = now() WHERE id = $1`, late.ID); err != nil {
		t.Fatal(err)
	}
	f.scan("opengrep", found(sampleFinding(0), sampleFinding(1)))
	f.scan("opengrep", found(sampleFinding(0)))
	if _, err := f.pool.Exec(f.ctx, `UPDATE scan_jobs SET status = 'running', started_at = $2, finished_at = NULL WHERE id = $1`, late.ID, late.StartedAt); err != nil {
		t.Fatal(err)
	}
	out := found(sampleFinding(1), sampleFinding(2))
	f.sched.finish(f.ctx, f.sched.logger, late, result{out: &out})
	if n := f.countFindings(old.ID); n != 2 {
		t.Fatalf("%d findings stored", n)
	}
	f.want("late scan", "app/f0.py open 2-3 9.8/9.3", "app/f1.py fixed 2-2 9.8/9.3 open>fixed@3", "app/f2.py open 1-1 9.8/9.3")
}

func (f *vulnFixture) fingerprints() []string {
	f.t.Helper()
	var out []string
	err := f.pool.QueryRow(f.ctx, `SELECT array_agg(id::text || encode(fingerprint, 'hex') ORDER BY id) FROM findings`).Scan(&out)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

// The largest outcome is stored, grouped and then fixed well within the
// time an outcome has.
func TestLargestOutcome(t *testing.T) {
	f := newVulnFixture(t)
	fs := make([]Finding, MaxFindings)
	for i := range fs {
		fs[i] = sampleFinding(i)
	}
	start := time.Now()
	f.scan("opengrep", found(fs...))
	stored := time.Since(start)
	start = time.Now()
	f.scan("opengrep", found())
	fixed := time.Since(start)
	t.Logf("stored in %v, fixed in %v", stored, fixed)
	if stored > outcomeTimeout+MaxFindings*findingTimeout/2 || fixed > outcomeTimeout/2 {
		t.Errorf("too slow: stored in %v, fixed in %v", stored, fixed)
	}
	var n int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM vulnerabilities WHERE status = 'fixed'`).Scan(&n); err != nil || n != MaxFindings {
		t.Fatal(fmt.Errorf("%d fixed: %w", n, err))
	}
}
