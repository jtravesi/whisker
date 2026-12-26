package projects

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
)

// scores is one finding: its CVSS 3.1 and 4.0 scores.
type scores [2]float64

// scan stores scan number n of a project with the given status and one
// open vulnerability per entry of fs. Written in SQL: the scans package imports this
// one.
func (f *fixture) scan(t *testing.T, project uuid.UUID, by auth.Principal, n int, status string, fs ...scores) uuid.UUID {
	t.Helper()
	pool := f.svc.pool
	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Add(time.Duration(n) * time.Hour)
	var upload, scan, job uuid.UUID
	err := pool.QueryRow(f.ctx, `INSERT INTO code_uploads (project_id, file_name, size_bytes, sha256, format, uploaded_by)
		VALUES ($1, 'app.zip', 10, $2, 'zip', $3) RETURNING id`, project, strings.Repeat("a", 64), by.UserID).Scan(&upload)
	if err != nil {
		t.Fatal(err)
	}
	var failReason, cancelledBy, finishedAt any
	switch status {
	case "failed":
		failReason = "tool_failed"
	case "cancelled":
		cancelledBy = by.UserID
	}
	if status == "done" || status == "failed" || status == "cancelled" {
		finishedAt = created.Add(time.Minute)
	}
	err = pool.QueryRow(f.ctx, `INSERT INTO scans (project_id, number, mode, upload_id, tools, status, fail_reason,
			launched_by, cancelled_by, created_at, finished_at)
		VALUES ($1, $2, 'sast', $3, '{opengrep}', $4, $5, $6, $7, $8, $9) RETURNING id`,
		project, n, upload, status, failReason, by.UserID, cancelledBy, created, finishedAt).Scan(&scan)
	if err != nil {
		t.Fatal(err)
	}
	err = pool.QueryRow(f.ctx, `INSERT INTO scan_jobs (scan_id, tool, created_at) VALUES ($1, 'opengrep', $2) RETURNING id`,
		scan, created).Scan(&job)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range fs {
		_, err := pool.Exec(f.ctx, `WITH f AS (INSERT INTO findings (project_id, scan_id, scan_job_id, category, tool, tool_version, rule_id,
				title, description, cwe, confidence, cvss31_vector, cvss31_score, cvss40_vector, cvss40_score,
				file_path, start_line, start_col, end_line, end_col, snippet, fingerprint, created_at)
			VALUES ($1, $2, $3, 'sast', 'opengrep', '1.0', $4, 'T', '', '{89}', 'high', 'CVSS:3.1/AV:N', $5, 'CVSS:4.0/AV:N', $6,
				'a.js', 1, 1, 1, 2, 'x', sha256(convert_to($2::uuid::text || $4::text, 'UTF8')), $7)
			RETURNING *)
			INSERT INTO vulnerabilities (project_id, fingerprint, fingerprint_version, category, tool, modes, file_path, status,
				first_scan_id, last_scan_id, cvss31_score, cvss31_finding_id, cvss40_score, cvss40_finding_id, created_at, updated_at)
			SELECT project_id, fingerprint, 1, category, tool, '{sast}', file_path, 'open',
				scan_id, scan_id, cvss31_score, id, cvss40_score, id, created_at, created_at FROM f`,
			project, scan, job, "rule-"+string(rune('a'+i)), s[0], s[1], created)
		if err != nil {
			t.Fatal(err)
		}
	}
	return scan
}

func (f *fixture) view(t *testing.T, p auth.Principal, id uuid.UUID) View {
	t.Helper()
	v, err := f.svc.Get(f.ctx, p, id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestScanSummaryWithoutScans(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	if a.LastScan != nil || a.OpenFindings != nil {
		t.Fatalf("new project: %+v %+v", a.LastScan, a.OpenFindings)
	}
}

func TestScanSummaryOnlyActiveScans(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	running := f.scan(t, a.ID, jane, 1, "running", scores{9.8, 9.3})
	v := f.view(t, jane, a.ID)
	if v.LastScan == nil || v.LastScan.ID != running || v.LastScan.Number != 1 || v.LastScan.Status != "running" || v.LastScan.Mode != "sast" {
		t.Fatalf("last scan: %+v", v.LastScan)
	}
	if v.OpenFindings != nil {
		t.Fatalf("no finished scan, yet counts: %+v", v.OpenFindings)
	}
}

func TestScanSummaryCountsOpenVulnerabilities(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	first := f.scan(t, a.ID, jane, 1, "done", scores{9.8, 9.8}, scores{9.8, 9.8})
	f.scan(t, a.ID, jane, 2, "cancelled", scores{5.0, 5.0})
	queued := f.scan(t, a.ID, jane, 3, "queued")

	v := f.view(t, jane, a.ID)
	if v.LastScan == nil || v.LastScan.ID != queued || v.LastScan.Status != "queued" {
		t.Fatalf("last scan: %+v", v.LastScan)
	}
	// Those of every scan count, not only of the newest.
	want := OpenFindings{Critical: 2, Medium: 1}
	if v.OpenFindings == nil || *v.OpenFindings != want {
		t.Fatalf("counts: %+v, want %+v", v.OpenFindings, want)
	}

	// Fixed ones do not count, and none open is zero, not "none".
	fix := func(where string, args ...any) {
		t.Helper()
		if _, err := f.svc.pool.Exec(f.ctx, "UPDATE vulnerabilities SET status = 'fixed' WHERE "+where, args...); err != nil {
			t.Fatal(err)
		}
	}
	fix("first_scan_id = $1", first)
	v = f.view(t, jane, a.ID)
	if want = (OpenFindings{Medium: 1}); v.OpenFindings == nil || *v.OpenFindings != want {
		t.Fatalf("counts after a fix: %+v", v.OpenFindings)
	}
	fix("true")
	v = f.view(t, jane, a.ID)
	if v.OpenFindings == nil || *v.OpenFindings != (OpenFindings{}) {
		t.Fatalf("counts with all fixed: %+v", v.OpenFindings)
	}
}

func TestScanSummaryRatesInTheProjectsVersion(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	f.scan(t, a.ID, jane, 1, "done",
		// CVSS 3.1, CVSS 4.0: the boundaries of each rating.
		scores{0.0, 9.0},  // none, critical
		scores{0.1, 8.9},  // low, high
		scores{3.9, 7.0},  // low, high
		scores{4.0, 6.9},  // medium, medium
		scores{6.9, 4.0},  // medium, medium
		scores{7.0, 3.9},  // high, low
		scores{8.9, 0.1},  // high, low
		scores{9.0, 0.0},  // critical, none
		scores{10.0, 0.0}, // critical, none
	)
	v := f.view(t, jane, a.ID)
	if got, want := *v.OpenFindings, (OpenFindings{Critical: 1, High: 2, Medium: 2, Low: 2}); got != want {
		t.Fatalf("4.0 counts: %+v, want %+v", got, want)
	}
	if _, err := f.svc.Update(f.ctx, jane, a.ID, Settings{CVSSVersion: ptr("3.1")}, testMeta); err != nil {
		t.Fatal(err)
	}
	v = f.view(t, jane, a.ID)
	if got, want := *v.OpenFindings, (OpenFindings{Critical: 2, High: 2, Medium: 2, Low: 2}); got != want {
		t.Fatalf("3.1 counts: %+v, want %+v", got, want)
	}
}

func TestScanSummaryInListsAndArchivedProjects(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	alex := f.user(t, "alex", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	b := f.create(t, alex, "billing-api")
	f.scan(t, a.ID, jane, 1, "done", scores{9.8, 9.3})
	f.scan(t, b.ID, alex, 1, "done", scores{5.0, 5.0}, scores{5.0, 5.0})
	f.scan(t, b.ID, alex, 2, "done", scores{2.0, 2.0})
	if _, err := f.svc.SetArchived(f.ctx, jane, a.ID, true, testMeta); err != nil {
		t.Fatal(err)
	}

	admin := f.user(t, "root", auth.RoleAdmin)
	vs, err := f.svc.List(f.ctx, admin, ListFilter{Status: StatusAll})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]OpenFindings{}
	for _, v := range vs {
		if v.OpenFindings == nil || v.LastScan == nil {
			t.Fatalf("%s: no summary", v.Name)
		}
		got[v.Name] = *v.OpenFindings
	}
	if got["acme-webshop"] != (OpenFindings{Critical: 1}) || got["billing-api"] != (OpenFindings{Medium: 2, Low: 1}) {
		t.Fatalf("counts: %+v", got)
	}

	// Each caller sees the summaries of its own projects only.
	vs, err = f.svc.List(f.ctx, alex, ListFilter{Status: StatusAll})
	if err != nil || len(vs) != 1 || vs[0].Name != "billing-api" || vs[0].LastScan.Number != 2 {
		t.Fatalf("alex: %+v, %v", vs, err)
	}
}
