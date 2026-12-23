package scans

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/triage"
)

// decide sets the status of the project's only vulnerability in a file.
func (f *vulnFixture) decide(file, status string) {
	f.t.Helper()
	var id uuid.UUID
	var seen string
	if err := f.pool.QueryRow(f.ctx, `SELECT id, status FROM vulnerabilities WHERE project_id = $1 AND file_path = $2`, f.project, file).Scan(&id, &seen); err != nil {
		f.t.Fatal(err)
	}
	if err := triage.NewService(f.pool).Save(f.ctx, f.manager, f.project, id, triage.Change{Seen: seen, Status: status}, auth.RequestMeta{}); err != nil {
		f.t.Fatal(err)
	}
}

func TestConfirmedIsFixedAndConfirmedAgain(t *testing.T) {
	f := newVulnFixture(t)
	a := sampleFinding(0)
	f.scan("opengrep", found(a))
	f.decide("app/f0.py", "confirmed")
	f.scan("opengrep", found(a))
	f.want("still there", "app/f0.py confirmed 1-2 9.8/9.3")
	f.scan("opengrep", found())
	f.want("gone", "app/f0.py fixed 1-2 9.8/9.3 confirmed>fixed@3")
	f.scan("opengrep", found())
	f.want("still gone", "app/f0.py fixed 1-2 9.8/9.3 confirmed>fixed@3")
	f.scan("opengrep", found(a))
	f.want("back", "app/f0.py confirmed 1-5 9.8/9.3 confirmed>fixed@3,fixed>confirmed@5")
}

func TestFixedByAPersonReopens(t *testing.T) {
	f := newVulnFixture(t)
	a := sampleFinding(0)
	f.scan("opengrep", found(a))
	f.decide("app/f0.py", "confirmed")
	f.decide("app/f0.py", "fixed")
	f.scan("opengrep", found())
	f.want("gone", "app/f0.py fixed 1-1 9.8/9.3")
	f.scan("opengrep", found(a))
	f.want("back", "app/f0.py open 1-3 9.8/9.3 fixed>open@3")
}

func TestDecisionsStay(t *testing.T) {
	f := newVulnFixture(t)
	a, b := sampleFinding(0), sampleFinding(1)
	f.scan("opengrep", found(a, b))
	f.decide("app/f0.py", "false-positive")
	f.decide("app/f1.py", "accepted-risk")
	f.scan("opengrep", found(a, b))
	f.scan("opengrep", found())
	f.scan("opengrep", found(a, b))
	f.want("found, gone and found", "app/f0.py false-positive 1-4 9.8/9.3", "app/f1.py accepted-risk 1-4 9.8/9.3")
}

func TestNewCVEReopensADecision(t *testing.T) {
	for _, status := range []string{"false-positive", "accepted-risk"} {
		f := newVulnFixture(t)
		one, two, three := cve("CVE-1", 7, 6), cve("CVE-2", 5, 8), cve("CVE-3", 3, 3)
		f.scan("trivy-sca", found(one, two))
		f.decide("package-lock.json", status)
		f.scan("trivy-sca", found(one))
		f.scan("trivy-sca", found())
		// CVE-2 is missing from the last two scans, but it was known.
		f.scan("trivy-sca", found(one, two))
		f.want("known CVEs", "package-lock.json "+status+" 1-4 7.0/8.0")
		f.scan("trivy-sca", found(one, three))
		f.want("new CVE", "package-lock.json open 1-5 7.0/6.0 "+status+">open@5")
		f.decide("package-lock.json", status)
		f.scan("trivy-sca", found(one, two, three))
		f.want("decided again", "package-lock.json "+status+" 1-6 7.0/8.0 "+status+">open@5")
	}
}

func TestTriageMigrationDownAndUp(t *testing.T) {
	f := newVulnFixture(t)
	a, b := sampleFinding(0), sampleFinding(1)
	f.scan("opengrep", found(a, b))
	f.scan("opengrep", found(a))
	f.scan("opengrep", found(a, b))
	f.scan("opengrep", found(a))
	f.decide("app/f0.py", "accepted-risk")
	m, err := db.NewMigrator(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.DownTo(f.ctx, 12); err != nil {
		t.Fatal(err)
	}
	f.want("down", "app/f0.py open 1-4 9.8/9.3", "app/f1.py fixed 1-3 9.8/9.3 open>fixed@2,fixed>open@3,open>fixed@4")
	// The table's own order is not that of the entries: an update moves the row.
	if _, err := f.pool.Exec(f.ctx, `UPDATE vulnerability_events SET created_at = created_at WHERE from_status = 'fixed'`); err != nil {
		t.Fatal(err)
	}
	if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	f.want("up", "app/f0.py open 1-4 9.8/9.3", "app/f1.py fixed 1-3 9.8/9.3 open>fixed@2,fixed>open@3,open>fixed@4")
	// The entries made before still work.
	f.scan("opengrep", found(a, b))
	f.want("reopened", "app/f0.py open 1-5 9.8/9.3", "app/f1.py open 1-5 9.8/9.3 open>fixed@2,fixed>open@3,open>fixed@4,fixed>open@5")

	for name, columns := range map[string]string{
		"cause": `'status', NULL, NULL, 'open', 'fixed', NULL`, "shape": `'comment', NULL, u.id, NULL, NULL, NULL`,
		"comment_user": `'status', v.last_scan_id, NULL, 'open', 'fixed', 'x'`,
	} {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO vulnerability_events (vulnerability_id, kind, scan_id, user_id, from_status, to_status, comment, created_at)
			SELECT v.id, `+columns+`, now() FROM vulnerabilities v, users u LIMIT 1`)
		if err == nil || !strings.Contains(err.Error(), "vulnerability_events_"+name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReportTextsMigrationDownAndUp(t *testing.T) {
	f := newVulnFixture(t)
	f.scan("opengrep", found(sampleFinding(0)))
	f.decide("app/f0.py", "confirmed")
	var id uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM vulnerabilities`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	edit := func() {
		t.Helper()
		if err := triage.NewService(f.pool).SaveTexts(f.ctx, f.manager, f.project, id, triage.TextChange{Texts: map[string]*string{"title": new("Mine")}}, auth.RequestMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	edit()
	m, err := db.NewMigrator(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.DownTo(f.ctx, 13); err != nil {
		t.Fatal(err)
	}
	events := func(want int) {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM vulnerability_events`).Scan(&n); err != nil || n != want {
			t.Fatalf("%d events, want %d: %v", n, want, err)
		}
	}
	events(1)
	if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	edit()
	events(2)

	for name, values := range map[string]string{
		"without a field": `'edited', u.id, NULL, NULL, NULL, 'x', NULL`, "without the old text": `'restored', u.id, NULL, NULL, 'title', NULL, NULL`,
		"with a comment": `'edited', u.id, NULL, NULL, 'title', 'x', 'x'`, "a status with a text": `'status', u.id, 'open', 'fixed', 'title', 'x', NULL`,
	} {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, from_status, to_status, text_field, text_replaced, comment, created_at)
			SELECT v.id, `+values+`, now() FROM vulnerabilities v, users u LIMIT 1`)
		if err == nil || !strings.Contains(err.Error(), "vulnerability_events_shape") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Deleting the project deletes its texts.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM projects`); err != nil {
		t.Fatal(err)
	}
	events(0)
}

func TestScoreAdjustmentsMigrationDownAndUp(t *testing.T) {
	f := newVulnFixture(t)
	f.scan("opengrep", found(sampleFinding(0)))
	f.decide("app/f0.py", "confirmed")
	var id uuid.UUID
	var original string
	if err := f.pool.QueryRow(f.ctx, `SELECT v.id, f.cvss40_vector FROM vulnerabilities v JOIN findings f ON f.id = v.cvss40_finding_id`).Scan(&id, &original); err != nil {
		t.Fatal(err)
	}
	adjust := func() {
		t.Helper()
		c := triage.ScoreChange{Version: "4.0", Seen: original, Vector: new("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"), Justification: "x"}
		if err := triage.NewService(f.pool).SaveScore(f.ctx, f.manager, f.project, id, c, auth.RequestMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	rows := func(table string, want int) {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != want {
			t.Fatalf("%d in %s, want %d: %v", n, table, want, err)
		}
	}
	if err := triage.NewService(f.pool).SaveTexts(f.ctx, f.manager, f.project, id, triage.TextChange{Texts: map[string]*string{"impact": new("x")}}, auth.RequestMeta{}); err != nil {
		t.Fatal(err)
	}
	adjust()
	rows("vulnerability_events", 3)
	m, err := db.NewMigrator(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.DownTo(f.ctx, 14); err != nil {
		t.Fatal(err)
	}
	rows("vulnerability_events", 2)
	if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	rows("vulnerability_scores", 0)
	adjust()
	rows("vulnerability_events", 3)

	const both = `'4.0', 'a', 1, 'b', 2`
	for name, c := range map[string]struct{ values, constraint string }{
		"adjusted without a justification": {`'score_adjusted', u.id, NULL, NULL, ` + both + `, NULL`, "score"},
		"restored with one":                {`'score_restored', u.id, NULL, NULL, ` + both + `, 'x'`, "score"},
		"ended by a person":                {`'score_ended', u.id, NULL, NULL, ` + both + `, NULL`, "score"},
		"adjusted by a scan":               {`'score_adjusted', NULL, v.last_scan_id, NULL, ` + both + `, 'x'`, "score"},
		"without a score":                  {`'score_adjusted', u.id, NULL, NULL, '4.0', 'a', 1, 'b', NULL, 'x'`, "score"},
		"a comment with a justification":   {`'comment', u.id, NULL, 'x', NULL, NULL, NULL, NULL, NULL, 'x'`, "score"},
		"adjusted with a comment":          {`'score_adjusted', u.id, NULL, 'x', ` + both + `, 'x'`, "shape"},
	} {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, scan_id, comment, cvss_version, from_vector, from_score, to_vector, to_score, justification, created_at)
			SELECT v.id, `+c.values+`, now() FROM vulnerabilities v, users u LIMIT 1`)
		if err == nil || !strings.Contains(err.Error(), "vulnerability_events_"+c.constraint) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Deleting the project deletes its adjustments.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM projects`); err != nil {
		t.Fatal(err)
	}
	rows("vulnerability_scores", 0)
	rows("vulnerability_events", 0)
}
