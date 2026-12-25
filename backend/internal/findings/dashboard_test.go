package findings_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// counts is the dashboard on one line: projects, severities from critical to
// none, OWASP categories, tools, and statuses in order.
func counts(d findings.Dashboard) string {
	s, st := d.Severities, d.Statuses
	out := fmt.Sprintf("%d projects, finished %t; %d %d %d %d %d;", d.Projects, d.HasFinishedScan, s["critical"], s["high"], s["medium"], s["low"], s["none"])
	for _, c := range d.OWASP {
		out += fmt.Sprintf(" %s=%d", strings.TrimSuffix(c.ID, ":2025"), c.Count)
	}
	out += ";"
	for _, c := range d.Tools {
		out += fmt.Sprintf(" %s=%d", c.Tool, c.Count)
	}
	return out + fmt.Sprintf("; %d %d %d %d %d", st["open"], st["confirmed"], st["false-positive"], st["accepted-risk"], st["fixed"])
}

func (f *fixture) dashboard(p auth.Principal, project *uuid.UUID) findings.Dashboard {
	f.t.Helper()
	d, err := f.svc.DashboardAll(f.ctx, p)
	if project != nil {
		d, err = f.svc.Dashboard(f.ctx, p, *project)
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

// agree checks every count against the list its link opens.
func (f *fixture) agree(p auth.Principal, project *uuid.UUID) {
	f.t.Helper()
	d := f.dashboard(p, project)
	total := func(filter findings.Filter) int64 { return f.all(p, project, filter).Total }
	open := int64(0)
	for _, s := range []findings.Severity{"critical", "high", "medium", "low", "none"} {
		if got := total(findings.Filter{Severities: []findings.Severity{s}}); got != d.Severities[s] {
			f.t.Errorf("%s %s: %d listed, %d counted", p.Username, s, got, d.Severities[s])
		}
		open += d.Severities[s]
	}
	if got := total(findings.Filter{}); got != open {
		f.t.Errorf("%s: %d open listed, %d counted", p.Username, got, open)
	}
	for _, s := range findings.Statuses {
		if got := total(findings.Filter{Statuses: []string{s}}); got != d.Statuses[s] {
			f.t.Errorf("%s %s: %d listed, %d counted", p.Username, s, got, d.Statuses[s])
		}
	}
	byCategory := map[string]int64{}
	for _, c := range d.OWASP {
		byCategory[c.ID] = c.Count
	}
	for i := 1; i <= 10; i++ {
		id := fmt.Sprintf("A%02d:2025", i)
		if got := total(findings.Filter{OWASP: []string{id}}); got != byCategory[id] {
			f.t.Errorf("%s %s: %d listed, %d counted", p.Username, id, got, byCategory[id])
		}
	}
	byTool := map[string]int64{}
	for _, c := range d.Tools {
		byTool[c.Tool] = c.Count
	}
	byMode := map[string]int64{}
	for _, c := range d.Modes {
		byMode[c.Mode] = c.Count
	}
	for mode, categories := range map[string][]string{"sast": {"sast", "sca", "secrets"}, "black_box": {"dast"}} {
		if got := total(findings.Filter{Categories: categories}); got != byMode[mode] {
			f.t.Errorf("%s %s: %d listed, %d counted", p.Username, mode, got, byMode[mode])
		}
	}
	for _, tool := range []string{"opengrep", "trivy-sca", "trivy-secrets", "zap"} {
		if got := total(findings.Filter{Tools: []string{tool}}); got != byTool[tool] {
			f.t.Errorf("%s %s: %d listed, %d counted", p.Username, tool, got, byTool[tool])
		}
	}
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if tag, err := f.pool.Exec(f.ctx, sql, args...); err != nil || tag.RowsAffected() == 0 {
		f.t.Fatalf("%s: %d rows, %v", sql, tag.RowsAffected(), err)
	}
}

func TestDashboardCountsAreThoseOfTheLists(t *testing.T) {
	f := newFixture(t) // CVSS 4.0: sqli 9.3, cookie 2.3, tls 7.6, hash 8.2
	f.scanWith(f.project, f.analyst,
		row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1},
		row{rule: "cookie", score31: 3.1, score40: 2.3, file: "a.py", line: 1},
		row{rule: "tls", score31: 6.8, score40: 7.6, file: "a.py", line: 2},
		row{rule: "info", score31: 0, score40: 0, file: "d.py", line: 1},
		row{rule: "nocat", score31: 5, score40: 5, file: "e.py", line: 1},
		row{rule: "wrong", score31: 5, score40: 5, file: "e.py", line: 2},
		row{rule: "fine", score31: 5, score40: 5, file: "e.py", line: 3},
		row{rule: "crypto", score31: 5, score40: 5, file: "e.py", line: 4},
		// The lead, and with it the category, depends on the CVSS version.
		row{rule: "CVE-1", score31: 9.1, score40: 4.1, file: "package-lock.json", fixed: "none"},
		row{rule: "CVE-2", score31: 4.2, score40: 9.2, file: "package-lock.json", fixed: "none"},
	) // hash is fixed
	f.scanWith(f.other, f.outsider,
		row{rule: "foreign", score31: 9.5, score40: 5.0, file: "x.py", line: 1},
		row{rule: "foreign-low", score31: 1.0, score40: 9.0, file: "x.py", line: 2},
	)
	f.exec(`UPDATE projects SET cvss_version = '3.1' WHERE id = $1`, f.other)
	f.exec(`UPDATE findings SET owasp = NULL WHERE rule_id = 'nocat'`)
	f.exec(`UPDATE findings SET owasp = 'A04:2025' WHERE rule_id IN ('crypto', 'CVE-1')`)
	f.exec(`UPDATE findings SET owasp = 'A03:2025' WHERE rule_id = 'CVE-2'`)
	f.exec(`UPDATE vulnerabilities SET tool = 'trivy-sca' WHERE category = 'sca'`)
	f.mustSave("wrong", "open", "false-positive", "")
	f.mustSave("fine", "open", "accepted-risk", "")
	f.mustSave("tls", "open", "confirmed", "")
	// Adjusted from low to critical, in the version displayed only.
	f.exec(`INSERT INTO vulnerability_scores (vulnerability_id, version, vector, score, user_id, updated_at)
		VALUES ($1, '4.0', 'CVSS:4.0/AV:N', 9.9, $2, now())`, f.ids["cookie"], f.analyst.UserID)

	const own = "1 projects, finished true; 3 1 2 0 1; A05=4 A03=1 A04=1; opengrep=6 trivy-sca=1; 6 1 1 1 1"
	const foreign = "1 projects, finished true; 1 0 0 1 0; A05=2; opengrep=2; 2 0 0 0 0"
	const both = "2 projects, finished true; 4 1 2 1 1; A05=6 A03=1 A04=1; opengrep=8 trivy-sca=1; 8 1 1 1 1"
	for _, c := range []struct {
		p       auth.Principal
		project *uuid.UUID
		want    string
	}{
		{f.viewer, nil, own}, {f.analyst, nil, own}, {f.manager, nil, own}, {f.outsider, nil, foreign}, {f.admin, nil, both},
		{f.viewer, &f.project, own}, {f.analyst, &f.project, own}, {f.manager, &f.project, own}, {f.admin, &f.project, own},
		{f.outsider, &f.other, foreign}, {f.admin, &f.other, foreign},
	} {
		if got := counts(f.dashboard(c.p, c.project)); got != c.want {
			t.Errorf("%s, one project %t:\n got %s\nwant %s", c.p.Username, c.project != nil, got, c.want)
		}
		f.agree(c.p, c.project)
	}
	if d := f.dashboard(f.viewer, nil); d.OWASP[0].Name != "Injection" {
		t.Errorf("category %+v", d.OWASP[0])
	}

	f.displayCVSS31()
	if got, want := counts(f.dashboard(f.viewer, nil)), "1 projects, finished true; 2 0 3 1 1; A05=4 A04=2; opengrep=6 trivy-sca=1; 6 1 1 1 1"; got != want {
		t.Errorf("CVSS 3.1:\n got %s\nwant %s", got, want)
	}
	f.agree(f.viewer, nil)
	f.agree(f.admin, nil)
}

func TestDashboardAccess(t *testing.T) {
	f := newFixture(t)
	for name, c := range map[string]struct {
		p       auth.Principal
		project uuid.UUID
	}{
		"foreign project": {f.viewer, f.other}, "non-member": {f.outsider, f.project},
		"unknown project": {f.viewer, uuid.New()}, "unknown project, as admin": {f.admin, uuid.New()},
	} {
		if d, err := f.svc.Dashboard(f.ctx, c.p, c.project); !errors.Is(err, projects.ErrNotFound) || d.Projects != 0 {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}

	// Archived: out of the global dashboard, and still has its own.
	f.archive(f.project)
	const empty = "0 projects, finished false; 0 0 0 0 0;;; 0 0 0 0 0"
	if got := counts(f.dashboard(f.viewer, nil)); got != empty {
		t.Errorf("archived, viewer: %s", got)
	}
	if got := counts(f.dashboard(f.admin, nil)); got != "1 projects, finished false; 0 0 0 0 0;;; 0 0 0 0 0" {
		t.Errorf("archived, admin: %s", got)
	}
	if got := counts(f.dashboard(f.viewer, &f.project)); got != "1 projects, finished true; 1 2 0 1 0; A05=4; opengrep=4; 4 0 0 0 0" {
		t.Errorf("archived, its own: %s", got)
	}

	// Leaving a project hides it at once.
	f.exec(`DELETE FROM project_members WHERE user_id = $1`, f.outsider.UserID)
	if got := counts(f.dashboard(f.outsider, nil)); got != empty {
		t.Errorf("after leaving: %s", got)
	}
}

func TestDashboardWithoutResults(t *testing.T) {
	f := newFixture(t)
	want := func(when, want string) {
		t.Helper()
		if got := counts(f.dashboard(f.outsider, nil)); got != want {
			t.Errorf("%s: %s", when, got)
		}
		if got := counts(f.dashboard(f.outsider, &f.other)); got != want {
			t.Errorf("%s, one project: %s", when, got)
		}
	}
	want("no scans", "1 projects, finished false; 0 0 0 0 0;;; 0 0 0 0 0")
	scan := f.scanWith(f.other, f.outsider)
	want("nothing found", "1 projects, finished true; 0 0 0 0 0;;; 0 0 0 0 0")
	f.exec(`UPDATE scans SET status = 'queued', finished_at = NULL WHERE id = $1`, scan)
	want("queued", "1 projects, finished false; 0 0 0 0 0;;; 0 0 0 0 0")
}
