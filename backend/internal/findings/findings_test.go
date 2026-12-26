package findings_test

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/vulns"
)

var testMeta = func() auth.RequestMeta {
	ip := netip.MustParseAddr("192.0.2.10")
	return auth.RequestMeta{RequestID: "req-1", ClientIP: &ip}
}()

type fixture struct {
	t        *testing.T
	ctx      context.Context
	pool     *pgxpool.Pool
	q        *sqlc.Queries
	svc      *findings.Service
	manager  auth.Principal
	analyst  auth.Principal
	viewer   auth.Principal
	outsider auth.Principal
	admin    auth.Principal
	project  uuid.UUID
	other    uuid.UUID
	scan     uuid.UUID
	ids      map[string]uuid.UUID // vulnerability IDs by the rule of their lead
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	f := &fixture{t: t, ctx: context.Background(), pool: pool, q: sqlc.New(pool), svc: findings.NewService(pool), ids: map[string]uuid.UUID{}}
	f.manager = f.user("manager", auth.RoleUser)
	f.analyst = f.user("analyst", auth.RoleUser)
	f.viewer = f.user("viewer", auth.RoleUser)
	f.outsider = f.user("outsider", auth.RoleUser)
	f.admin = f.user("admin", auth.RoleAdmin)
	f.project = f.newProject("webshop", f.manager, f.analyst, f.viewer)
	f.other = f.newProject("other", f.outsider)
	f.scan = f.scanWith(f.project, f.analyst,
		// rule, CVSS 3.1 score, CVSS 4.0 score, file, line
		row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1},
		row{rule: "cookie", score31: 3.1, score40: 2.3, file: "a.py", line: 1},
		row{rule: "tls", score31: 6.8, score40: 7.6, file: "a.py", line: 2},
		row{rule: "hash", score31: 5.9, score40: 8.2, file: "c.py", line: 3},
	)
	return f
}

func (f *fixture) user(name string, role auth.Role) auth.Principal {
	f.t.Helper()
	u, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Username: name, GlobalRole: string(role), PasswordHash: "unused"})
	if err != nil {
		f.t.Fatal(err)
	}
	return auth.Principal{UserID: u.ID, Username: u.Username, Role: role}
}

func (f *fixture) newProject(name string, manager auth.Principal, members ...auth.Principal) uuid.UUID {
	f.t.Helper()
	ps := projects.NewService(f.pool)
	v, err := ps.Create(f.ctx, manager, projects.Settings{Name: &name}, nil, testMeta)
	if err != nil {
		f.t.Fatal(err)
	}
	roles := []projects.Role{projects.RoleAnalyst, projects.RoleViewer}
	for i, m := range members {
		if _, err := ps.AddMember(f.ctx, manager, v.ID, m.UserID, roles[i], testMeta); err != nil {
			f.t.Fatal(err)
		}
	}
	return v.ID
}

type row struct {
	rule    string
	score31 float64
	score40 float64
	file    string
	line    int32
	// fixed makes it a finding of the lodash dependency with this fixed
	// version, or "none".
	fixed string
	cwe   []int32 // default 89
}

// scanWith launches a scan on a new upload of the project, stores the given
// findings for its Opengrep job and finishes it.
func (f *fixture) scanWith(project uuid.UUID, by auth.Principal, rows ...row) uuid.UUID {
	f.t.Helper()
	upload := uuid.New()
	now := time.Now()
	if _, err := f.q.CreateCodeUpload(f.ctx, sqlc.CreateCodeUploadParams{
		ID: upload, ProjectID: project, FileName: "app.zip", SizeBytes: 10,
		Sha256: strings.Repeat("a", 64), Format: "zip", UploadedBy: by.UserID, Now: now,
	}); err != nil {
		f.t.Fatal(err)
	}
	svc := scans.NewService(f.pool, scans.Config{Available: []string{"opengrep"}})
	s, err := svc.Launch(f.ctx, by, project, scans.Launch{Mode: scans.ModeSAST, UploadID: &upload, Tools: []string{"opengrep"}}, testMeta)
	if err != nil {
		f.t.Fatal(err)
	}
	jobs, err := f.q.ListScanJobs(f.ctx, []uuid.UUID{s.ID})
	if err != nil {
		f.t.Fatal(err)
	}
	items := make([]vulns.Item, len(rows))
	for i, r := range rows {
		items[i] = vulns.Item{Category: "sast", RuleID: r.rule, File: r.file, Line: int(r.line), Col: 1, Snippet: "<b>x</b>"}
		if r.fixed != "" {
			items[i] = vulns.Item{Category: "sca", RuleID: r.rule, File: r.file, Package: "lodash", Ecosystem: "npm"}
		}
	}
	fingerprints := vulns.Fingerprints("", items)
	params := make([]sqlc.InsertFindingsParams, len(rows))
	for i, r := range rows {
		cwe := r.cwe
		if cwe == nil {
			cwe = []int32{89}
		}
		p := sqlc.InsertFindingsParams{
			ID: uuid.New(), ProjectID: project, ScanID: s.ID, ScanJobID: jobs[0].ID, Tool: "opengrep", ToolVersion: "2.2.0",
			RuleID: r.rule, Title: "Title " + r.rule, Description: "Desc", Cwe: cwe, Owasp: new("A05:2025"),
			Confidence: "medium", Cvss31Vector: "CVSS:3.1/AV:N", Cvss31Score: r.score31, Cvss40Vector: "CVSS:4.0/AV:N", Cvss40Score: r.score40,
			FilePath: &r.file, Category: "sast", Fingerprint: fingerprints[i], CreatedAt: now,
		}
		if r.fixed != "" {
			p.Category, p.Package, p.InstalledVersion, p.Ecosystem = "sca", new("lodash"), new("4.17.15"), new("npm")
			if r.fixed != "none" {
				p.FixedVersion = new(r.fixed)
			}
		} else {
			p.StartLine, p.StartCol, p.EndLine, p.EndCol, p.Snippet = new(r.line), new(int32(1)), new(r.line), new(int32(2)), new("<b>x</b>")
			if r.line > 1 {
				p.ContextBefore, p.ContextAfter = []string{"before"}, []string{}
			}
		}
		params[i] = p
	}
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		if _, err := q.InsertFindings(f.ctx, params); err != nil {
			return err
		}
		for i, r := range rows {
			if r.rule != "tls" {
				continue
			}
			if _, err := q.InsertFindingFlow(f.ctx, []sqlc.InsertFindingFlowParams{
				{FindingID: params[i].ID, Position: 1, Kind: "sink", FilePath: r.file, Line: r.line, Code: "<b>x</b>"},
				{FindingID: params[i].ID, Position: 0, Kind: "source", FilePath: "in.js", Line: 3, Code: "req.query.q"},
			}); err != nil {
				return err
			}
			if _, err := q.InsertFindingParams(f.ctx, []sqlc.InsertFindingParamsParams{{FindingID: params[i].ID, Name: "q", Place: "query"}}); err != nil {
				return err
			}
		}
		if _, err := vulns.Group(f.ctx, q, vulns.Job{ID: jobs[0].ID, ScanID: s.ID, ProjectID: project, Tool: "opengrep"}, now); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `UPDATE scan_jobs SET status = 'done', finished_at = $2 WHERE scan_id = $1`, s.ID, now); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `UPDATE scans SET status = 'done', finished_at = $2 WHERE id = $1`, s.ID, now)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	for _, v := range f.list(project, &s.ID) {
		f.ids[v.Lead.RuleID] = v.ID
	}
	return s.ID
}

// list returns the vulnerabilities an admin sees.
func (f *fixture) list(project uuid.UUID, scan *uuid.UUID) []findings.Vulnerability {
	f.t.Helper()
	page, err := f.svc.List(f.ctx, f.admin, project, findings.Filter{ScanID: scan, Limit: 100})
	if err != nil {
		f.t.Fatal(err)
	}
	if page.Total != int64(len(page.Vulnerabilities)) {
		f.t.Fatalf("%d of %d", len(page.Vulnerabilities), page.Total)
	}
	return page.Vulnerabilities
}

func (f *fixture) get(rule string) findings.Detail {
	f.t.Helper()
	d, err := f.svc.Get(f.ctx, f.viewer, f.project, f.ids[rule])
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

func (f *fixture) displayCVSS31() {
	f.t.Helper()
	if _, err := f.pool.Exec(f.ctx, `UPDATE projects SET cvss_version = '3.1' WHERE id = $1`, f.project); err != nil {
		f.t.Fatal(err)
	}
}

// summary is "rule status[ new]" of each vulnerability.
func summary(vs []findings.Vulnerability) string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Lead.RuleID + " " + v.Status
		if v.New {
			out[i] += " new"
		}
	}
	return strings.Join(out, ", ")
}

func rules(fs []findings.Vulnerability) string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Lead.RuleID
	}
	return strings.Join(out, ",")
}

func TestListOrderFollowsTheProjectsCVSSVersion(t *testing.T) {
	f := newFixture(t)
	// Default: CVSS 4.0.
	page, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{ScanID: &f.scan, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	list := page.Vulnerabilities
	if page.Total != 4 || rules(list) != "sqli,hash,tls,cookie" {
		t.Fatalf("4.0 order: %s (%d)", rules(list), page.Total)
	}
	want := map[string]findings.Severity{"sqli": "critical", "hash": "high", "tls": "high", "cookie": "low"}
	for _, x := range list {
		if x.Lead.Severity != want[x.Lead.RuleID] {
			t.Errorf("4.0 severity of %s: %s", x.Lead.RuleID, x.Lead.Severity)
		}
	}
	f.displayCVSS31()
	page, err = f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{ScanID: &f.scan, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	list = page.Vulnerabilities
	if rules(list) != "sqli,tls,hash,cookie" {
		t.Fatalf("3.1 order: %s", rules(list))
	}
	want = map[string]findings.Severity{"sqli": "critical", "tls": "medium", "hash": "medium", "cookie": "low"}
	for _, x := range list {
		if x.Lead.Severity != want[x.Lead.RuleID] {
			t.Errorf("3.1 severity of %s: %s", x.Lead.RuleID, x.Lead.Severity)
		}
	}
	got := list[0].Lead
	if got.OWASP == nil || got.OWASP.Name != "Injection" || got.CWE[0] != 89 || *got.Snippet != "<b>x</b>" || got.Category != "sast" ||
		got.CVSS31.Estimated || got.Dependency != nil || got.SecretType != nil || got.CVSS31.Score != 9.8 {
		t.Fatalf("finding: %+v", got)
	}
}

func TestListPages(t *testing.T) {
	f := newFixture(t)
	page, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{ScanID: &f.scan, Limit: 2, Offset: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 4 || rules(page.Vulnerabilities) != "tls,cookie" {
		t.Fatalf("page: %s (%d)", rules(page.Vulnerabilities), page.Total)
	}
}

func TestRolesAndIDOR(t *testing.T) {
	f := newFixture(t)
	otherScan := f.scanWith(f.other, f.outsider, row{rule: "foreign", score31: 9.0, score40: 9.0, file: "x.py", line: 1})
	for _, p := range []auth.Principal{f.viewer, f.analyst, f.manager, f.admin} {
		if _, err := f.svc.List(f.ctx, p, f.project, findings.Filter{ScanID: &f.scan, Limit: 10}); err != nil {
			t.Errorf("%s list: %v", p.Username, err)
		}
		if _, err := f.svc.Get(f.ctx, p, f.project, f.ids["sqli"]); err != nil {
			t.Errorf("%s get: %v", p.Username, err)
		}
	}
	// A non-member does not see the project.
	if _, err := f.svc.List(f.ctx, f.outsider, f.project, findings.Filter{Limit: 10}); !errors.Is(err, projects.ErrNotFound) {
		t.Errorf("outsider open list: %v", err)
	}
	if _, err := f.svc.List(f.ctx, f.outsider, f.project, findings.Filter{ScanID: &f.scan, Limit: 10}); !errors.Is(err, projects.ErrNotFound) {
		t.Errorf("outsider list: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.outsider, f.project, f.ids["sqli"]); !errors.Is(err, projects.ErrNotFound) {
		t.Errorf("outsider get: %v", err)
	}
	// Another project's scan and vulnerability, through a project the caller can read.
	if _, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{ScanID: &otherScan, Limit: 10}); !errors.Is(err, findings.ErrScanNotFound) {
		t.Errorf("foreign scan: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.viewer, f.project, f.ids["foreign"]); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("foreign vulnerability: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.viewer, f.project, uuid.New()); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("unknown vulnerability: %v", err)
	}
	if _, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{ScanID: new(uuid.New()), Limit: 10}); !errors.Is(err, findings.ErrScanNotFound) {
		t.Errorf("unknown scan: %v", err)
	}
}

func TestVulnerabilitiesAcrossScans(t *testing.T) {
	f := newFixture(t)
	// Nothing is new in a project's first scan.
	if got := summary(f.list(f.project, nil)); got != "sqli open, hash open, tls open, cookie open" {
		t.Fatalf("first scan: %s", got)
	}
	second := f.scanWith(f.project, f.analyst,
		row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 7}, // moved
		row{rule: "tls", score31: 6.8, score40: 7.6, file: "a.py", line: 2},
		row{rule: "xxe", score31: 8.0, score40: 8.0, file: "d.py", line: 1},
	)
	if got := summary(f.list(f.project, nil)); got != "sqli open, xxe open new, tls open" {
		t.Errorf("open: %s", got)
	}
	// A scan's list has all it found, as they are now.
	if got := summary(f.list(f.project, &f.scan)); got != "sqli open, hash fixed, tls open, cookie fixed" {
		t.Errorf("first scan's: %s", got)
	}
	if got := summary(f.list(f.project, &second)); got != "sqli open, xxe open new, tls open" {
		t.Errorf("second scan's: %s", got)
	}

	d := f.get("sqli")
	if d.First != (findings.ScanRef{ID: f.scan, Number: 1}) || d.Last != (findings.ScanRef{ID: second, Number: 2}) || *d.Lead.StartLine != 7 ||
		d.New || d.OccurrencesTotal != 2 || len(d.Occurrences) != 2 || len(d.Advisories) != 0 {
		t.Fatalf("persistent: %+v", d)
	}
	if o := d.Occurrences; o[0].Scan.Number != 2 || *o[0].Finding.StartLine != 7 || o[1].Scan.Number != 1 || *o[1].Finding.StartLine != 1 || o[0].New || o[1].New {
		t.Fatalf("occurrences: %+v", o)
	}
	if d := f.get("xxe"); !d.New || len(d.Occurrences) != 1 || !d.Occurrences[0].New {
		t.Fatalf("new: %+v", d)
	}
	if d := f.get("hash"); d.Status != findings.StatusFixed || d.Last.Number != 1 {
		t.Fatalf("fixed: %+v", d)
	}

	// It is new only until the next scan finishes.
	f.scanWith(f.project, f.analyst, row{rule: "xxe", score31: 8.0, score40: 8.0, file: "d.py", line: 1})
	if got := summary(f.list(f.project, nil)); got != "xxe open" {
		t.Errorf("third scan: %s", got)
	}
}

func TestNothingIsNewAfterScansThatDidNotRun(t *testing.T) {
	f := newFixture(t)
	if _, err := f.pool.Exec(f.ctx, `UPDATE scan_jobs SET status = 'failed', fail_reason = 'timeout' WHERE scan_id = $1`, f.scan); err != nil {
		t.Fatal(err)
	}
	f.scanWith(f.project, f.analyst, row{rule: "xxe", score31: 8.0, score40: 8.0, file: "d.py", line: 1})
	for _, v := range f.list(f.project, nil) {
		if v.New {
			t.Errorf("%s is new, with no scan to compare to", v.Lead.RuleID)
		}
	}
}

func TestDependencyWithSeveralAdvisories(t *testing.T) {
	f := newFixture(t)
	scan := f.scanWith(f.project, f.analyst,
		row{rule: "CVE-1", score31: 7.4, score40: 6.0, file: "package-lock.json", fixed: "4.17.19", cwe: []int32{1321, 20}},
		row{rule: "CVE-2", score31: 5.3, score40: 8.1, file: "package-lock.json", fixed: "none", cwe: []int32{20, 1333}},
	)
	list := f.list(f.project, &scan)
	if len(list) != 1 || list[0].Lead.RuleID != "CVE-2" || list[0].Lead.Severity != findings.SeverityHigh || !slices.Equal(list[0].CWE, []int{20, 1333, 1321}) {
		t.Fatalf("list: %+v", list)
	}
	f.ids["lodash"] = list[0].ID
	d := f.get("lodash")
	if a := d.Advisories; len(a) != 2 || a[0].ID != "CVE-2" || a[0].FixedVersion != nil || a[0].Severity != findings.SeverityHigh ||
		a[1].ID != "CVE-1" || *a[1].FixedVersion != "4.17.19" || a[1].Severity != findings.SeverityMedium {
		t.Fatalf("advisories: %+v", a)
	}
	if len(d.Occurrences) != 1 || d.OccurrencesTotal != 1 {
		t.Fatalf("one occurrence per scan, got %d of %d", len(d.Occurrences), d.OccurrencesTotal)
	}
	// Those of the lead (CWE-20 and 1333) come before those of the rest (CWE-1321).
	if n := len(d.AttackPatterns); n < 50 || d.AttackPatterns[0].Level != "Standard" || d.AttackPatterns[n-1].ID != 180 {
		t.Errorf("attack patterns: %+v", d.AttackPatterns)
	}
	// The other version has another lead and order.
	f.displayCVSS31()
	d = f.get("lodash")
	if d.Lead.RuleID != "CVE-1" || d.Advisories[0].ID != "CVE-1" || d.Advisories[0].Severity != findings.SeverityHigh || !slices.Equal(d.CWE, []int{1321, 20, 1333}) {
		t.Fatalf("3.1: %+v", d)
	}
}

func TestFilters(t *testing.T) {
	f := newFixture(t) // sqli 9.8/9.3 b.py, cookie 3.1/2.3 a.py, tls 6.8/7.6 a.py, hash 5.9/8.2 c.py
	second := f.scanWith(f.project, f.analyst,
		row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1},
		row{rule: "tls", score31: 6.8, score40: 7.6, file: "a.py", line: 2, cwe: []int32{295, 297}},
		row{rule: "info", score31: 0, score40: 0, file: `dir/100%_done\x.py`, line: 1, cwe: []int32{200}},
		row{rule: "CVE-1", score31: 7.0, score40: 6.9, file: "package-lock.json", fixed: "2", cwe: []int32{1321}},
		row{rule: "CVE-2", score31: 4.0, score40: 4.0, file: "package-lock.json", fixed: "none", cwe: []int32{1333}},
	)
	// A foreign project, whose data must never count.
	f.scanWith(f.other, f.outsider, row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1, cwe: []int32{666}})

	cases := []struct {
		name string
		f    findings.Filter
		v40  string
		v31  string // as v40 when empty
	}{
		{"none", findings.Filter{}, "sqli,tls,CVE-1,info", "sqli,CVE-1,tls,info"},
		{"all", findings.Filter{Statuses: findings.Statuses}, "sqli,hash,tls,CVE-1,cookie,info", "sqli,CVE-1,tls,hash,cookie,info"},
		{"fixed", findings.Filter{Statuses: []string{"fixed"}}, "hash,cookie", ""},
		{"scan", findings.Filter{ScanID: &f.scan}, "sqli,hash,tls,cookie", "sqli,tls,hash,cookie"},
		{"scan and open", findings.Filter{ScanID: &f.scan, Statuses: []string{"open"}}, "sqli,tls", ""},
		{"critical", findings.Filter{Severities: []findings.Severity{"critical"}}, "sqli", ""},
		{"high", findings.Filter{Severities: []findings.Severity{"high"}}, "tls", "CVE-1"},
		{"medium", findings.Filter{Severities: []findings.Severity{"medium"}}, "CVE-1", "tls"},
		{"low", findings.Filter{Severities: []findings.Severity{"low"}, Statuses: findings.Statuses}, "cookie", ""},
		{"no severity", findings.Filter{Severities: []findings.Severity{"none"}}, "info", ""},
		{"range up to 6.9", findings.Filter{CVSS: &findings.Range{Min: 4, Max: 6.9}}, "CVE-1", "tls"},
		{"range from 7.0", findings.Filter{CVSS: &findings.Range{Min: 7, Max: 8.9}}, "tls", "CVE-1"},
		{"range and another severity", findings.Filter{CVSS: &findings.Range{Min: 9, Max: 10}, Severities: []findings.Severity{"low"}}, "", ""},
		{"category", findings.Filter{Categories: []string{"sca"}}, "CVE-1", ""},
		{"tool", findings.Filter{Tools: []string{"opengrep"}}, "sqli,tls,CVE-1,info", "sqli,CVE-1,tls,info"},
		{"another tool", findings.Filter{Tools: []string{"trivy-sca"}}, "", ""},
		{"second CWE", findings.Filter{CWEs: []int32{297}}, "tls", ""},
		{"CWE of another CVE", findings.Filter{CWEs: []int32{1333}}, "CVE-1", ""},
		{"CWE of another project", findings.Filter{CWEs: []int32{666}}, "", ""},
		{"OWASP", findings.Filter{OWASP: []string{"A05:2025"}, Severities: []findings.Severity{"critical"}}, "sqli", ""},
		{"another OWASP", findings.Filter{OWASP: []string{"A01:2025"}}, "", ""},
		{"new", findings.Filter{New: true}, "CVE-1,info", ""},
		{"new in an older scan", findings.Filter{New: true, ScanID: &f.scan}, "", ""},
		{"title", findings.Filter{Query: " tITLE sq "}, "sqli", ""},
		{"path", findings.Filter{Query: "A.py", Statuses: findings.Statuses}, "tls,cookie", ""},
		{"package", findings.Filter{Query: "LODASH"}, "CVE-1", ""},
		{"CVE that is not the lead", findings.Filter{Query: "cve-2"}, "CVE-1", ""},
		{"percent", findings.Filter{Query: "0%"}, "info", ""},
		{"percent is literal", findings.Filter{Query: "1%done"}, "", ""},
		{"underscore is literal", findings.Filter{Query: "a_py"}, "", ""},
		{"backslash", findings.Filter{Query: `done\x`}, "info", ""},
		{"quote", findings.Filter{Query: `' OR 1=1 --`}, "", ""},
		{"not the snippet", findings.Filter{Query: "<b>"}, "", ""},
		{"not the description", findings.Filter{Query: "Desc"}, "", ""},
		{"blank", findings.Filter{Query: "  ", Severities: []findings.Severity{"critical"}}, "sqli", ""},
		{"severities", findings.Filter{Severities: []findings.Severity{"critical", "medium"}}, "sqli,CVE-1", "sqli,tls"},
		{"every severity", findings.Filter{Severities: []findings.Severity{"critical", "high", "medium", "low", "none"}}, "sqli,tls,CVE-1,info", "sqli,CVE-1,tls,info"},
		{"severities in a range", findings.Filter{Severities: []findings.Severity{"critical", "high", "none"}, CVSS: &findings.Range{Min: 0.1, Max: 8.9}}, "tls", "CVE-1"},
		{"statuses", findings.Filter{Statuses: []string{"open", "fixed"}, Query: "a.py"}, "tls,cookie", ""},
		{"categories", findings.Filter{Categories: []string{"sca", "secrets"}}, "CVE-1", ""},
		{"categories and severity", findings.Filter{Categories: []string{"sast", "sca"}, Severities: []findings.Severity{"critical"}}, "sqli", ""},
		{"tools", findings.Filter{Tools: []string{"trivy-sca", "opengrep"}}, "sqli,tls,CVE-1,info", "sqli,CVE-1,tls,info"},
		{"CWEs", findings.Filter{CWEs: []int32{200, 297, 666}}, "tls,info", ""},
		{"CWEs of one vulnerability", findings.Filter{CWEs: []int32{1321, 1333}}, "CVE-1", ""},
		{"OWASP categories", findings.Filter{OWASP: []string{"A01:2025", "A05:2025"}, Severities: []findings.Severity{"critical"}}, "sqli", ""},
		{"empty lists", findings.Filter{
			Severities: []findings.Severity{}, Statuses: []string{}, Categories: []string{}, Tools: []string{}, CWEs: []int32{}, OWASP: []string{},
		}, "sqli,tls,CVE-1,info", "sqli,CVE-1,tls,info"},
		{"several", findings.Filter{Query: "py", Severities: []findings.Severity{"high"}, CWEs: []int32{295}, ScanID: &second}, "tls", "-"},
	}
	check := func(version string, want func(i int) string) {
		for i, c := range cases {
			if want(i) == "-" {
				continue
			}
			c.f.Limit = 100
			page, err := f.svc.List(f.ctx, f.viewer, f.project, c.f)
			if err != nil {
				t.Fatalf("%s %s: %v", version, c.name, err)
			}
			if got := rules(page.Vulnerabilities); got != want(i) || page.Total != int64(len(page.Vulnerabilities)) {
				t.Errorf("%s %s: %q of %d, want %q", version, c.name, got, page.Total, want(i))
			}
			// The counts follow every filter but the severity.
			c.f.Severities = nil
			all, err := f.svc.List(f.ctx, f.viewer, f.project, c.f)
			if err != nil {
				t.Fatal(err)
			}
			counted := map[findings.Severity]int64{"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
			for _, v := range all.Vulnerabilities {
				counted[v.Lead.Severity]++
			}
			if !maps.Equal(page.Severities, counted) {
				t.Errorf("%s %s: counts %v, want %v", version, c.name, page.Severities, counted)
			}
			// tls and sqli are now of the second scan; the fixed ones keep theirs.
			if !slices.Equal(page.CWEs, []int32{89, 200, 295, 297, 1321, 1333}) {
				t.Errorf("%s %s: CWEs %v", version, c.name, page.CWEs)
			}
		}
	}
	check("4.0", func(i int) string { return cases[i].v40 })
	f.displayCVSS31()
	check("3.1", func(i int) string {
		if cases[i].v31 != "" {
			return cases[i].v31
		}
		return cases[i].v40
	})
}

func TestFiltersPageAndInvalidText(t *testing.T) {
	f := newFixture(t)
	page, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{Query: "title", Limit: 1, Offset: 9})
	if err != nil || len(page.Vulnerabilities) != 0 || page.Total != 4 || page.Severities["critical"] != 1 {
		t.Fatalf("past the last page: %+v, %v", page, err)
	}
	for _, q := range []string{"a\x00b", "\xff"} {
		if _, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{Query: q, Limit: 1}); !errors.Is(err, findings.ErrInvalidQuery) {
			t.Errorf("%q: %v", q, err)
		}
	}
	// In the first scan nothing is new.
	page, err = f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{New: true, Limit: 10})
	if err != nil || page.Total != 0 {
		t.Fatalf("new in the first scan: %+v, %v", page, err)
	}
}

func TestSeverityScoresAgreeWithRating(t *testing.T) {
	f := newFixture(t)
	for i := range 101 {
		score := float64(i) / 10
		if _, err := f.pool.Exec(f.ctx, `UPDATE vulnerabilities SET cvss40_score = $1 WHERE id = $2`, score, f.ids["sqli"]); err != nil {
			t.Fatal(err)
		}
		want := findings.Rating(score)
		page, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{Query: "sqli", Severities: []findings.Severity{want}, Limit: 1})
		if err != nil || page.Total != 1 || page.Severities[want] != 1 {
			t.Fatalf("%.1f is %s: %+v, %v", score, want, page, err)
		}
	}
}

func TestRating(t *testing.T) {
	cases := map[float64]findings.Severity{0: "none", 0.1: "low", 3.9: "low", 4.0: "medium", 6.9: "medium", 7.0: "high", 8.9: "high", 9.0: "critical", 10: "critical"}
	for score, want := range cases {
		if got := findings.Rating(score); got != want {
			t.Errorf("%.1f: %s, want %s", score, got, want)
		}
	}
}

func TestCodeAroundNeedsAFinishedScan(t *testing.T) {
	f := newFixture(t)
	if c := f.get("tls").Lead.Context; c == nil || !slices.Equal(c.Before, []string{"before"}) || c.After == nil || len(c.After) != 0 || len(c.Hidden) != 0 {
		t.Fatalf("got %+v", c)
	}
	if w := f.get("tls").Flow; w == nil || len(w.Steps) != 2 || w.Steps[0] != (findings.FlowStep{Kind: "source", File: "in.js", Line: 3, Code: "req.query.q"}) ||
		w.Steps[1].Kind != "sink" || !slices.Equal(w.Params, []findings.FlowParam{{Name: "q", Place: "query"}}) {
		t.Fatalf("path of the value: %+v", w)
	}
	if w := f.get("sqli").Flow; w != nil {
		t.Fatalf("path of another finding: %+v", w)
	}
	if c := f.get("sqli").Lead.Context; c != nil {
		t.Fatalf("not known, got %+v", c)
	}
	// Another tool may still find a secret in those lines.
	if _, err := f.pool.Exec(f.ctx, `UPDATE scans SET status = 'running', finished_at = NULL WHERE project_id = $1`, f.project); err != nil {
		t.Fatal(err)
	}
	if c := f.get("tls").Lead.Context; c != nil {
		t.Fatalf("shown while the scan runs: %+v", c)
	}
	if w := f.get("tls").Flow; w != nil {
		t.Fatalf("shown while the scan runs: %+v", w)
	}
}
