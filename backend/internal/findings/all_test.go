package findings_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

func (f *fixture) all(p auth.Principal, project *uuid.UUID, filter findings.Filter) findings.Page {
	f.t.Helper()
	filter.Limit = 100
	page, err := f.svc.ListAll(f.ctx, p, project, filter)
	if err != nil {
		f.t.Fatal(err)
	}
	return page
}

// placed is "project/rule[ new]" of each vulnerability.
func placed(page findings.Page) string {
	out := make([]string, len(page.Vulnerabilities))
	for i, v := range page.Vulnerabilities {
		out[i] = v.Project.Name + "/" + v.Lead.RuleID
		if v.New {
			out[i] += " new"
		}
	}
	return strings.Join(out, ",")
}

func (f *fixture) archive(project uuid.UUID) {
	f.t.Helper()
	if _, err := f.pool.Exec(f.ctx, `UPDATE projects SET archived_at = now() WHERE id = $1`, project); err != nil {
		f.t.Fatal(err)
	}
}

func TestListAllShowsOnlyVisibleProjects(t *testing.T) {
	f := newFixture(t)
	otherScan := f.scanWith(f.other, f.outsider,
		row{rule: "foreign", score31: 9.0, score40: 9.1, file: "x.py", line: 1, cwe: []int32{666}},
		row{rule: "foreign-low", score31: 1.0, score40: 1.0, file: "x.py", line: 2, cwe: []int32{667}},
	)
	const own = "webshop/sqli,webshop/hash,webshop/tls,webshop/cookie"
	cases := []struct {
		p        auth.Principal
		want     string
		projects int64
		critical int64
		cwes     []int32
	}{
		{f.viewer, own, 1, 1, []int32{89}},
		{f.analyst, own, 1, 1, []int32{89}},
		{f.manager, own, 1, 1, []int32{89}},
		{f.outsider, "other/foreign,other/foreign-low", 1, 1, []int32{666, 667}},
		{f.admin, "webshop/sqli,other/foreign,webshop/hash,webshop/tls,webshop/cookie,other/foreign-low", 2, 2, []int32{89, 666, 667}},
		{f.user("newcomer", auth.RoleUser), "", 0, 0, nil},
	}
	for _, c := range cases {
		page := f.all(c.p, nil, findings.Filter{})
		if got := placed(page); got != c.want || page.Total != int64(len(page.Vulnerabilities)) || page.Projects != c.projects ||
			page.Severities["critical"] != c.critical || !slices.Equal(page.CWEs, c.cwes) {
			t.Errorf("%s: %q of %d in %d, %v, CWEs %v", c.p.Username, got, page.Total, page.Projects, page.Severities, page.CWEs)
		}
	}

	// No filter reaches what the caller cannot see.
	for name, filter := range map[string]findings.Filter{
		"search": {Query: "foreign"}, "CWE": {CWEs: []int32{666}}, "all statuses": {Statuses: findings.Statuses, Query: "x.py"},
	} {
		if page := f.all(f.viewer, nil, filter); page.Total != 0 || page.Projects != 0 || len(page.CVSSVersions) != 0 || page.Severities["critical"] != 0 {
			t.Errorf("%s: %+v", name, page)
		}
	}

	// Projects and scans by ID (SEC-32).
	for name, c := range map[string]struct {
		p       auth.Principal
		project *uuid.UUID
		scan    *uuid.UUID
		want    error
	}{
		"foreign project":                {f.viewer, &f.other, nil, projects.ErrNotFound},
		"foreign project and its scan":   {f.viewer, &f.other, &otherScan, projects.ErrNotFound},
		"unknown project":                {f.viewer, new(uuid.New()), nil, projects.ErrNotFound},
		"unknown project, as admin":      {f.admin, new(uuid.New()), nil, projects.ErrNotFound},
		"foreign scan in own project":    {f.viewer, &f.project, &otherScan, findings.ErrScanNotFound},
		"scan of another, as admin":      {f.admin, &f.project, &otherScan, findings.ErrScanNotFound},
		"scan without a project":         {f.viewer, nil, &f.scan, findings.ErrScanNeedsProject},
		"foreign scan without a project": {f.viewer, nil, &otherScan, findings.ErrScanNeedsProject},
	} {
		if _, err := f.svc.ListAll(f.ctx, c.p, c.project, findings.Filter{ScanID: c.scan, Limit: 10}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Leaving a project hides it at once.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM project_members WHERE user_id = $1`, f.viewer.UserID); err != nil {
		t.Fatal(err)
	}
	if page := f.all(f.viewer, nil, findings.Filter{}); page.Total != 0 || len(page.CWEs) != 0 {
		t.Errorf("after leaving: %+v", page)
	}
}

func TestListAllLeavesArchivedProjectsOut(t *testing.T) {
	f := newFixture(t)
	f.scanWith(f.other, f.outsider, row{rule: "foreign", score31: 9.0, score40: 9.1, file: "x.py", line: 1, cwe: []int32{666}})
	f.archive(f.project)
	if page := f.all(f.admin, nil, findings.Filter{}); placed(page) != "other/foreign" || page.Projects != 1 || !slices.Equal(page.CWEs, []int32{666}) {
		t.Errorf("admin: %s, %+v", placed(page), page)
	}
	if page := f.all(f.viewer, nil, findings.Filter{}); page.Total != 0 || len(page.CWEs) != 0 {
		t.Errorf("viewer: %+v", page)
	}
	page := f.all(f.viewer, &f.project, findings.Filter{ScanID: &f.scan, Severities: []findings.Severity{findings.SeverityHigh}})
	if placed(page) != "webshop/hash,webshop/tls" || page.Projects != 1 || !slices.Equal(page.CWEs, []int32{89}) {
		t.Errorf("named: %s, %+v", placed(page), page)
	}
}

func TestListAllRatesInEachProjectsVersion(t *testing.T) {
	f := newFixture(t) // sqli 9.8/9.3, cookie 3.1/2.3, tls 6.8/7.6, hash 5.9/8.2
	f.scanWith(f.other, f.outsider,
		row{rule: "a", score31: 9.5, score40: 5.0, file: "x.py", line: 1},
		row{rule: "b", score31: 6.0, score40: 9.9, file: "x.py", line: 2},
	)
	if page := f.all(f.admin, nil, findings.Filter{}); !slices.Equal(page.CVSSVersions, []string{"4.0"}) {
		t.Errorf("versions %v", page.CVSSVersions)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE projects SET cvss_version = '3.1' WHERE id = $1`, f.other); err != nil {
		t.Fatal(err)
	}
	page := f.all(f.admin, nil, findings.Filter{})
	if got := placed(page); got != "other/a,webshop/sqli,webshop/hash,webshop/tls,other/b,webshop/cookie" || !slices.Equal(page.CVSSVersions, []string{"3.1", "4.0"}) {
		t.Errorf("order %s, versions %v", got, page.CVSSVersions)
	}
	if v := page.Vulnerabilities; v[0].Project != (findings.Project{ID: f.other, Name: "other", CVSSVersion: "3.1"}) || v[0].Lead.Severity != "critical" ||
		v[4].Lead.Severity != "medium" || v[2].Lead.Severity != "high" || v[2].Project.CVSSVersion != "4.0" {
		t.Errorf("rated %+v", v)
	}
	// The versions and projects are those of what matches, severity included.
	page = f.all(f.admin, nil, findings.Filter{Severities: []findings.Severity{findings.SeverityHigh}})
	if placed(page) != "webshop/hash,webshop/tls" || page.Projects != 1 || !slices.Equal(page.CVSSVersions, []string{"4.0"}) || page.Severities["critical"] != 2 {
		t.Errorf("high: %s, %+v", placed(page), page)
	}
	page = f.all(f.admin, nil, findings.Filter{CVSS: &findings.Range{Min: 9, Max: 10}})
	if placed(page) != "other/a,webshop/sqli" {
		t.Errorf("9.0 to 10: %s", placed(page))
	}
}

func TestListAllMarksNewPerProject(t *testing.T) {
	f := newFixture(t)
	f.scanWith(f.project, f.analyst,
		row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1},
		row{rule: "xxe", score31: 8.0, score40: 8.0, file: "d.py", line: 1},
	)
	// First scan of the other project: nothing to compare to.
	f.scanWith(f.other, f.outsider, row{rule: "foreign", score31: 9.0, score40: 9.1, file: "x.py", line: 1})
	if got := placed(f.all(f.admin, nil, findings.Filter{})); got != "webshop/sqli,other/foreign,webshop/xxe new" {
		t.Errorf("first: %s", got)
	}
	f.scanWith(f.other, f.outsider, row{rule: "later", score31: 7.0, score40: 7.0, file: "y.py", line: 1})
	page := f.all(f.admin, nil, findings.Filter{New: true})
	if got := placed(page); got != "webshop/xxe new,other/later new" || page.Projects != 2 {
		t.Errorf("new: %s in %d", got, page.Projects)
	}
	if got := placed(f.all(f.viewer, nil, findings.Filter{New: true})); got != "webshop/xxe new" {
		t.Errorf("new, viewer: %s", got)
	}
}

func TestListAllPages(t *testing.T) {
	f := newFixture(t)
	f.scanWith(f.other, f.outsider, row{rule: "foreign", score31: 9.0, score40: 9.1, file: "x.py", line: 1})
	page, err := f.svc.ListAll(f.ctx, f.admin, nil, findings.Filter{Limit: 2, Offset: 1})
	if err != nil || placed(page) != "other/foreign,webshop/hash" || page.Total != 5 || page.Projects != 2 {
		t.Fatalf("%s: %+v, %v", placed(page), page, err)
	}
}
