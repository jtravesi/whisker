package findings_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/vulns"
)

// testUser is one of a target.
type testUser struct {
	id   uuid.UUID
	name string
}

// scanTarget stores a finished scan of a target that found the rules given,
// each one in a page with its name.
func (f *fixture) scanTarget(target uuid.UUID, rules ...string) uuid.UUID {
	f.t.Helper()
	return f.scanTargetAs(target, nil, rules...)
}

// scanTargetAs is scanTarget signed in as a test user.
func (f *fixture) scanTargetAs(target uuid.UUID, as *testUser, rules ...string) uuid.UUID {
	f.t.Helper()
	now, id := time.Now(), uuid.New()
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		number, err := q.NextScanNumber(f.ctx, f.project)
		if err != nil {
			return err
		}
		scan := sqlc.CreateScanParams{
			ID: id, ProjectID: f.project, Number: number, Mode: "black_box", TargetID: &target, Target: []byte(`{}`), Intensity: new("full"),
			Tools: []string{"zap"}, LaunchedBy: f.analyst.UserID, Now: now,
		}
		signedInAs := vulns.Target{ID: target}
		if as != nil {
			scan.Mode, scan.TestUserID, scan.TestUserName, scan.TestUserMethod = "gray_box", &as.id, &as.name, new("token")
			signedInAs.TestUser = &as.id
		}
		if _, err := q.CreateScan(f.ctx, scan); err != nil {
			return err
		}
		if err := q.CreateScanJob(f.ctx, sqlc.CreateScanJobParams{ScanID: id, Tool: "zap", Now: now}); err != nil {
			return err
		}
		jobs, err := q.ListScanJobs(f.ctx, []uuid.UUID{id})
		if err != nil {
			return err
		}
		for _, rule := range rules {
			url := "https://shop.example.com/" + rule
			finding := uuid.New()
			if _, err := q.InsertFindings(f.ctx, []sqlc.InsertFindingsParams{{
				ID: finding, ProjectID: f.project, ScanID: id, ScanJobID: jobs[0].ID, Tool: "zap", ToolVersion: "2.17.1", RuleID: rule,
				Title: "Title " + rule, Description: "Desc", Cwe: []int32{79}, Owasp: new("A05:2025"), Confidence: "high", Category: "dast",
				Cvss31Vector: "CVSS:3.1/AV:N", Cvss31Score: 6.1, Cvss40Vector: "CVSS:4.0/AV:N", Cvss40Score: 5.1,
				HttpMethod: new("GET"), Url: &url, Param: new("q"), CreatedAt: now,
				Fingerprint: vulns.Fingerprints("", []vulns.Item{{Category: "dast", RuleID: rule, Target: target.String(), Host: "shop.example.com:443"}})[0],
			}}); err != nil {
				return err
			}
			if _, err := q.InsertFindingEvidence(f.ctx, []sqlc.InsertFindingEvidenceParams{{
				FindingID: finding, Evidence: "<b>", Request: "GET /", Response: "HTTP/1.1 200", ResponseCut: true, ResponseBinaryType: "image/png", ResponseBinarySize: 9,
				Urls: []string{url}, UrlsTotal: 3, SessionLost: true,
			}}); err != nil {
				return err
			}
		}
		if _, err := vulns.Group(f.ctx, q, vulns.Job{ID: jobs[0].ID, ScanID: id, ProjectID: f.project, Tool: "zap", Target: &signedInAs}, now); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `UPDATE scan_jobs SET status = 'done', finished_at = $2 WHERE scan_id = $1`, id, now); err != nil {
			return err
		}
		_, err = tx.Exec(f.ctx, `UPDATE scans SET status = 'done', finished_at = $2 WHERE id = $1`, id, now)
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func TestFindingsOfTargets(t *testing.T) {
	f := newFixture(t)
	a, b := uuid.New(), uuid.New()
	// What is new is about each target, and about the code.
	news := func() string {
		t.Helper()
		var out []string
		for _, v := range f.all(f.viewer, &f.project, findings.Filter{New: true}).Vulnerabilities {
			if !v.New {
				t.Errorf("%s is not new", v.Lead.RuleID)
			}
			out = append(out, fmt.Sprintf("%s@%d", v.Lead.RuleID, v.First.Number))
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	step := func(name, want string) {
		t.Helper()
		if got := news(); got != want {
			t.Errorf("%s: new %q, want %q", name, got, want)
		}
	}
	f.scanTarget(a, "1")
	step("the first of a target", "")
	f.scanTarget(a, "1", "2")
	step("the second", "2@3")
	f.scanTarget(b, "1", "2", "3")
	step("another target", "2@3")
	f.scanWith(f.project, f.analyst, row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1}, row{rule: "xxe", score31: 9.8, score40: 9.3, file: "b.py", line: 9})
	step("code", "2@3 xxe@5")
	f.scanTarget(a, "1", "2")
	step("nothing new", "xxe@5")

	list := f.all(f.viewer, &f.project, findings.Filter{Query: "SHOP.example.com/2", Categories: []string{"dast"}, Tools: []string{"zap"}})
	if list.Total != 2 {
		t.Fatalf("%d found by URL", list.Total)
	}
	lead := list.Vulnerabilities[0].Lead
	if lead.File != "" || lead.HTTP == nil || lead.HTTP.Method != "GET" || lead.HTTP.URL != "https://shop.example.com/2" || *lead.HTTP.Param != "q" || lead.StartLine != nil {
		t.Errorf("location = %+v", lead)
	}
	d, err := f.svc.Get(f.ctx, f.viewer, f.project, list.Vulnerabilities[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	e := d.Evidence
	if e == nil || e.Text != "<b>" || e.Request.Text != "GET /" || e.Response != (findings.Message{Text: "HTTP/1.1 200", Cut: true, BinaryType: "image/png", BinarySize: 9}) ||
		!slices.Equal(e.URLs, []string{"https://shop.example.com/2"}) || e.URLTotal != 3 || !e.SessionLost {
		t.Errorf("evidence = %+v", e)
	}
	if d, err = f.svc.Get(f.ctx, f.viewer, f.project, f.ids["xxe"]); err != nil || d.Evidence != nil || d.Lead.HTTP != nil {
		t.Errorf("code: %+v, %v", d.Evidence, err)
	}
	f.agree(f.viewer, &f.project)
	f.agree(f.admin, nil)
}

func (f *fixture) target(name string) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	f.exec(`INSERT INTO targets (id, project_id, name, start_url, allowed_paths, excluded_paths, max_requests_per_second, accept_invalid_certificates, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, 'https://shop.example.com/', '{}', '{}', 10, false, $4, now(), now())`, id, f.project, name, f.manager.UserID)
	return id
}

// addTestUser adds one in the first free slot.
func (f *fixture) addTestUser(target uuid.UUID, name string) *testUser {
	f.t.Helper()
	u := &testUser{uuid.New(), name}
	if err := f.q.CreateTestUser(f.ctx, sqlc.CreateTestUserParams{
		ID: u.id, TargetID: target, Name: name, Method: "token", Settings: []byte("{}"), CreatedBy: f.manager.UserID, Now: time.Now(),
	}); err != nil {
		f.t.Fatal(err)
	}
	return u
}

// foundBy lists who found each vulnerability, starting with nobody if it was
// found without signing in, and which are new.
func foundBy(vs []findings.Vulnerability) string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Lead.RuleID + "=|" + strings.Join(v.FoundAs, "+")
		if v.New {
			out[i] += " new"
		}
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func TestWhoFoundTheVulnerabilities(t *testing.T) {
	f := newFixture(t)
	shop, api := f.target("shop"), f.target("api")
	customer, admin, other := f.addTestUser(shop, "Customer"), f.addTestUser(shop, "Admin"), f.addTestUser(api, "Customer")
	check := func(step string, filter findings.Filter, want string) {
		t.Helper()
		filter.Categories = []string{"dast"}
		page := f.all(f.viewer, &f.project, filter)
		if got := foundBy(page.Vulnerabilities); got != want {
			t.Errorf("%s:\n got %s\nwant %s", step, got, want)
		}
	}
	none := findings.Filter{}
	f.scanTarget(shop, "1", "2")
	f.scanTargetAs(shop, customer, "2", "3")
	check("the first scan of each access has nothing new", none, "1=|, 2=|+Customer, 3=|Customer")
	f.scanTarget(shop, "1", "2")
	f.scanTargetAs(shop, customer, "1", "2", "3", "4")
	check("new for a test user, although a visitor knew one", none, "1=|+Customer new, 2=|+Customer, 3=|Customer, 4=|Customer new")
	found := f.scanTarget(shop, "3")
	check("new for a visitor, although a test user knew it", none, "1=|+Customer new, 2=|+Customer, 3=|+Customer new, 4=|Customer new")
	f.scanTargetAs(shop, admin, "4")
	f.scanTargetAs(api, other, "5")
	const all = "1=|+Customer new, 2=|+Customer, 3=|+Customer new, 4=|Admin+Customer new, 5=|Customer"
	check("everyone", none, all)
	check("only new", findings.Filter{New: true}, "1=|+Customer new, 3=|+Customer new, 4=|Admin+Customer new")

	for name, c := range map[string]struct {
		filter findings.Filter
		want   string
	}{
		"black box":          {findings.Filter{Modes: []string{"black_box"}}, "1=|+Customer new, 2=|+Customer, 3=|+Customer new"},
		"gray box":           {findings.Filter{Modes: []string{"gray_box"}}, all},
		"code":               {findings.Filter{Modes: []string{"sast"}}, ""},
		"nobody":             {findings.Filter{FoundAs: []string{findings.NotSignedIn}}, "1=|+Customer new, 2=|+Customer, 3=|+Customer new"},
		"Admin":              {findings.Filter{FoundAs: []string{"Admin"}}, "4=|Admin+Customer new"},
		"in any target":      {findings.Filter{FoundAs: []string{"Customer"}}, all},
		"any of them":        {findings.Filter{FoundAs: []string{"Admin", findings.NotSignedIn}, New: true}, "1=|+Customer new, 3=|+Customer new, 4=|Admin+Customer new"},
		"both":               {findings.Filter{Modes: []string{"black_box"}, FoundAs: []string{"Admin"}}, ""},
		"no such user":       {findings.Filter{FoundAs: []string{"customer"}}, ""},
		"in one of the scan": {findings.Filter{ScanID: &found, Modes: []string{"black_box"}}, "3=|+Customer new"},
	} {
		check(name, c.filter, c.want)
	}
	if n := f.all(f.viewer, &f.project, findings.Filter{Modes: []string{"sast"}}).Total; n != 4 {
		t.Errorf("%d of code", n)
	}
	f.agree(f.viewer, &f.project)
	f.agree(f.admin, nil)

	// What to offer is that of the project.
	page := f.all(f.viewer, &f.project, findings.Filter{Query: "nothing"})
	if !slices.Equal(page.FoundAs, []string{"", "Admin", "Customer"}) {
		t.Errorf("offered: %q", page.FoundAs)
	}
	if page := f.all(f.admin, &f.other, none); len(page.FoundAs) != 0 {
		t.Errorf("offered in another project: %q", page.FoundAs)
	}
	if page := f.all(f.admin, nil, none); len(page.FoundAs) != 0 {
		t.Errorf("offered for every project: %q", page.FoundAs)
	}

	third := f.all(f.viewer, &f.project, findings.Filter{Query: "Title 3"}).Vulnerabilities[0].ID
	detail := func() string {
		t.Helper()
		d, err := f.svc.Get(f.ctx, f.viewer, f.project, third)
		if err != nil {
			t.Fatal(err)
		}
		out := fmt.Sprintf("|%s, evidence %q", strings.Join(d.FoundAs, "+"), d.Evidence.FoundAs)
		for _, o := range d.Occurrences {
			out += fmt.Sprintf(", #%d %q", o.Scan.Number, o.FoundAs)
			if o.New {
				out += " new"
			}
		}
		return out
	}
	if got, want := detail(), `|+Customer, evidence "", #6 "" new, #5 "Customer", #3 "Customer"`; got != want {
		t.Errorf("detail:\n got %s\nwant %s", got, want)
	}

	// The name is the one it has now.
	rename := func(name string) {
		t.Helper()
		f.exec(`UPDATE target_test_users SET name = $2 WHERE id = $1`, customer.id, name)
		customer.name = name
	}
	rename("Buyer")
	check("renamed", findings.Filter{FoundAs: []string{"Buyer"}}, "1=|+Buyer new, 2=|+Buyer, 3=|+Buyer new, 4=|Admin+Buyer new")
	check("the other keeps its name", findings.Filter{FoundAs: []string{"Customer"}}, "5=|Customer")
	if got, want := detail(), `|+Buyer, evidence "", #6 "" new, #5 "Buyer", #3 "Buyer"`; got != want {
		t.Errorf("detail of a renamed one:\n got %s\nwant %s", got, want)
	}
	// Once deleted, the one of its last scan, whatever that scan found. What it
	// found is no longer new, because no other scan of it will come.
	f.scanTargetAs(shop, customer, "4")
	rename("Never used")
	f.exec(`DELETE FROM target_test_users WHERE id = $1`, customer.id)
	check("deleted", none, "1=|+Buyer, 2=|+Buyer, 3=|+Buyer new, 4=|Admin+Buyer, 5=|Customer")
	check("by the name of a deleted one", findings.Filter{FoundAs: []string{"Buyer"}}, "1=|+Buyer, 2=|+Buyer, 3=|+Buyer new, 4=|Admin+Buyer")
	// Another one with that name.
	again := f.addTestUser(shop, "Buyer")
	f.scanTargetAs(shop, again, "4")
	check("added again", none, "1=|+Buyer, 2=|+Buyer, 3=|+Buyer new, 4=|Admin+Buyer, 5=|Customer")
	f.scanTargetAs(shop, again, "3", "4")
	if got, want := detail(), `|+Buyer, evidence "Buyer", #11 "Buyer" new, #6 "" new, #5 "Buyer", #3 "Buyer"`; got != want {
		t.Errorf("new twice:\n got %s\nwant %s", got, want)
	}
	f.agree(f.viewer, &f.project)
}
