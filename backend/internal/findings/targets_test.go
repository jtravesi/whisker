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

// scanTarget stores a finished scan of a target that found the rules given,
// each one in a page with its name.
func (f *fixture) scanTarget(target uuid.UUID, rules ...string) uuid.UUID {
	f.t.Helper()
	now, id := time.Now(), uuid.New()
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		number, err := q.NextScanNumber(f.ctx, f.project)
		if err != nil {
			return err
		}
		if _, err := q.CreateScan(f.ctx, sqlc.CreateScanParams{
			ID: id, ProjectID: f.project, Number: number, Mode: "black_box", TargetID: &target, Target: []byte(`{}`), Intensity: new("full"),
			Tools: []string{"zap"}, LaunchedBy: f.analyst.UserID, Now: now,
		}); err != nil {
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
				Urls: []string{url}, UrlsTotal: 3,
			}}); err != nil {
				return err
			}
		}
		if _, err := vulns.Group(f.ctx, q, vulns.Job{ID: jobs[0].ID, ScanID: id, ProjectID: f.project, Tool: "zap", Target: &vulns.Target{ID: target}}, now); err != nil {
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
		!slices.Equal(e.URLs, []string{"https://shop.example.com/2"}) || e.URLTotal != 3 {
		t.Errorf("evidence = %+v", e)
	}
	if d, err = f.svc.Get(f.ctx, f.viewer, f.project, f.ids["xxe"]); err != nil || d.Evidence != nil || d.Lead.HTTP != nil {
		t.Errorf("code: %+v, %v", d.Evidence, err)
	}
	f.agree(f.viewer, &f.project)
	f.agree(f.admin, nil)
}
