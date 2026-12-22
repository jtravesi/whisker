package findings_test

import (
	"context"
	"errors"
	"net/netip"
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
	ids      map[string]uuid.UUID // finding IDs by rule ID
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
		row{"sqli", 9.8, 9.3, "b.py", 1},
		row{"cookie", 3.1, 2.3, "a.py", 1},
		row{"tls", 6.8, 7.6, "a.py", 2},
		row{"hash", 5.9, 8.2, "c.py", 3},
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
}

// scanWith launches a scan on a new upload of the project and stores the
// given findings for its Opengrep job.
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
	s, err := svc.Launch(f.ctx, by, project, scans.Launch{Mode: scans.ModeSAST, UploadID: upload, Tools: []string{"opengrep"}}, testMeta)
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
	}
	fingerprints := vulns.Fingerprints("", items)
	params := make([]sqlc.InsertFindingsParams, len(rows))
	for i, r := range rows {
		params[i] = sqlc.InsertFindingsParams{
			ProjectID: project, ScanID: s.ID, ScanJobID: jobs[0].ID, Tool: "opengrep", ToolVersion: "2.2.0",
			RuleID: r.rule, Title: "Title " + r.rule, Description: "Desc", Cwe: []int32{89}, Owasp: new("A05:2025"),
			Confidence: "medium", Cvss31Vector: "CVSS:3.1/AV:N", Cvss31Score: r.score31, Cvss40Vector: "CVSS:4.0/AV:N", Cvss40Score: r.score40,
			FilePath: r.file, Category: "sast", StartLine: new(r.line), StartCol: new(int32(1)), EndLine: new(r.line), EndCol: new(int32(2)), Snippet: new("<b>x</b>"), Fingerprint: fingerprints[i], CreatedAt: now,
		}
	}
	if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		if _, err := q.InsertFindings(f.ctx, params); err != nil {
			return err
		}
		_, err := vulns.Group(f.ctx, q, vulns.Job{ID: jobs[0].ID, ScanID: s.ID, ProjectID: project, Tool: "opengrep"}, now)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	list, err := f.q.ListScanFindings(f.ctx, sqlc.ListScanFindingsParams{ProjectID: project, ScanID: s.ID, Lim: 100})
	if err != nil {
		f.t.Fatal(err)
	}
	for _, l := range list {
		f.ids[l.RuleID] = l.ID
	}
	return s.ID
}

func rules(fs []findings.Finding) string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.RuleID
	}
	return strings.Join(out, ",")
}

func TestListOrderFollowsTheProjectsCVSSVersion(t *testing.T) {
	f := newFixture(t)
	// Default: CVSS 4.0.
	list, total, err := f.svc.ListForScan(f.ctx, f.viewer, f.project, f.scan, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 || rules(list) != "sqli,hash,tls,cookie" {
		t.Fatalf("4.0 order: %s (%d)", rules(list), total)
	}
	want := map[string]findings.Severity{"sqli": "critical", "hash": "high", "tls": "high", "cookie": "low"}
	for _, x := range list {
		if x.Severity != want[x.RuleID] {
			t.Errorf("4.0 severity of %s: %s", x.RuleID, x.Severity)
		}
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE projects SET cvss_version = '3.1' WHERE id = $1`, f.project); err != nil {
		t.Fatal(err)
	}
	list, _, err = f.svc.ListForScan(f.ctx, f.viewer, f.project, f.scan, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rules(list) != "sqli,tls,hash,cookie" {
		t.Fatalf("3.1 order: %s", rules(list))
	}
	want = map[string]findings.Severity{"sqli": "critical", "tls": "medium", "hash": "medium", "cookie": "low"}
	for _, x := range list {
		if x.Severity != want[x.RuleID] {
			t.Errorf("3.1 severity of %s: %s", x.RuleID, x.Severity)
		}
	}
	got := list[0]
	if got.OWASP == nil || got.OWASP.Name != "Injection" || got.CWE[0] != 89 || *got.Snippet != "<b>x</b>" || got.Category != "sast" ||
		got.CVSS31.Estimated || got.Dependency != nil || got.SecretType != nil || got.CVSS31.Score != 9.8 {
		t.Fatalf("finding: %+v", got)
	}
}

func TestListPages(t *testing.T) {
	f := newFixture(t)
	page, total, err := f.svc.ListForScan(f.ctx, f.viewer, f.project, f.scan, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 || rules(page) != "tls,cookie" {
		t.Fatalf("page: %s (%d)", rules(page), total)
	}
}

func TestRolesAndIDOR(t *testing.T) {
	f := newFixture(t)
	otherScan := f.scanWith(f.other, f.outsider, row{"foreign", 9.0, 9.0, "x.py", 1})
	for _, p := range []auth.Principal{f.viewer, f.analyst, f.manager, f.admin} {
		if _, _, err := f.svc.ListForScan(f.ctx, p, f.project, f.scan, 10, 0); err != nil {
			t.Errorf("%s list: %v", p.Username, err)
		}
		if _, err := f.svc.Get(f.ctx, p, f.project, f.ids["sqli"]); err != nil {
			t.Errorf("%s get: %v", p.Username, err)
		}
	}
	// A non-member does not see the project.
	if _, _, err := f.svc.ListForScan(f.ctx, f.outsider, f.project, f.scan, 10, 0); !errors.Is(err, projects.ErrNotFound) {
		t.Errorf("outsider list: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.outsider, f.project, f.ids["sqli"]); !errors.Is(err, projects.ErrNotFound) {
		t.Errorf("outsider get: %v", err)
	}
	// Another project's scan and finding, through a project the caller can read.
	if _, _, err := f.svc.ListForScan(f.ctx, f.viewer, f.project, otherScan, 10, 0); !errors.Is(err, findings.ErrScanNotFound) {
		t.Errorf("foreign scan: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.viewer, f.project, f.ids["foreign"]); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("foreign finding: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.viewer, f.project, uuid.New()); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("unknown finding: %v", err)
	}
	if _, _, err := f.svc.ListForScan(f.ctx, f.viewer, f.project, uuid.New(), 10, 0); !errors.Is(err, findings.ErrScanNotFound) {
		t.Errorf("unknown scan: %v", err)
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
