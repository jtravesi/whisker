package scans

import (
	"context"
	"encoding/json"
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
	"github.com/jtravesi/whisker/backend/internal/projects"
)

var testMeta = func() auth.RequestMeta {
	ip := netip.MustParseAddr("192.0.2.10")
	return auth.RequestMeta{RequestID: "req-1", ClientIP: &ip}
}()

var testTools = []string{"opengrep", "trivy-sca"}

// fixture is one project with a member of each role, an outsider who
// manages another project, and an admin who is a member of neither.
type fixture struct {
	t        *testing.T
	ctx      context.Context
	pool     *pgxpool.Pool
	q        *sqlc.Queries
	svc      *Service
	projects *projects.Service
	clock    time.Time
	manager  auth.Principal
	analyst  auth.Principal
	viewer   auth.Principal
	outsider auth.Principal
	admin    auth.Principal
	project  uuid.UUID
	other    uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	f := &fixture{
		t: t, ctx: context.Background(), pool: pool, q: sqlc.New(pool), projects: projects.NewService(pool),
		clock: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
	}
	f.svc = NewService(pool, Config{Available: testTools})
	f.svc.now = func() time.Time { return f.clock }
	f.manager = f.user("manager", auth.RoleUser)
	f.analyst = f.user("analyst", auth.RoleUser)
	f.viewer = f.user("viewer", auth.RoleUser)
	f.outsider = f.user("outsider", auth.RoleUser)
	f.admin = f.user("admin", auth.RoleAdmin)
	f.project = f.newProject("webshop", f.manager, f.analyst, f.viewer)
	f.other = f.newProject("other", f.outsider)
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

// newProject creates a project managed by manager, with the analyst and
// viewer given (if any) as members.
func (f *fixture) newProject(name string, manager auth.Principal, members ...auth.Principal) uuid.UUID {
	f.t.Helper()
	v, err := f.projects.Create(f.ctx, manager, projects.Settings{Name: &name}, nil, testMeta)
	if err != nil {
		f.t.Fatal(err)
	}
	roles := []projects.Role{projects.RoleAnalyst, projects.RoleViewer}
	for i, m := range members {
		if _, err := f.projects.AddMember(f.ctx, manager, v.ID, m.UserID, roles[i], testMeta); err != nil {
			f.t.Fatal(err)
		}
	}
	return v.ID
}

// upload inserts an upload of the project in the given state: uploaded,
// extracting, ready, rejected or deleted.
func (f *fixture) upload(project uuid.UUID, state string) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	by := f.analyst.UserID
	if project == f.other {
		by = f.outsider.UserID
	}
	_, err := f.q.CreateCodeUpload(f.ctx, sqlc.CreateCodeUploadParams{
		ID: id, ProjectID: project, FileName: "app.zip", SizeBytes: 10,
		Sha256: strings.Repeat("a", 64), Format: "zip", UploadedBy: by, Now: f.clock,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.setUpload(id, state)
	return id
}

func (f *fixture) setUpload(id uuid.UUID, state string) {
	f.t.Helper()
	var sql string
	switch state {
	case "uploaded":
		return
	case "extracting":
		sql = `UPDATE code_uploads SET status = 'extracting', extract_started_at = $1 WHERE id = $2`
	case "ready":
		sql = `UPDATE code_uploads SET status = 'ready', extract_started_at = NULL, extracted_at = $1, extracted_files = 1,
			extracted_bytes = 1, skipped_symlinks = 0, skipped_hardlinks = 0, skipped_special = 0 WHERE id = $2`
	case "rejected":
		sql = `UPDATE code_uploads SET status = 'rejected', extract_started_at = NULL, reject_reason = 'unsafe_paths',
			files_deleted_at = $1 WHERE id = $2`
	case "deleted":
		sql = `UPDATE code_uploads SET files_deleted_at = $1 WHERE id = $2`
	default:
		f.t.Fatalf("unknown upload state %q", state)
	}
	if _, err := f.pool.Exec(f.ctx, sql, f.clock, id); err != nil {
		f.t.Fatal(err)
	}
}

// launch launches a scan as the analyst with the given tools.
func (f *fixture) launch(upload uuid.UUID, tools ...string) Scan {
	f.t.Helper()
	s, err := f.svc.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeSAST, UploadID: &upload, Tools: tools}, testMeta)
	if err != nil {
		f.t.Fatalf("launch: %v", err)
	}
	return s
}

func (f *fixture) get(id uuid.UUID) Scan {
	f.t.Helper()
	s, err := f.svc.Get(f.ctx, f.viewer, f.project, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// jobRow returns the raw row of the scan's job for the tool.
func (f *fixture) jobRow(scan uuid.UUID, tool string) sqlc.ScanJob {
	f.t.Helper()
	rows, err := f.q.ListScanJobs(f.ctx, []uuid.UUID{scan})
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range rows {
		if r.Tool == tool {
			return r
		}
	}
	f.t.Fatalf("no %s job", tool)
	return sqlc.ScanJob{}
}

// audit returns the scan events of the project, oldest first.
func (f *fixture) audit(project uuid.UUID) []sqlc.AuditLog {
	f.t.Helper()
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []sqlc.AuditLog
	for _, e := range all {
		if e.ProjectID != nil && *e.ProjectID == project && strings.HasPrefix(e.Action, "scan_") {
			out = append(out, e)
		}
	}
	return out
}

func details(t *testing.T, e sqlc.AuditLog) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(e.Details, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func sqlGetUploadScanState(project, upload uuid.UUID) sqlc.GetUploadScanStateParams {
	return sqlc.GetUploadScanStateParams{ProjectID: project, ID: upload}
}

// countFindings counts the findings stored for a scan.
func (f *fixture) countFindings(scan uuid.UUID) int {
	f.t.Helper()
	return len(f.findings(scan))
}

// findings returns the findings stored for a scan, by file.
func (f *fixture) findings(scan uuid.UUID) []sqlc.Finding {
	f.t.Helper()
	rows, err := f.pool.Query(f.ctx, `SELECT * FROM findings WHERE scan_id = $1 ORDER BY file_path, id`, scan)
	if err != nil {
		f.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[sqlc.Finding])
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}
