package uploads

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/archive"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

const (
	testLimit     = 1 << 20
	testRetention = 30 * 24 * time.Hour
)

var testMeta = func() auth.RequestMeta {
	ip := netip.MustParseAddr("192.0.2.10")
	return auth.RequestMeta{RequestID: "req-1", ClientIP: &ip}
}()

type fixture struct {
	pool     *pgxpool.Pool
	svc      *Service
	projects *projects.Service
	q        *sqlc.Queries
	dir      string
	clock    time.Time
	ctx      context.Context
	manager  auth.Principal
	analyst  auth.Principal
	viewer   auth.Principal
	outsider auth.Principal
	admin    auth.Principal
	project  uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	dir := t.TempDir()
	svc, err := NewService(pool, Config{Dir: dir, MaxArchiveBytes: testLimit, MaxConcurrent: 2, CodeRetention: testRetention})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	f := &fixture{
		pool: pool, svc: svc, projects: projects.NewService(pool), q: sqlc.New(pool), dir: dir,
		clock: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), ctx: context.Background(),
	}
	svc.now = func() time.Time { return f.clock }
	svc.freeBytes = func() (uint64, error) { return 1 << 40, nil }

	f.manager = f.user(t, "manager", auth.RoleUser)
	f.analyst = f.user(t, "analyst", auth.RoleUser)
	f.viewer = f.user(t, "viewer", auth.RoleUser)
	f.outsider = f.user(t, "outsider", auth.RoleUser)
	f.admin = f.user(t, "admin", auth.RoleAdmin)
	f.project = f.newProject(t, "webshop")
	return f
}

func (f *fixture) user(t *testing.T, name string, role auth.Role) auth.Principal {
	t.Helper()
	u, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Username: name, GlobalRole: string(role), PasswordHash: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	return auth.Principal{UserID: u.ID, Username: u.Username, Role: role}
}

// newProject creates a project managed by f.manager, with f.analyst and
// f.viewer as members.
func (f *fixture) newProject(t *testing.T, name string) uuid.UUID {
	t.Helper()
	v, err := f.projects.Create(f.ctx, f.manager, projects.Settings{Name: &name}, nil, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		p    auth.Principal
		role projects.Role
	}{{f.analyst, projects.RoleAnalyst}, {f.viewer, projects.RoleViewer}} {
		if _, err := f.projects.AddMember(f.ctx, f.manager, v.ID, m.p.UserID, m.role, testMeta); err != nil {
			t.Fatal(err)
		}
	}
	return v.ID
}

func zipBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("src/main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("package main\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (f *fixture) upload(t *testing.T, p auth.Principal, data []byte) Upload {
	t.Helper()
	u, err := f.svc.Create(f.ctx, p, f.project, "app.zip", int64(len(data)), bytes.NewReader(data), testMeta)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	return u
}

// stored lists the archive files and the temporary files on the volume.
func (f *fixture) stored(t *testing.T) (archives, temps []string) {
	t.Helper()
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != tmpDir {
			archives = append(archives, e.Name())
		}
	}
	tmps, err := os.ReadDir(filepath.Join(f.dir, tmpDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range tmps {
		temps = append(temps, e.Name())
	}
	return archives, temps
}

func (f *fixture) auditFor(t *testing.T, project uuid.UUID) []sqlc.AuditLog {
	t.Helper()
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []sqlc.AuditLog
	for _, e := range all {
		if e.ProjectID == nil || *e.ProjectID != project {
			continue
		}
		if strings.Contains(e.Action, "code") || strings.Contains(e.Action, "upload") {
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

func wantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: err = %v, want %v", what, got, want)
	}
}

func (f *fixture) count(t *testing.T) int64 {
	t.Helper()
	n, err := f.q.CountCodeUploads(f.ctx, f.project)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCreateStoresArchive(t *testing.T) {
	f := newFixture(t)
	data := zipBytes(t)
	sum := sha256.Sum256(data)
	u := f.upload(t, f.analyst, data)

	if u.Size != int64(len(data)) || u.SHA256 != hex.EncodeToString(sum[:]) || u.Format != archive.FormatZip ||
		u.Status != StatusUploaded || u.RejectReason != nil || u.FileName != "app.zip" ||
		u.UploadedBy != f.analyst.UserID || u.UploadedByUsername != "analyst" || !u.CreatedAt.Equal(f.clock) {
		t.Errorf("unexpected upload: %+v", u)
	}
	stored, err := os.ReadFile(filepath.Join(f.dir, u.ID.String()))
	if err != nil || !bytes.Equal(stored, data) {
		t.Fatalf("stored file differs (%v)", err)
	}
	info, _ := os.Stat(filepath.Join(f.dir, u.ID.String()))
	if info.Mode().Perm() != 0o600 {
		t.Errorf("stored file mode = %v, want 0600", info.Mode().Perm())
	}
	if _, temps := f.stored(t); len(temps) != 0 {
		t.Errorf("temporary files left: %v", temps)
	}

	events := f.auditFor(t, f.project)
	if len(events) != 1 || events[0].Action != "code_uploaded" || events[0].Outcome != "success" {
		t.Fatalf("audit = %+v", events)
	}
	d := details(t, events[0])
	if d["file_name"] != "app.zip" || d["sha256"] != u.SHA256 || d["size"] != float64(len(data)) ||
		d["upload_id"] != u.ID.String() || d["project_name"] != "webshop" {
		t.Errorf("audit details = %v", d)
	}

	// tar.gz is recognised from its magic bytes too, whatever the name.
	gz := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}
	tu, err := f.svc.Create(f.ctx, f.manager, f.project, "code.zip", -1, bytes.NewReader(gz), testMeta)
	if err != nil || tu.Format != archive.FormatTarGz {
		t.Errorf("tar.gz upload: %+v, %v", tu, err)
	}
}

func TestCreateRoles(t *testing.T) {
	f := newFixture(t)
	data := zipBytes(t)
	try := func(p auth.Principal) error {
		_, err := f.svc.Create(f.ctx, p, f.project, "app.zip", -1, bytes.NewReader(data), testMeta)
		return err
	}
	wantErr(t, "viewer", try(f.viewer), projects.ErrForbidden)
	wantErr(t, "outsider", try(f.outsider), projects.ErrNotFound)
	for _, p := range []auth.Principal{f.analyst, f.manager, f.admin} {
		if err := try(p); err != nil {
			t.Errorf("%s: %v", p.Username, err)
		}
	}
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "archived", try(f.analyst), projects.ErrArchived)
	wantErr(t, "archived, admin", try(f.admin), projects.ErrArchived)
	if n := f.count(t); n != 3 {
		t.Errorf("%d uploads stored, want 3", n)
	}
}

// failReader fails the test if anything reads it.
type failReader struct{ t *testing.T }

func (r failReader) Read([]byte) (int, error) {
	r.t.Error("body was read")
	return 0, io.EOF
}

// errReader returns data, then err.
type errReader struct {
	data []byte
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestCreateRejections(t *testing.T) {
	f := newFixture(t)
	big := append([]byte("PK\x03\x04"), make([]byte, testLimit)...) // one byte over
	atLimit := append([]byte("PK\x03\x04"), make([]byte, testLimit-4)...)

	cases := []struct {
		name     string
		declared int64
		body     io.Reader
		want     error
		reason   string // audited rejection, if any
	}{
		{"over the limit, no length", -1, bytes.NewReader(big), ErrTooLarge, "too_large"},
		{"declared over the limit", testLimit + 1, failReader{t}, ErrTooLarge, "too_large"},
		{"http body limit", -1, http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(bytes.NewReader(big)), testLimit/2), ErrTooLarge, "too_large"},
		{"text file", -1, strings.NewReader("just some text, not an archive"), ErrUnsupported, "unsupported"},
		{"empty", 0, strings.NewReader(""), ErrUnsupported, "unsupported"},
		{"short", -1, strings.NewReader("PK"), ErrUnsupported, "unsupported"},
		{"tar without gzip", -1, strings.NewReader("ustar archive..."), ErrUnsupported, "unsupported"},
		{"client went away", -1, &errReader{data: zipBytes(t)[:10], err: io.ErrUnexpectedEOF}, ErrIncomplete, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(f.auditFor(t, f.project))
			_, err := f.svc.Create(f.ctx, f.analyst, f.project, "bad.zip", c.declared, c.body, testMeta)
			wantErr(t, c.name, err, c.want)
			if archives, temps := f.stored(t); len(archives)+len(temps) != 0 {
				t.Errorf("files kept: %v %v", archives, temps)
			}
			events := f.auditFor(t, f.project)[before:]
			if c.reason == "" {
				if len(events) != 0 {
					t.Errorf("unexpected audit: %+v", events)
				}
				return
			}
			if len(events) != 1 || events[0].Action != "upload_rejected" || events[0].Outcome != "failure" ||
				events[0].Reason == nil || *events[0].Reason != c.reason || details(t, events[0])["file_name"] != "bad.zip" {
				t.Errorf("audit = %+v", events)
			}
		})
	}
	if n := f.count(t); n != 0 {
		t.Errorf("%d uploads recorded", n)
	}
	if _, err := f.svc.Create(f.ctx, f.analyst, f.project, "max.zip", -1, bytes.NewReader(atLimit), testMeta); err != nil {
		t.Errorf("exactly at the limit: %v", err)
	}
}

func TestCreateBusyAndStorageFull(t *testing.T) {
	f := newFixture(t)
	// One upload at a time per user.
	if _, ok := f.svc.acquire(f.analyst.UserID); !ok {
		t.Fatal("first slot refused")
	}
	_, err := f.svc.Create(f.ctx, f.analyst, f.project, "app.zip", -1, failReader{t}, testMeta)
	wantErr(t, "second upload by the same user", err, ErrBusy)
	// Every slot taken (MaxConcurrent is 2).
	if _, ok := f.svc.acquire(uuid.New()); !ok {
		t.Fatal("second slot refused")
	}
	_, err = f.svc.Create(f.ctx, f.manager, f.project, "app.zip", -1, failReader{t}, testMeta)
	wantErr(t, "all slots taken", err, ErrBusy)
	f.svc.release(f.analyst.UserID)

	// Room for one maximum-size archive, but two uploads are in flight.
	f.svc.freeBytes = func() (uint64, error) { return testLimit * 3 / 2, nil }
	_, err = f.svc.Create(f.ctx, f.manager, f.project, "app.zip", -1, failReader{t}, testMeta)
	wantErr(t, "no room for every upload in flight", err, ErrStorageFull)
	f.svc.freeBytes = func() (uint64, error) { return testLimit * 2, nil }
	if _, err := f.svc.Create(f.ctx, f.manager, f.project, "app.zip", -1, bytes.NewReader(zipBytes(t)), testMeta); err != nil {
		t.Errorf("room for both: %v", err)
	}
	if len(f.svc.receiving) != 1 {
		t.Errorf("slot not released: %v", f.svc.receiving)
	}
}

func TestWriteErrorOnFullDisk(t *testing.T) {
	err := writeError("write upload", &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC})
	wantErr(t, "ENOSPC", err, ErrStorageFull)
	if err := writeError("write upload", &os.PathError{Op: "write", Path: "x", Err: syscall.EIO}); errors.Is(err, ErrStorageFull) {
		t.Error("EIO reported as a full disk")
	}
}

func TestFileNames(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"", "a/b.zip", `a\b.zip`, "a\x00b", "a\nb.zip", "a\u009bb.zip", "evil\u202egpj.zip",
		"\xff\xfe.zip", strings.Repeat("é", 256)} {
		_, err := f.svc.Create(f.ctx, f.analyst, f.project, name, -1, failReader{t}, testMeta)
		wantErr(t, fmt.Sprintf("file name %q", name), err, ErrInvalidFileName)
	}
	for _, name := range []string{"app.zip", "código fuente (v2).tar.gz", strings.Repeat("é", 255)} {
		if _, err := f.svc.Create(f.ctx, f.analyst, f.project, name, -1, bytes.NewReader(zipBytes(t)), testMeta); err != nil {
			t.Errorf("file name %q: %v", name, err)
		}
	}
}

// hookReader runs hook once, after the first read.
type hookReader struct {
	r    io.Reader
	hook func()
	done bool
}

func (h *hookReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if !h.done {
		h.done = true
		h.hook()
	}
	return n, err
}

func TestAccessRecheckedWhenRecording(t *testing.T) {
	f := newFixture(t)
	data := zipBytes(t)

	// The analyst is removed while the archive is being received.
	body := &hookReader{r: bytes.NewReader(data), hook: func() {
		if err := f.projects.RemoveMember(f.ctx, f.manager, f.project, f.analyst.UserID, testMeta); err != nil {
			t.Fatal(err)
		}
	}}
	_, err := f.svc.Create(f.ctx, f.analyst, f.project, "app.zip", -1, body, testMeta)
	wantErr(t, "removed during upload", err, projects.ErrNotFound)

	// The project is archived while the archive is being received.
	body = &hookReader{r: bytes.NewReader(data), hook: func() {
		if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
			t.Fatal(err)
		}
	}}
	_, err = f.svc.Create(f.ctx, f.manager, f.project, "app.zip", -1, body, testMeta)
	wantErr(t, "archived during upload", err, projects.ErrArchived)

	if archives, temps := f.stored(t); len(archives)+len(temps) != 0 {
		t.Errorf("files kept: %v %v", archives, temps)
	}
	if n := f.count(t); n != 0 {
		t.Errorf("%d uploads recorded", n)
	}
}

func TestListAndGet(t *testing.T) {
	f := newFixture(t)
	first := f.upload(t, f.analyst, zipBytes(t))
	f.clock = f.clock.Add(time.Minute)
	second := f.upload(t, f.manager, zipBytes(t))
	other := f.newProject(t, "other")

	list, total, err := f.svc.List(f.ctx, f.viewer, f.project, 50, 0)
	if err != nil || total != 2 || len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID {
		t.Fatalf("list = %+v, %d, %v", list, total, err)
	}
	if list[0].UploadedByUsername != "manager" {
		t.Errorf("uploaded by = %q", list[0].UploadedByUsername)
	}
	page, total, err := f.svc.List(f.ctx, f.viewer, f.project, 1, 1)
	if err != nil || total != 2 || len(page) != 1 || page[0].ID != first.ID {
		t.Errorf("page = %+v, %d, %v", page, total, err)
	}
	_, _, err = f.svc.List(f.ctx, f.outsider, f.project, 50, 0)
	wantErr(t, "outsider list", err, projects.ErrNotFound)

	got, err := f.svc.Get(f.ctx, f.viewer, f.project, first.ID)
	if err != nil || got.ID != first.ID || got.SHA256 != first.SHA256 {
		t.Errorf("get = %+v, %v", got, err)
	}
	_, err = f.svc.Get(f.ctx, f.manager, other, first.ID)
	wantErr(t, "upload of another project", err, ErrNotFound)
	_, err = f.svc.Get(f.ctx, f.outsider, f.project, first.ID)
	wantErr(t, "outsider get", err, projects.ErrNotFound)
}

func TestDeleteProjectCode(t *testing.T) {
	f := newFixture(t)
	a := f.upload(t, f.analyst, zipBytes(t))
	f.upload(t, f.analyst, zipBytes(t))
	other := f.newProject(t, "other")
	if _, err := f.svc.Create(f.ctx, f.analyst, other, "x.zip", -1, bytes.NewReader(zipBytes(t)), testMeta); err != nil {
		t.Fatal(err)
	}

	_, err := f.svc.DeleteProjectCode(f.ctx, f.analyst, f.project, testMeta)
	wantErr(t, "analyst", err, projects.ErrForbidden)
	_, err = f.svc.DeleteProjectCode(f.ctx, f.outsider, f.project, testMeta)
	wantErr(t, "outsider", err, projects.ErrNotFound)

	// Allowed on an archived project ("at any time").
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	n, err := f.svc.DeleteProjectCode(f.ctx, f.manager, f.project, testMeta)
	if err != nil || n != (DeletedCode{Deleted: 2}) {
		t.Fatalf("delete = %+v, %v", n, err)
	}
	// The records stay, marked (a scan can say its code was deleted).
	list, total, err := f.svc.List(f.ctx, f.viewer, f.project, 50, 0)
	if err != nil || total != 2 {
		t.Fatalf("list after delete: %d, %v", total, err)
	}
	for _, u := range list {
		if u.FilesDeletedAt == nil || !u.FilesDeletedAt.Equal(f.clock) {
			t.Errorf("upload %s not marked deleted: %v", u.ID, u.FilesDeletedAt)
		}
	}
	otherList, _, err := f.svc.List(f.ctx, f.manager, other, 50, 0)
	if err != nil || len(otherList) != 1 || otherList[0].FilesDeletedAt != nil {
		t.Errorf("other project's uploads: %+v, %v", otherList, err)
	}
	events := f.auditFor(t, f.project)
	last := events[len(events)-1]
	if d := details(t, last); last.Action != "code_deleted" || d["uploads"] != float64(2) || d["via"] != "manager" ||
		last.ActorUserID == nil || *last.ActorUserID != f.manager.UserID {
		t.Errorf("audit = %+v %v", last, d)
	}
	// The api leaves the files: the worker's sweep removes them.
	if _, err := os.Stat(filepath.Join(f.dir, a.ID.String())); err != nil {
		t.Errorf("file removed by the api: %v", err)
	}
	// Nothing to delete: no audit entry.
	before := len(f.auditFor(t, f.project))
	if n, err := f.svc.DeleteProjectCode(f.ctx, f.manager, f.project, testMeta); err != nil || n != (DeletedCode{}) {
		t.Errorf("second delete = %+v, %v", n, err)
	}
	if after := len(f.auditFor(t, f.project)); after != before {
		t.Errorf("audit entry for an empty delete")
	}
}

func TestCodeSummary(t *testing.T) {
	f := newFixture(t)
	want := CodeSummary{RetentionDays: int(testRetention / (24 * time.Hour)), MaxArchiveBytes: testLimit}
	if got, err := f.svc.CodeSummary(f.ctx, f.viewer, f.project); err != nil || got != want {
		t.Fatalf("empty project = %+v, %v", got, err)
	}
	a := f.upload(t, f.analyst, zipBytes(t))
	b := f.upload(t, f.analyst, zipBytes(t))
	gone := f.upload(t, f.analyst, zipBytes(t))
	other := f.newProject(t, "other")
	if _, err := f.svc.Create(f.ctx, f.analyst, other, "x.zip", -1, bytes.NewReader(zipBytes(t)), testMeta); err != nil {
		t.Fatal(err)
	}
	// Code deleted (by a Manager, retention or a rejection) is not counted.
	if _, err := f.pool.Exec(f.ctx, `UPDATE code_uploads SET files_deleted_at = now() WHERE id = $1`, gone.ID); err != nil {
		t.Fatal(err)
	}
	want.Archives, want.Bytes = 2, a.Size+b.Size
	if got, err := f.svc.CodeSummary(f.ctx, f.viewer, f.project); err != nil || got != want {
		t.Errorf("summary = %+v, %v; want %+v", got, err, want)
	}
	// Archived projects too.
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	if got, err := f.svc.CodeSummary(f.ctx, f.viewer, f.project); err != nil || got != want {
		t.Errorf("archived = %+v, %v", got, err)
	}
	_, err := f.svc.CodeSummary(f.ctx, f.outsider, f.project)
	wantErr(t, "outsider", err, projects.ErrNotFound)
}

// scan launches a scan on the upload, as scans.Service does, and returns
// its id.
func (f *fixture) scan(t *testing.T, upload uuid.UUID, number int32) uuid.UUID {
	t.Helper()
	if _, err := f.q.MarkUploadScanned(f.ctx, sqlc.MarkUploadScannedParams{ProjectID: f.project, ID: upload, Now: f.clock}); err != nil {
		t.Fatal(err)
	}
	s, err := f.q.CreateScan(f.ctx, sqlc.CreateScanParams{
		ID: uuid.New(), ProjectID: f.project, Number: number, Mode: "sast", UploadID: &upload,
		Tools: []string{"opengrep"}, LaunchedBy: f.analyst.UserID, Now: f.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s.ID
}

// finishScan ends the scan as done at the clock's time.
func (f *fixture) finishScan(t *testing.T, id uuid.UUID) {
	t.Helper()
	if _, err := f.pool.Exec(f.ctx, `UPDATE scans SET status = 'done', started_at = $1, finished_at = $1 WHERE id = $2`, f.clock, id); err != nil {
		t.Fatal(err)
	}
}

// route gives a route to a scan.
func (f *fixture) route(t *testing.T, scan uuid.UUID) {
	t.Helper()
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO scan_routes (scan_id, position, method, path, file_path, line, reason, code, texts, params)
		VALUES ($1, 0, 'GET', '/', 'a.js', 1, 'code', '[]', '[]', '[]')`, scan); err != nil {
		t.Fatal(err)
	}
}

// routes are the scans that have any.
func (f *fixture) routes(t *testing.T) []uuid.UUID {
	t.Helper()
	rows, err := f.pool.Query(f.ctx, `SELECT scan_id FROM scan_routes`)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestDeleteProjectCodeKeepsCodeInUse(t *testing.T) {
	f := newFixture(t)
	used := f.upload(t, f.analyst, zipBytes(t))
	f.upload(t, f.analyst, zipBytes(t))
	scan := f.scan(t, used.ID, 1)

	n, err := f.svc.DeleteProjectCode(f.ctx, f.manager, f.project, testMeta)
	if err != nil || n != (DeletedCode{Deleted: 1, InUse: 1}) {
		t.Fatalf("delete with a queued scan = %+v, %v", n, err)
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, used.ID); got.FilesDeletedAt != nil {
		t.Fatal("code of a queued scan deleted")
	}
	// Running too.
	if _, err := f.pool.Exec(f.ctx, `UPDATE scans SET status = 'running', started_at = $1 WHERE id = $2`, f.clock, scan); err != nil {
		t.Fatal(err)
	}
	if n, err := f.svc.DeleteProjectCode(f.ctx, f.manager, f.project, testMeta); err != nil || n != (DeletedCode{InUse: 1}) {
		t.Fatalf("delete with a running scan = %+v, %v", n, err)
	}
	// Once the scan finished, its code can go.
	f.finishScan(t, scan)
	if n, err := f.svc.DeleteProjectCode(f.ctx, f.manager, f.project, testMeta); err != nil || n != (DeletedCode{Deleted: 1}) {
		t.Fatalf("delete after the scan = %+v, %v", n, err)
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, used.ID); got.FilesDeletedAt == nil {
		t.Fatal("code of a finished scan kept")
	}
}

func TestPurgeUnusedSkipsScannedUploads(t *testing.T) {
	f := newFixture(t)
	scanned := f.upload(t, f.analyst, zipBytes(t))
	f.scan(t, scanned.ID, 1)
	f.clock = f.clock.Add(UnusedAfter + time.Hour)
	if n, err := f.svc.PurgeUnused(f.ctx); err != nil || n != 0 {
		t.Fatalf("purge = %d, %v", n, err)
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, scanned.ID); got.FilesDeletedAt != nil {
		t.Fatal("upload used by a scan purged as unused")
	}
}

func TestPurgeExpired(t *testing.T) {
	f := newFixture(t)
	done := f.upload(t, f.analyst, zipBytes(t))
	running := f.upload(t, f.analyst, zipBytes(t))
	doneScan := f.scan(t, done.ID, 1)
	runningScan := f.scan(t, running.ID, 2)
	f.finishScan(t, doneScan)
	f.route(t, doneScan)
	f.route(t, runningScan)

	f.clock = f.clock.Add(testRetention - time.Minute)
	if n, err := f.svc.PurgeExpired(f.ctx); err != nil || n != 0 {
		t.Fatalf("before the retention period: %d, %v", n, err)
	}
	if got := f.routes(t); len(got) != 2 {
		t.Fatalf("routes deleted before: %v", got)
	}
	f.clock = f.clock.Add(2 * time.Minute)
	if n, err := f.svc.PurgeExpired(f.ctx); err != nil || n != 1 {
		t.Fatalf("after the retention period: %d, %v", n, err)
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, done.ID); got.FilesDeletedAt == nil {
		t.Error("expired code kept")
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, running.ID); got.FilesDeletedAt != nil {
		t.Error("code of an unfinished scan deleted")
	}
	// The routes go with the code.
	if got := f.routes(t); !slices.Equal(got, []uuid.UUID{runningScan}) {
		t.Errorf("scans with routes: %v", got)
	}
	if n, err := f.svc.PurgeExpired(f.ctx); err != nil || n != 0 {
		t.Errorf("second purge: %d, %v", n, err)
	}
	events := f.auditFor(t, f.project)
	last := events[len(events)-1]
	if d := details(t, last); last.Action != "code_deleted" || last.ActorUserID != nil || d["via"] != "retention" || d["uploads"] != float64(1) {
		t.Errorf("audit = %+v %v", last, d)
	}

	// Without a retention period the purge refuses to run.
	f.svc.codeRetention = 0
	if _, err := f.svc.PurgeExpired(f.ctx); err == nil {
		t.Error("purge without a retention period")
	}
}

func TestProjectDeletionDeletesUploads(t *testing.T) {
	f := newFixture(t)
	u := f.upload(t, f.analyst, zipBytes(t))
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	if err := f.projects.Delete(f.ctx, f.manager, f.project, "webshop", testMeta); err != nil {
		t.Fatal(err)
	}
	rows, err := f.q.CodeUploadFileStates(f.ctx, []uuid.UUID{u.ID})
	if err != nil || len(rows) != 0 {
		t.Errorf("upload rows left: %v, %v", rows, err)
	}
}

func TestPurgeUnused(t *testing.T) {
	f := newFixture(t)
	old := f.upload(t, f.analyst, zipBytes(t))
	f.clock = f.clock.Add(2 * time.Hour)
	recent := f.upload(t, f.analyst, zipBytes(t))

	f.clock = f.clock.Add(UnusedAfter - 2*time.Hour - time.Minute)
	if n, err := f.svc.PurgeUnused(f.ctx); err != nil || n != 0 {
		t.Fatalf("before 24 h: %d, %v", n, err)
	}
	f.clock = f.clock.Add(2 * time.Minute)
	if n, err := f.svc.PurgeUnused(f.ctx); err != nil || n != 1 {
		t.Fatalf("after 24 h: %d, %v", n, err)
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, old.ID); got.FilesDeletedAt == nil {
		t.Error("old upload not marked deleted")
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, recent.ID); got.FilesDeletedAt != nil {
		t.Error("recent upload marked deleted")
	}
	// Already deleted code is not counted again.
	if n, err := f.svc.PurgeUnused(f.ctx); err != nil || n != 0 {
		t.Errorf("second purge: %d, %v", n, err)
	}
	events := f.auditFor(t, f.project)
	last := events[len(events)-1]
	d := details(t, last)
	if last.Action != "code_deleted" || last.ActorUserID != nil || d["via"] != "retention" ||
		d["uploads"] != float64(1) || d["project_name"] != "webshop" {
		t.Errorf("audit = %+v %v", last, d)
	}
}

func TestSweep(t *testing.T) {
	f := newFixture(t)
	live := f.upload(t, f.analyst, zipBytes(t))
	other := f.newProject(t, "other")
	gone, err := f.svc.Create(f.ctx, f.analyst, other, "gone.zip", -1, bytes.NewReader(zipBytes(t)), testMeta)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.DeleteProjectCode(f.ctx, f.manager, other, testMeta); err != nil {
		t.Fatal(err)
	}
	old := f.clock.Add(-2 * time.Hour)
	ancient := f.clock.Add(-4 * time.Hour)
	write := func(name string, mtime time.Time) {
		t.Helper()
		p := filepath.Join(f.dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	oldOrphan, newOrphan := uuid.New().String(), uuid.New().String()
	write(oldOrphan, old)
	write(newOrphan, f.clock.Add(-time.Minute))
	write(tmpDir+"/stale.part", ancient)
	write(tmpDir+"/active.part", old)
	write("notes.txt", ancient)
	if err := os.Chtimes(filepath.Join(f.dir, live.ID.String()), ancient, ancient); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	n, err := f.svc.Sweep(f.ctx, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || n != 3 {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	for name, want := range map[string]bool{
		live.ID.String():        true,  // has a row
		gone.ID.String():        false, // code deleted: removed at once
		oldOrphan:               false, // no row, past the grace period
		newOrphan:               true,  // no row yet: may be committing
		tmpDir + "/stale.part":  false, // older than any upload can take
		tmpDir + "/active.part": true,  // may still be receiving
		"notes.txt":             true,  // unknown: logged, kept
	} {
		_, err := os.Stat(filepath.Join(f.dir, name))
		if exists := err == nil; exists != want {
			t.Errorf("%s exists = %v, want %v", name, exists, want)
		}
	}
	if !strings.Contains(logs.String(), "notes.txt") {
		t.Errorf("unknown entry not logged: %s", logs.String())
	}
}

func TestGetReportsExtraction(t *testing.T) {
	f := newFixture(t)
	u := f.upload(t, f.analyst, zipBytes(t))
	if u.Extracted != nil {
		t.Fatal("new upload reports an extraction")
	}
	_, err := f.svc.pool.Exec(f.ctx, `UPDATE code_uploads SET status = 'ready', extracted_at = $2, extracted_files = 3,
		extracted_bytes = 99, skipped_symlinks = 1, skipped_hardlinks = 0, skipped_special = 2 WHERE id = $1`, u.ID, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Get(f.ctx, f.viewer, f.project, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := Extracted{At: f.clock, Files: 3, Bytes: 99, Skipped: archive.Skipped{Symlinks: 1, Special: 2}}
	if got.Status != StatusReady || got.Extracted == nil || !got.Extracted.At.Equal(want.At) ||
		got.Extracted.Files != want.Files || got.Extracted.Bytes != want.Bytes || got.Extracted.Skipped != want.Skipped {
		t.Fatalf("got %+v", got.Extracted)
	}
	list, _, err := f.svc.List(f.ctx, f.viewer, f.project, 10, 0)
	if err != nil || len(list) != 1 || list[0].Extracted == nil {
		t.Fatalf("list: %+v %v", list, err)
	}

	// The table keeps the extraction fields and the ready status together.
	_, err = f.svc.pool.Exec(f.ctx, `UPDATE code_uploads SET status = 'uploaded' WHERE id = $1`, u.ID)
	if err == nil {
		t.Fatal("uploaded row with extraction fields accepted")
	}
	_, err = f.svc.pool.Exec(f.ctx, `UPDATE code_uploads SET status = 'extracting' WHERE id = $1`, u.ID)
	if err == nil {
		t.Fatal("extracting row without a start time accepted")
	}
}
