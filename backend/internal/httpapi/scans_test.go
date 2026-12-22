package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scans"
)

// fakeScans implements ScanService for HTTP tests and records the last
// launch request.
type fakeScans struct {
	tools []scans.ToolInfo
	mu    sync.Mutex
	err   error // returned by every method when set
	last  scans.Launch
}

func cannedScan(projectID uuid.UUID) scans.Scan {
	now := time.Now()
	return scans.Scan{
		ID: uuid.New(), ProjectID: projectID, Number: 13, Mode: scans.ModeSAST, Status: scans.StatusFailed,
		FailReason: new(scans.FailToolFailed), UploadID: uuid.New(), UploadFileName: "app.zip",
		Tools: []string{"opengrep", "trivy"}, LaunchedBy: uuid.New(), LaunchedByUsername: "jose",
		CreatedAt: now, StartedAt: &now, FinishedAt: &now, CodeDeletedAt: &now,
		Jobs: []scans.Job{
			{Tool: "opengrep", Status: scans.StatusFailed, FailReason: new(scans.JobFailTimeout), FinishedAt: &now},
			{Tool: "trivy", Status: scans.StatusDone, Findings: new(int32(3)), FinishedAt: &now, Files: &scans.Files{Scanned: 10, Skipped: 2, Errored: 1}},
		},
	}
}

func (f *fakeScans) Tools(context.Context) ([]scans.ToolInfo, error) { return f.tools, f.err }

func (f *fakeScans) Launch(_ context.Context, _ auth.Principal, projectID uuid.UUID, l scans.Launch, _ auth.RequestMeta) (scans.Scan, error) {
	f.mu.Lock()
	f.last = l
	f.mu.Unlock()
	return cannedScan(projectID), f.err
}

func (f *fakeScans) List(_ context.Context, _ auth.Principal, projectID uuid.UUID, _, _ int32) ([]scans.Scan, int64, error) {
	return []scans.Scan{cannedScan(projectID)}, 1, f.err
}

func (f *fakeScans) Get(_ context.Context, _ auth.Principal, projectID, _ uuid.UUID) (scans.Scan, error) {
	return cannedScan(projectID), f.err
}

func (f *fakeScans) Cancel(_ context.Context, _ auth.Principal, projectID, _ uuid.UUID, _ auth.RequestMeta) (scans.Scan, error) {
	s := cannedScan(projectID)
	s.Status, s.FailReason = scans.StatusCancelled, nil
	by := uuid.New()
	s.CancelledBy, s.CancelledByUsername = &by, new("lsanz")
	return s, f.err
}

func (w *projectWorld) scansPath() string { return "/api/v1/projects/" + w.project.String() + "/scans" }

func TestLaunchScan(t *testing.T) {
	w := newProjectWorld(t)
	upload := uuid.New()
	rec := serve(w.h, http.MethodPost, w.scansPath(), `{"mode":"sast","upload_id":"`+upload.String()+`","tools":["opengrep"]}`, w.as("analyst")...)
	if rec.Code != http.StatusCreated {
		t.Fatalf("launch: %d %s", rec.Code, rec.Body)
	}
	if w.fs.last.Mode != "sast" || w.fs.last.UploadID != upload || strings.Join(w.fs.last.Tools, ",") != "opengrep" {
		t.Errorf("service got %+v", w.fs.last)
	}
	var s Scan
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.Number != 13 || s.Upload.FileName != "app.zip" ||
		s.LaunchedBy.Username != "jose" || s.FailReason == nil || *s.FailReason != ToolFailed ||
		len(s.Jobs) != 2 || s.Jobs[0].FailReason == nil || *s.Jobs[0].FailReason != Timeout || s.CancelledBy != nil ||
		s.Upload.FilesDeletedAt == nil {
		t.Errorf("response = %+v, %v", s, err)
	}

	// The contract refuses bad bodies before the service sees them.
	for name, body := range map[string]string{
		"unknown tool":    `{"mode":"sast","upload_id":"` + upload.String() + `","tools":["semgrep"]}`,
		"no tools":        `{"mode":"sast","upload_id":"` + upload.String() + `","tools":[]}`,
		"duplicate tools": `{"mode":"sast","upload_id":"` + upload.String() + `","tools":["opengrep","opengrep"]}`,
		"other mode":      `{"mode":"dast","upload_id":"` + upload.String() + `","tools":["opengrep"]}`,
		"no upload":       `{"mode":"sast","tools":["opengrep"]}`,
		"extra field":     `{"mode":"sast","upload_id":"` + upload.String() + `","tools":["opengrep"],"image":"x"}`,
	} {
		if rec := serve(w.h, http.MethodPost, w.scansPath(), body, w.as("analyst")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestScanErrors(t *testing.T) {
	w := newProjectWorld(t)
	body := `{"mode":"sast","upload_id":"` + uuid.NewString() + `","tools":["opengrep"]}`
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, 404, "not found"},
		{projects.ErrForbidden, 403, "forbidden"},
		{projects.ErrArchived, 409, "archived"},
		{scans.ErrInvalid, 400, "invalid request"},
		{scans.ErrUploadNotFound, 400, "invalid_upload"},
		{scans.ErrUploadUnavailable, 409, "upload_unavailable"},
		{scans.ErrUploadUsed, 409, "upload_used"},
		{scans.ErrToolUnavailable, 409, "tool_unavailable"},
		{errors.New("db on fire"), 500, "internal error"},
	}
	for _, c := range cases {
		w.fs.err = c.err
		rec := serve(w.h, http.MethodPost, w.scansPath(), body, w.as("analyst")...)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("launch %v: %d %q, want %d %q", c.err, rec.Code, errorCode(t, rec), c.status, c.code)
		}
	}
	w.fs.err = scans.ErrScanFinished
	if rec := serve(w.h, http.MethodPost, w.scansPath()+"/"+uuid.NewString()+"/cancel", "", w.as("analyst")...); rec.Code != 409 || errorCode(t, rec) != "scan_finished" {
		t.Errorf("cancel finished: %d %s", rec.Code, rec.Body)
	}
	w.fs.err = scans.ErrNotFound
	if rec := serve(w.h, http.MethodGet, w.scansPath()+"/"+uuid.NewString(), "", w.as("viewer")...); rec.Code != 404 {
		t.Errorf("get unknown scan: %d", rec.Code)
	}
}

func TestScanShapes(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, w.scansPath(), "", w.as("viewer")...)
	var list ScanList
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || list.Total != 1 || len(list.Scans) != 1 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if jobs := list.Scans[0].Jobs; len(jobs) != 2 || jobs[0].Files != nil || jobs[1].Files == nil ||
		jobs[1].Files.Scanned != 10 || jobs[1].Files.Skipped != 2 || jobs[1].Files.Errors != 1 || jobs[1].Findings == nil || *jobs[1].Findings != 3 {
		t.Fatalf("jobs: %s", rec.Body)
	}
	rec = serve(w.h, http.MethodPost, w.scansPath()+"/"+uuid.NewString()+"/cancel", "", w.as("analyst")...)
	var s Scan
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &s) != nil || s.Status != ScanStatusCancelled ||
		s.CancelledBy == nil || s.CancelledBy.Username != "lsanz" || s.FailReason != nil {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
	}
}

func TestListScanTools(t *testing.T) {
	w := newProjectWorld(t)
	at := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	w.fs.tools = []scans.ToolInfo{{Name: "opengrep"}, {Name: "trivy-sca", DatabaseUpdatedAt: &at}}
	get := func() []ScanToolInfo {
		t.Helper()
		rec := serve(w.h, http.MethodGet, "/api/v1/scan-tools", "", w.as("viewer")...)
		var list ScanToolList
		if err := json.Unmarshal(rec.Body.Bytes(), &list); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return list.Tools
	}
	got := get()
	if len(got) != 2 || got[0].Tool != Opengrep || !got[0].Available || got[0].DatabaseUpdatedAt != nil || !got[1].Available ||
		got[1].Reason != nil || !got[1].DatabaseUpdatedAt.Equal(at) {
		t.Fatalf("got %+v", got)
	}
	w.fs.tools = []scans.ToolInfo{{Name: "trivy-sca", DatabaseMissing: true}}
	if got := get(); got[0].Available || got[0].Reason == nil || *got[0].Reason != DatabaseMissing {
		t.Fatalf("got %+v", got)
	}
	if rec := serve(w.h, http.MethodGet, "/api/v1/scan-tools", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", rec.Code)
	}
}
