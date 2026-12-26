package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

// fakeScans implements ScanService for HTTP tests and records the last
// launch request.
type fakeScans struct {
	tools []scans.ToolInfo
	mu    sync.Mutex
	err   error // returned by every method when set
	last  scans.Launch
	// filter is the last one requested, and project that of ListAll.
	filter  scans.Filter
	project *uuid.UUID
	// scan, if set, is the one that Get returns, and blocked has the last
	// request for blocked requests.
	scan    *scans.Scan
	blocked string
	// routes has the last request for the routes of the code.
	routes string
}

func (f *fakeScans) CodeRoutes(_ context.Context, _ auth.Principal, _, _ uuid.UUID, resolved *bool, limit, offset int32) (scans.RoutesPage, error) {
	f.mu.Lock()
	f.routes = fmt.Sprint(resolved != nil, resolved != nil && *resolved, limit, offset)
	f.mu.Unlock()
	return scans.RoutesPage{State: scans.RoutesAvailable, Total: 7, Routes: []scans.ListedRoute{
		{Route: scans.Route{
			Method: "GET", Path: "/a/:id<b>", File: "a.js", Line: 2, Code: []scans.CodeLines{{File: "x.js", From: 1, To: 2}, {File: "b.js", From: 3, To: 9}},
			Params: []scans.FlowParam{{Name: "id", Place: "path"}},
		}},
		{Route: scans.Route{Method: "USE", File: "a.js", Line: 3, Reason: scans.RouteCode, Code: []scans.CodeLines{{File: "x.js", From: 1, To: 2}}}, Hidden: true},
	}}, f.err
}

func (f *fakeScans) BlockedRequests(_ context.Context, _ auth.Principal, _, _ uuid.UUID, reasons []string, limit, offset int32) (scans.BlockedPage, error) {
	f.mu.Lock()
	f.blocked = fmt.Sprint(reasons, limit, offset)
	f.mu.Unlock()
	return scans.BlockedPage{
		Requests: []scans.Blocked{{Method: "GET", URL: "http://a.example/<b>", Reason: "host_not_allowed", Count: 4}, {Reason: "malformed", Count: 1}},
		Total:    7, Reasons: []string{"host_not_allowed", "malformed"},
	}, f.err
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

func (f *fakeScans) List(_ context.Context, _ auth.Principal, projectID uuid.UUID, filter scans.Filter) (scans.Page, error) {
	f.mu.Lock()
	f.filter = filter
	f.mu.Unlock()
	return scans.Page{Scans: []scans.Scan{cannedScan(projectID)}, Total: 1, Projects: 3, Launchers: []scans.User{{ID: uuid.New(), Username: "jose"}}}, f.err
}

func (f *fakeScans) ListAll(ctx context.Context, p auth.Principal, project *uuid.UUID, filter scans.Filter) (scans.Page, error) {
	page, err := f.List(ctx, p, uuid.New(), filter)
	f.mu.Lock()
	f.project = project
	f.mu.Unlock()
	page.Scans[0].ProjectName = "webshop"
	return page, err
}

func (f *fakeScans) Get(_ context.Context, _ auth.Principal, projectID, _ uuid.UUID) (scans.Scan, error) {
	if f.scan != nil {
		return *f.scan, f.err
	}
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
	if w.fs.last.Mode != "sast" || *w.fs.last.UploadID != upload || strings.Join(w.fs.last.Tools, ",") != "opengrep" {
		t.Errorf("service got %+v", w.fs.last)
	}
	var s Scan
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.Number != 13 || s.Upload.FileName != "app.zip" ||
		s.LaunchedBy.Username != "jose" || s.FailReason == nil || *s.FailReason != ToolFailed ||
		len(s.Jobs) != 2 || s.Jobs[0].FailReason == nil || *s.Jobs[0].FailReason != ScanJobFailReasonTimeout || s.CancelledBy != nil ||
		s.Upload.FilesDeletedAt == nil {
		t.Errorf("response = %+v, %v", s, err)
	}

	// The contract refuses bad bodies before the service sees them.
	for name, body := range map[string]string{
		"unknown tool":    `{"mode":"sast","upload_id":"` + upload.String() + `","tools":["semgrep"]}`,
		"no tools":        `{"mode":"sast","upload_id":"` + upload.String() + `","tools":[]}`,
		"duplicate tools": `{"mode":"sast","upload_id":"` + upload.String() + `","tools":["opengrep","opengrep"]}`,
		"other mode":      `{"mode":"dast","upload_id":"` + upload.String() + `","tools":["opengrep"]}`,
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
		{scans.ErrNotConfirmed, 400, "confirmation_required"},
		{targets.ErrNotFound, 404, "not found"},
		{targets.ErrNotAuthorised, 409, "target_not_authorised"},
		{targets.ErrChanged, 409, "target_changed"},
		{targets.ErrNotChecked, 409, "target_not_checked"},
		{targets.ErrNotApproved, 409, "address_not_approved"},
		{testusers.ErrChanged, 409, "test_user_changed"},
		{scans.ErrLoginTest, 409, "login_test_not_passed"},
		{testusers.ErrNotFound, 404, "not found"},
		{testusers.ErrOutdated, 409, "test_user_outdated"},
		{testusers.ErrUnreadable, 409, "credentials_unreadable"},
		{testusers.ErrExpired, 409, "certificate_expired"},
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
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || list.Total != 1 || len(list.Scans) != 1 ||
		len(list.Launchers) != 1 || list.Launchers[0].Username != "jose" {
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

func TestListAllScans(t *testing.T) {
	w := newProjectWorld(t)
	const path = "/api/v1/scans"
	if rec := serve(w.h, http.MethodGet, path, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", rec.Code)
	}
	rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...)
	var list AllScanList
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || list.Total != 1 || list.Projects != 3 ||
		len(list.Scans) != 1 || len(list.Launchers) != 1 || list.Launchers[0].Username != "jose" {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	s := list.Scans[0]
	if s.Project.Name != "webshop" || s.Project.Id != s.ProjectId || s.Number != 13 || s.Status != ScanStatusFailed || s.FailReason == nil ||
		s.Mode != ScanModeSast || s.Upload.FileName != "app.zip" || s.Upload.FilesDeletedAt == nil || len(s.Tools) != 2 || len(s.Jobs) != 2 ||
		s.LaunchedBy.Username != "jose" || s.CreatedAt.IsZero() || s.StartedAt == nil || s.FinishedAt == nil {
		t.Errorf("scan: %s", rec.Body)
	}
	if w.fs.project != nil || !reflect.DeepEqual(w.fs.filter, scans.Filter{Limit: 50}) {
		t.Errorf("defaults: %v, %+v", w.fs.project, w.fs.filter)
	}

	project, by := uuid.New(), uuid.New()
	query := "?status=done&status=failed&mode=black_box&limit=5&offset=10&launched_by=" + by.String()
	want := scans.Filter{Statuses: []scans.Status{"done", "failed"}, Modes: []string{"black_box"}, LaunchedBy: &by, Limit: 5, Offset: 10}
	rec = serve(w.h, http.MethodGet, path+query+"&project_id="+project.String(), "", w.as("viewer")...)
	if rec.Code != http.StatusOK || w.fs.project == nil || *w.fs.project != project || !reflect.DeepEqual(w.fs.filter, want) {
		t.Errorf("filters: %d, %v, %+v", rec.Code, w.fs.project, w.fs.filter)
	}
	w.fs.filter = scans.Filter{}
	target := uuid.New()
	want.TargetID = &target
	query += "&target_id=" + target.String()
	if rec = serve(w.h, http.MethodGet, w.scansPath()+query, "", w.as("viewer")...); rec.Code != http.StatusOK || !reflect.DeepEqual(w.fs.filter, want) {
		t.Errorf("filters of a project: %d, %+v", rec.Code, w.fs.filter)
	}
	for _, query := range []string{
		"?limit=101", "?limit=0", "?offset=-1", "?status=open", "?status=", "?status=done&status=x", "?status=done,failed",
		"?status=done" + strings.Repeat("&status=done", 5), "?launched_by=jose", "?mode=dast",
	} {
		for _, p := range []string{path, w.scansPath()} {
			if rec := serve(w.h, http.MethodGet, p+query, "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
				t.Errorf("%s%s: %d", p, query, rec.Code)
			}
		}
	}
	if rec := serve(w.h, http.MethodGet, w.scansPath()+"?target_id=shop", "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid target: %d", rec.Code)
	}
	if rec := serve(w.h, http.MethodGet, path+"?project_id=webshop", "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid project: %d", rec.Code)
	}
	for err, status := range map[error]int{projects.ErrNotFound: 404, errors.New("db on fire"): 500} {
		w.fs.err = err
		if rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...); rec.Code != status {
			t.Errorf("%v: %d", err, rec.Code)
		}
	}
}

func TestListScanTools(t *testing.T) {
	w := newProjectWorld(t)
	at := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	w.fs.tools = []scans.ToolInfo{{Name: "opengrep", Mode: "sast"}, {Name: "trivy-sca", Mode: "sast", DatabaseUpdatedAt: &at}, {Name: "zap", Mode: "black_box", TimeLimit: 4 * time.Hour}}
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
	if len(got) != 3 || got[2].Tool != Zap || got[2].Mode != ScanModeBlackBox || !got[2].Available || got[0].Mode != ScanModeSast || got[0].Tool != Opengrep || !got[0].Available || got[0].DatabaseUpdatedAt != nil || got[0].TimeLimitSeconds != nil || *got[2].TimeLimitSeconds != 14400 || !got[1].Available ||
		got[1].Reason != nil || !got[1].DatabaseUpdatedAt.Equal(at) {
		t.Fatalf("got %+v", got)
	}
	if got[0].Required != nil {
		t.Errorf("required: %+v", got[0])
	}
	w.fs.tools = []scans.ToolInfo{{Name: "opengrep", Mode: "white_box", Required: true}}
	if got := get(); got[0].Required == nil || !*got[0].Required {
		t.Errorf("not required: %+v", got[0])
	}
	w.fs.tools = []scans.ToolInfo{{Name: "trivy-sca", DatabaseMissing: true}}
	if got := get(); got[0].Available || got[0].Reason == nil || *got[0].Reason != DatabaseMissing {
		t.Fatalf("got %+v", got)
	}
	if rec := serve(w.h, http.MethodGet, "/api/v1/scan-tools", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", rec.Code)
	}
}

func TestLaunchScanOnTarget(t *testing.T) {
	w := newProjectWorld(t)
	target := uuid.New()
	launch := func(fields string) scans.Launch {
		t.Helper()
		body := `{"mode":"black_box","target_id":"` + target.String() + `","tools":["zap"]` + fields + `}`
		if rec := serve(w.h, http.MethodPost, w.scansPath(), body, w.as("analyst")...); rec.Code != http.StatusCreated {
			t.Fatalf("launch: %d %s", rec.Code, rec.Body)
		}
		return w.fs.last
	}
	want := scans.Launch{Mode: "black_box", TargetID: &target, Intensity: "passive", Tools: []string{"zap"}}
	if got := launch(""); !reflect.DeepEqual(got, want) {
		t.Errorf("by default %+v", got)
	}
	want.Intensity, want.AcceptChanges = "full", true
	if got := launch(`,"intensity":"full","accept_data_changes":true`); !reflect.DeepEqual(got, want) {
		t.Errorf("full %+v", got)
	}
	version := int32(3)
	want.TargetVersion = &version
	if got := launch(`,"intensity":"full","accept_data_changes":true,"target_version":3`); !reflect.DeepEqual(got, want) {
		t.Errorf("with a version %+v", got)
	}
	want.TargetVersion = nil
	want.AcceptChanges = false
	if got := launch(`,"intensity":"full"`); !reflect.DeepEqual(got, want) {
		t.Errorf("not confirmed %+v", got)
	}
	user := uuid.New()
	want = scans.Launch{Mode: "gray_box", TargetID: &target, TestUserID: &user, TestUserVersion: &version, Intensity: "passive", Tools: []string{"zap"}}
	body := `{"mode":"gray_box","target_id":"` + target.String() + `","test_user_id":"` + user.String() + `","test_user_version":3,"tools":["zap"]}`
	if rec := serve(w.h, http.MethodPost, w.scansPath(), body, w.as("analyst")...); rec.Code != http.StatusCreated || !reflect.DeepEqual(w.fs.last, want) {
		t.Errorf("gray box: %d %+v", rec.Code, w.fs.last)
	}
	upload := uuid.New()
	want = scans.Launch{Mode: "white_box", UploadID: &upload, TargetID: &target, Intensity: "passive", Tools: []string{"opengrep", "zap"}}
	body = `{"mode":"white_box","upload_id":"` + upload.String() + `","target_id":"` + target.String() + `","tools":["opengrep","zap"]}`
	if rec := serve(w.h, http.MethodPost, w.scansPath(), body, w.as("analyst")...); rec.Code != http.StatusCreated || !reflect.DeepEqual(w.fs.last, want) {
		t.Errorf("white box: %d %+v", rec.Code, w.fs.last)
	}
	if rec := serve(w.h, http.MethodPost, w.scansPath(), `{"mode":"black_box","target_id":"x","tools":["zap"]}`, w.as("analyst")...); rec.Code != http.StatusBadRequest {
		t.Errorf("bad target: %d", rec.Code)
	}
}

func TestScanOfTargetShape(t *testing.T) {
	w := newProjectWorld(t)
	at := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	w.fs.scan = &scans.Scan{
		ID: uuid.New(), ProjectID: w.project, Number: 2, Mode: "black_box", Status: scans.StatusFailed, Intensity: "passive", Tools: []string{"zap"},
		Target: &scans.TargetCopy{
			ID: uuid.New(), Name: "shop", StartURL: "https://shop.example.com/", MaxRequestsPerSec: 10, AcceptInvalidCerts: true,
			Scope:         scope.Scope{Hosts: []scope.Host{{Name: "shop.example.com", Port: 443}}},
			Authorisation: scans.Authorisation{ID: uuid.New(), Reference: "Contract 14", RecordedBy: scans.User{ID: uuid.New(), Username: "ana"}, RecordedAt: at},
		},
		Jobs: []scans.Job{{
			Tool: "zap", Status: scans.StatusFailed, FailReason: new(scans.JobFailTimeout), Partial: true, Findings: new(int32(3)),
			Phase: new("active"), URLs: new(int32(40)), Requests: &scans.Requests{Sent: 900, Blocked: 12}, StartError: new(int32(403)),
		}},
	}
	rec := serve(w.h, http.MethodGet, w.scansPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
	var s Scan
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &s) != nil || s.Upload != nil || s.Target == nil || *s.Intensity != ScanIntensityPassive {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if x := s.Target; x.Name != "shop" || x.Scope.Hosts[0] != (TargetHost{Host: "shop.example.com", Port: 443}) || x.MaxRequestsPerSecond != 10 || !x.AcceptInvalidCertificates ||
		x.Authorisation.Reference != "Contract 14" || x.Authorisation.RecordedBy.Username != "ana" || !x.Authorisation.RecordedAt.Equal(at) {
		t.Errorf("target = %+v", x)
	}
	// Lists, even when they are empty.
	if !strings.Contains(rec.Body.String(), `"allowed_paths":[],"excluded_paths":[]`) {
		t.Errorf("scope: %s", rec.Body)
	}
	if j := s.Jobs[0]; !*j.Partial || *j.Findings != 3 || *j.Phase != ScanJobPhaseActive || *j.Urls != 40 || j.Requests.Sent != 900 || j.Requests.Blocked != 12 || *j.StartError != 403 {
		t.Errorf("job = %+v", j)
	}
}

func TestWhiteBoxScanShape(t *testing.T) {
	w := newProjectWorld(t)
	w.fs.scan = &scans.Scan{
		ID: uuid.New(), ProjectID: w.project, Number: 2, Mode: "white_box", Status: scans.StatusQueued, Intensity: "full", Tools: []string{"opengrep", "zap"},
		UploadID: uuid.New(), UploadFileName: "shop.zip", Target: &scans.TargetCopy{ID: uuid.New(), Name: "shop"},
	}
	rec := serve(w.h, http.MethodGet, w.scansPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
	var s Scan
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &s) != nil || s.Upload == nil || s.Target == nil || s.TestUser != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if s.Mode != ScanModeWhiteBox || s.Upload.Id != w.fs.scan.UploadID || s.Upload.FileName != "shop.zip" || s.Target.Name != "shop" || *s.Intensity != ScanIntensityFull {
		t.Errorf("%s", rec.Body)
	}
}

func TestGrayBoxScanShape(t *testing.T) {
	w := newProjectWorld(t)
	at := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	user := scans.TestUser{ID: uuid.New(), Name: "Customer", Method: "login_page"}
	w.fs.scan = &scans.Scan{
		ID: uuid.New(), ProjectID: w.project, Number: 2, Mode: "gray_box", Status: scans.StatusFailed, Intensity: "passive", Tools: []string{"zap"},
		Target: &scans.TargetCopy{ID: uuid.New(), Name: "shop"}, TestUser: &user,
		Jobs: []scans.Job{
			{Tool: "zap", Phase: new("signing_in"), Session: &engine.Session{
				State: engine.SessionSigningIn, Attempt: 2, Checked: at, Ends: at.Add(time.Hour), Renewals: 3, LostSeconds: 40, Reason: engine.ReasonCredentials,
			}},
			{Tool: "zap", Session: &engine.Session{State: engine.SessionSignedIn}, FailReason: new(scans.JobFailSignIn), SignIn: &engine.Result{
				Status: engine.Failed, Step: engine.StepCheck, Index: new(1), Reason: engine.ReasonHost, Detail: "no", URL: "https://a.example/", Gateway: "unreachable", Host: &scope.Host{Name: "sso.example.com", Port: 443},
			}},
			{Tool: "zap", SignIn: &engine.Result{Status: engine.Failed, Reason: scans.ReasonExpired}},
		},
	}
	rec := serve(w.h, http.MethodGet, w.scansPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
	var got struct {
		TestUser map[string]any               `json:"test_user"`
		Jobs     []map[string]json.RawMessage `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || len(got.Jobs) != 3 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if u := got.TestUser; u["id"] != user.ID.String() || u["name"] != "Customer" || u["method"] != "login_page" {
		t.Errorf("test user = %v", u)
	}
	for i, want := range []struct{ session, problem string }{
		{`{"attempt":2,"checked_at":"2026-12-24T08:00:00Z","ends_at":"2026-12-24T09:00:00Z","lost_seconds":40,"reason":"credentials_refused","renewals":3,"state":"signing_in"}`, ""},
		{`{"renewals":0,"state":"signed_in"}`, `{"connection_problem":"unreachable","detail":"no","host":{"host":"sso.example.com","port":443},"position":1,"reason":"host_out_of_scope","step":"check_session","url":"https://a.example/"}`},
		{"", `{"reason":"certificate_expired"}`},
	} {
		if s, p := string(got.Jobs[i]["session"]), string(got.Jobs[i]["sign_in_problem"]); s != want.session || p != want.problem {
			t.Errorf("job %d: %s %s", i, s, p)
		}
	}
}

func TestListBlockedRequests(t *testing.T) {
	w := newProjectWorld(t)
	path := w.scansPath() + "/" + uuid.NewString() + "/blocked-requests"
	rec := serve(w.h, http.MethodGet, path+"?reason=malformed&reason=host_not_allowed&limit=20&offset=40", "", w.as("viewer")...)
	var list BlockedRequestList
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || list.Total != 7 || len(list.Requests) != 2 || len(list.Reasons) != 2 ||
		list.Requests[0] != (BlockedRequest{Method: "GET", Url: "http://a.example/<b>", Reason: "host_not_allowed", Count: 4}) || strings.Contains(rec.Body.String(), "<b>") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if w.fs.blocked != "[malformed host_not_allowed] 20 40" {
		t.Errorf("asked for %s", w.fs.blocked)
	}
	for _, query := range []string{"?reason=x", "?limit=101", "?offset=1001"} {
		if rec := serve(w.h, http.MethodGet, path+query, "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, rec.Code)
		}
	}
	w.fs.err = scans.ErrNotFound
	if rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...); rec.Code != http.StatusNotFound {
		t.Errorf("unknown scan: %d", rec.Code)
	}
}

func TestListScanRoutes(t *testing.T) {
	w := newProjectWorld(t)
	path := w.scansPath() + "/" + uuid.NewString() + "/routes"
	rec := serve(w.h, http.MethodGet, path+"?resolved=false&limit=10&offset=20", "", w.as("viewer")...)
	const want = `{"routes":[` +
		`{"file":"a.js","handler":{"end_line":9,"file":"b.js","start_line":3},"line":2,"method":"GET","parameters":[{"in":"path","name":"id"}],"path":"/a/:id\u003cb\u003e","path_hidden":false},` +
		`{"file":"a.js","line":3,"method":"USE","parameters":[],"path":"","path_hidden":true,"unresolved_reason":"code"}],"state":"available","total":7}`
	if got := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || got != want {
		t.Fatalf("%d\n%s\nwant\n%s", rec.Code, got, want)
	}
	if w.fs.routes != "true false 10 20" {
		t.Errorf("asked for %s", w.fs.routes)
	}
	if serve(w.h, http.MethodGet, path, "", w.as("viewer")...); w.fs.routes != "false false 50 0" {
		t.Errorf("without a filter: %s", w.fs.routes)
	}
	for _, query := range []string{"?resolved=x", "?limit=101", "?offset=5001"} {
		if rec := serve(w.h, http.MethodGet, path+query, "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, rec.Code)
		}
	}
	w.fs.err = scans.ErrNotFound
	if rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...); rec.Code != http.StatusNotFound {
		t.Errorf("unknown scan: %d", rec.Code)
	}
}
