package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

// ScanService is the part of *scans.Service the handlers use. Every method
// checks the caller's access again (the authorizer checked first).
type ScanService interface {
	Tools(ctx context.Context) ([]scans.ToolInfo, error)
	Launch(ctx context.Context, p auth.Principal, projectID uuid.UUID, l scans.Launch, meta auth.RequestMeta) (scans.Scan, error)
	List(ctx context.Context, p auth.Principal, projectID uuid.UUID, f scans.Filter) (scans.Page, error)
	ListAll(ctx context.Context, p auth.Principal, projectID *uuid.UUID, f scans.Filter) (scans.Page, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (scans.Scan, error)
	Cancel(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, meta auth.RequestMeta) (scans.Scan, error)
	BlockedRequests(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, reasons []string, limit, offset int32) (scans.BlockedPage, error)
	CodeRoutes(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, resolved *bool, limit, offset int32) (scans.RoutesPage, error)
}

// scanErrorResponse implements the response interfaces of every scan
// operation, so domain errors are mapped in one place (scanError).
type scanErrorResponse struct {
	status int
	code   string
}

func (e scanErrorResponse) visit(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	return json.NewEncoder(w).Encode(Error{Error: e.code})
}

func (e scanErrorResponse) VisitLaunchScanResponse(w http.ResponseWriter) error   { return e.visit(w) }
func (e scanErrorResponse) VisitListScansResponse(w http.ResponseWriter) error    { return e.visit(w) }
func (e scanErrorResponse) VisitListAllScansResponse(w http.ResponseWriter) error { return e.visit(w) }
func (e scanErrorResponse) VisitGetScanResponse(w http.ResponseWriter) error      { return e.visit(w) }
func (e scanErrorResponse) VisitCancelScanResponse(w http.ResponseWriter) error   { return e.visit(w) }

func (e scanErrorResponse) VisitListBlockedRequestsResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

func (e scanErrorResponse) VisitListScanRoutesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

func scanError(err error) (scanErrorResponse, bool) {
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, http.StatusNotFound, "not found"},
		{scans.ErrNotFound, http.StatusNotFound, "not found"},
		{projects.ErrForbidden, http.StatusForbidden, "forbidden"},
		{projects.ErrArchived, http.StatusConflict, "archived"},
		{scans.ErrInvalid, http.StatusBadRequest, "invalid request"},
		{scans.ErrUploadNotFound, http.StatusBadRequest, "invalid_upload"},
		{scans.ErrUploadUnavailable, http.StatusConflict, "upload_unavailable"},
		{scans.ErrUploadUsed, http.StatusConflict, "upload_used"},
		{scans.ErrToolUnavailable, http.StatusConflict, "tool_unavailable"},
		{scans.ErrNotConfirmed, http.StatusBadRequest, "confirmation_required"},
		{targets.ErrNotFound, http.StatusNotFound, "not found"},
		{targets.ErrNotAuthorised, http.StatusConflict, "target_not_authorised"},
		{targets.ErrChanged, http.StatusConflict, "target_changed"},
		{targets.ErrNotChecked, http.StatusConflict, "target_not_checked"},
		{targets.ErrNotApproved, http.StatusConflict, "address_not_approved"},
		{testusers.ErrChanged, http.StatusConflict, "test_user_changed"},
		{scans.ErrLoginTest, http.StatusConflict, "login_test_not_passed"},
		{testusers.ErrNotFound, http.StatusNotFound, "not found"},
		{testusers.ErrOutdated, http.StatusConflict, "test_user_outdated"},
		{testusers.ErrUnreadable, http.StatusConflict, "credentials_unreadable"},
		{testusers.ErrExpired, http.StatusConflict, "certificate_expired"},
		{scans.ErrScanFinished, http.StatusConflict, "scan_finished"},
	}
	for _, c := range cases {
		if errors.Is(err, c.err) {
			return scanErrorResponse{status: c.status, code: c.code}, true
		}
	}
	return scanErrorResponse{}, false
}

// scanUpload is the upload of a scan, which the contract leaves unnamed.
type scanUpload = struct {
	FileName       string     `json:"file_name"`
	FilesDeletedAt *time.Time `json:"files_deleted_at,omitempty"`
	Id             uuid.UUID  `json:"id"` //nolint:revive // as generated
}

func toScanTarget(t scans.TargetCopy) *ScanTarget {
	out := ScanTarget{
		Id: t.ID, Name: t.Name, StartUrl: t.StartURL, Scope: toTargetScope(t.Scope),
		MaxRequestsPerSecond: t.MaxRequestsPerSec, AcceptInvalidCertificates: t.AcceptInvalidCerts,
	}
	a := t.Authorisation
	out.Authorisation.Id, out.Authorisation.Reference, out.Authorisation.RecordedAt = a.ID, a.Reference, a.RecordedAt
	out.Authorisation.RecordedBy = UserRef{Id: a.RecordedBy.ID, Username: a.RecordedBy.Username}
	return &out
}

func toScan(s scans.Scan) Scan {
	out := Scan{
		Id: s.ID, ProjectId: s.ProjectID, Number: int64(s.Number), Mode: ScanMode(s.Mode), Status: ScanStatus(s.Status),
		LaunchedBy: UserRef{Id: s.LaunchedBy, Username: s.LaunchedByUsername},
		CreatedAt:  s.CreatedAt, StartedAt: s.StartedAt, FinishedAt: s.FinishedAt,
		Tools: make([]ScanTool, 0, len(s.Tools)), Jobs: make([]ScanJob, 0, len(s.Jobs)),
	}
	// A white box scan has both.
	if s.Target != nil {
		out.Target, out.Intensity = toScanTarget(*s.Target), new(ScanIntensity(s.Intensity))
	}
	if s.UploadID != uuid.Nil {
		out.Upload = &scanUpload{Id: s.UploadID, FileName: s.UploadFileName, FilesDeletedAt: s.CodeDeletedAt}
	}
	if u := s.TestUser; u != nil {
		out.TestUser = &ScanTestUser{Id: u.ID, Name: u.Name, Method: SignInMethod(u.Method)}
	}
	if s.FailReason != nil {
		out.FailReason = new(ScanFailReason(*s.FailReason))
	}
	if s.CancelledBy != nil {
		ref := UserRef{Id: *s.CancelledBy}
		if s.CancelledByUsername != nil {
			ref.Username = *s.CancelledByUsername
		}
		out.CancelledBy = &ref
	}
	for _, t := range s.Tools {
		out.Tools = append(out.Tools, ScanTool(t))
	}
	for _, j := range s.Jobs {
		job := ScanJob{Tool: ScanTool(j.Tool), Status: ScanJobStatus(j.Status), StartedAt: j.StartedAt, FinishedAt: j.FinishedAt}
		if j.FailReason != nil {
			job.FailReason = new(ScanJobFailReason(*j.FailReason))
		}
		if j.Findings != nil {
			job.Findings = new(int64(*j.Findings))
		}
		job.Manifests, job.DatabaseUpdatedAt = optInt64(j.Manifests), j.DatabaseUpdatedAt
		job.Phase, job.Urls = (*ScanJobPhase)(j.Phase), optInt64(j.URLs)
		if j.StartError != nil {
			job.StartError = new(int(*j.StartError))
		}
		job.Session, job.SignInProblem = toScanSession(j.Session), toSignInProblem(j.SignIn)
		if j.FlowsIncomplete {
			job.FlowsIncomplete = &j.FlowsIncomplete
		}
		if r := j.Routes; r != nil {
			job.Routes = &struct {
				Partial  bool  `json:"partial"`
				Resolved int64 `json:"resolved"`
				Total    int64 `json:"total"`
			}{Partial: r.Partial, Resolved: int64(r.Resolved), Total: int64(r.Total)}
		}
		if j.Partial {
			job.Partial = &j.Partial
		}
		if r := j.Requests; r != nil {
			job.Requests = &struct {
				Blocked int64 `json:"blocked"`
				Sent    int64 `json:"sent"`
			}{Blocked: r.Blocked, Sent: r.Sent}
		}
		if j.Files != nil {
			job.Files = &struct {
				Errors  int64 `json:"errors"`
				Scanned int64 `json:"scanned"`
				Skipped int64 `json:"skipped"`
			}{Errors: int64(j.Files.Errored), Scanned: int64(j.Files.Scanned), Skipped: int64(j.Files.Skipped)}
		}
		out.Jobs = append(out.Jobs, job)
	}
	return out
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func toScanSession(s *engine.Session) *ScanSession {
	if s == nil {
		return nil
	}
	out := ScanSession{State: ScanSessionState(s.State), Renewals: s.Renewals, CheckedAt: optTime(s.Checked), EndsAt: optTime(s.Ends)}
	if s.Attempt > 0 {
		out.Attempt = &s.Attempt
	}
	if s.LostSeconds > 0 {
		out.LostSeconds = &s.LostSeconds
	}
	if s.Reason != "" {
		out.Reason = new(LoginTestReason(s.Reason))
	}
	return &out
}

func toSignInProblem(r *engine.Result) *ScanSignInProblem {
	if r == nil {
		return nil
	}
	out := ScanSignInProblem{Reason: LoginTestReason(r.Reason), Position: r.Index, Detail: optional(r.Detail), Url: optional(r.URL)}
	if r.Step != "" {
		out.Step = new(LoginStep(r.Step))
	}
	if r.Gateway != "" {
		out.ConnectionProblem = new(LoginTestConnectionProblem(r.Gateway))
	}
	if r.Host != nil {
		out.Host = &TargetHost{Host: r.Host.Name, Port: r.Host.Port}
	}
	return &out
}

// ListScanTools returns the tools a scan can run on this server.
func (s *Server) ListScanTools(ctx context.Context, _ ListScanToolsRequestObject) (ListScanToolsResponseObject, error) {
	tools, err := s.scans.Tools(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ScanToolInfo, 0, len(tools))
	for _, t := range tools {
		info := ScanToolInfo{Tool: ScanTool(t.Name), Mode: ScanMode(t.Mode), Available: !t.DatabaseMissing, DatabaseUpdatedAt: t.DatabaseUpdatedAt}
		if t.DatabaseMissing {
			info.Reason = new(DatabaseMissing)
		}
		if t.Required {
			info.Required = new(true)
		}
		if t.TimeLimit > 0 {
			info.TimeLimitSeconds = new(int(t.TimeLimit / time.Second))
		}
		out = append(out, info)
	}
	return ListScanTools200JSONResponse{Tools: out}, nil
}

// LaunchScan launches a scan on one of the project's uploads or targets.
func (s *Server) LaunchScan(ctx context.Context, req LaunchScanRequestObject) (LaunchScanResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return scanErrorResponse{status: http.StatusBadRequest, code: "invalid request"}, nil
	}
	l := scans.Launch{
		Mode: string(req.Body.Mode), UploadID: req.Body.UploadId, TargetID: req.Body.TargetId, TestUserID: req.Body.TestUserId, TargetVersion: req.Body.TargetVersion, TestUserVersion: req.Body.TestUserVersion, Tools: make([]string, 0, len(req.Body.Tools)),
		AcceptChanges: req.Body.AcceptDataChanges != nil && *req.Body.AcceptDataChanges,
	}
	switch {
	case req.Body.Intensity != nil:
		l.Intensity = string(*req.Body.Intensity)
	case l.Mode != scans.ModeSAST:
		l.Intensity = scans.IntensityPassive
	}
	for _, t := range req.Body.Tools {
		l.Tools = append(l.Tools, string(t))
	}
	scan, err := s.scans.Launch(ctx, p, req.ProjectId, l, requestMeta(ctx))
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return LaunchScan201JSONResponse{ScanResponseJSONResponse(toScan(scan))}, nil
}

// ListScans returns a page of a project's scans, newest first.
func (s *Server) ListScans(ctx context.Context, req ListScansRequestObject) (ListScansResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	page, err := s.scans.List(ctx, p, req.ProjectId, toScanFilter(req.Params))
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := ScanList{Scans: make([]Scan, 0, len(page.Scans)), Total: page.Total, Launchers: toLaunchers(page.Launchers)}
	for _, sc := range page.Scans {
		out.Scans = append(out.Scans, toScan(sc))
	}
	return ListScans200JSONResponse(out), nil
}

// ListAllScans returns a page of the scans of every project the caller can
// see, newest first. The service applies what that is.
func (s *Server) ListAllScans(ctx context.Context, req ListAllScansRequestObject) (ListAllScansResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Params
	page, err := s.scans.ListAll(ctx, p, r.ProjectId, toScanFilter(ListScansParams{
		Status: r.Status, Mode: r.Mode, LaunchedBy: r.LaunchedBy, Limit: r.Limit, Offset: r.Offset,
	}))
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := AllScanList{
		Scans: make([]ProjectScan, 0, len(page.Scans)), Total: page.Total, Projects: page.Projects, Launchers: toLaunchers(page.Launchers),
	}
	for _, sc := range page.Scans {
		out.Scans = append(out.Scans, toProjectScan(sc))
	}
	return ListAllScans200JSONResponse(out), nil
}

func toProjectScan(sc scans.Scan) ProjectScan {
	s := toScan(sc)
	out := ProjectScan{
		Id: s.Id, ProjectId: s.ProjectId, Number: s.Number, Mode: s.Mode, Status: s.Status, FailReason: s.FailReason,
		Upload: s.Upload, Target: s.Target, Intensity: s.Intensity, TestUser: s.TestUser, Tools: s.Tools, LaunchedBy: s.LaunchedBy, CancelledBy: s.CancelledBy,
		CreatedAt: s.CreatedAt, StartedAt: s.StartedAt, FinishedAt: s.FinishedAt, Jobs: s.Jobs,
	}
	out.Project.Id, out.Project.Name = sc.ProjectID, sc.ProjectName
	return out
}

func toLaunchers(us []scans.User) []UserRef {
	out := make([]UserRef, len(us))
	for i, u := range us {
		out[i] = UserRef{Id: u.ID, Username: u.Username}
	}
	return out
}

// toScanFilter converts parameters that the spec has already validated.
func toScanFilter(r ListScansParams) scans.Filter {
	f := scans.Filter{Statuses: values[scans.Status](r.Status), Modes: values[string](r.Mode), LaunchedBy: r.LaunchedBy, TargetID: r.TargetId}
	f.Limit, f.Offset = pageOf(r.Limit, r.Offset)
	return f
}

// pageOf converts the parameters of a page, which the spec bounds.
func pageOf(limit, offset *int) (int32, int32) {
	l, o := 50, 0
	if limit != nil {
		l = *limit
	}
	if offset != nil {
		o = *offset
	}
	return int32(l), int32(o) //nolint:gosec // bounded by the spec
}

// ListBlockedRequests returns a page of the requests of a scan that were not
// let through.
func (s *Server) ListBlockedRequests(ctx context.Context, req ListBlockedRequestsRequestObject) (ListBlockedRequestsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	limit, offset := pageOf(req.Params.Limit, req.Params.Offset)
	page, err := s.scans.BlockedRequests(ctx, p, req.ProjectId, req.ScanId, values[string](req.Params.Reason), limit, offset)
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := BlockedRequestList{
		Requests: make([]BlockedRequest, len(page.Requests)), Total: page.Total, Reasons: values[BlockedReason](&page.Reasons),
	}
	for i, r := range page.Requests {
		out.Requests[i] = BlockedRequest{Method: r.Method, Url: r.URL, Reason: BlockedReason(r.Reason), Count: r.Count}
	}
	return ListBlockedRequests200JSONResponse(out), nil
}

// ListScanRoutes returns a page of the routes that the code of a scan declares.
func (s *Server) ListScanRoutes(ctx context.Context, req ListScanRoutesRequestObject) (ListScanRoutesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	limit, offset := pageOf(req.Params.Limit, req.Params.Offset)
	page, err := s.scans.CodeRoutes(ctx, p, req.ProjectId, req.ScanId, req.Params.Resolved, limit, offset)
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := ScanRouteList{Routes: make([]ScanRoute, len(page.Routes)), Total: page.Total, State: ScanRouteListState(page.State)}
	for i, r := range page.Routes {
		one := ScanRoute{
			Method: ScanRouteMethod(r.Method), Path: r.Path, PathHidden: r.Hidden, File: r.File, Line: int64(r.Line),
			Parameters: make([]RequestParameter, len(r.Params)),
		}
		for j, p := range r.Params {
			one.Parameters[j] = RequestParameter{Name: p.Name, In: RequestParameterIn(p.Place)}
		}
		if r.Reason != "" {
			one.UnresolvedReason = new(UnresolvedRouteReason(r.Reason))
		} else if n := len(r.Code); n > 0 {
			h := r.Code[n-1]
			one.Handler = &struct {
				EndLine   int64  `json:"end_line"`
				File      string `json:"file"`
				StartLine int64  `json:"start_line"`
			}{File: h.File, StartLine: int64(h.From), EndLine: int64(h.To)}
		}
		out.Routes[i] = one
	}
	return ListScanRoutes200JSONResponse(out), nil
}

// GetScan returns one scan and its jobs.
func (s *Server) GetScan(ctx context.Context, req GetScanRequestObject) (GetScanResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	scan, err := s.scans.Get(ctx, p, req.ProjectId, req.ScanId)
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetScan200JSONResponse{ScanResponseJSONResponse(toScan(scan))}, nil
}

// CancelScan cancels a queued or running scan.
func (s *Server) CancelScan(ctx context.Context, req CancelScanRequestObject) (CancelScanResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	scan, err := s.scans.Cancel(ctx, p, req.ProjectId, req.ScanId, requestMeta(ctx))
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return CancelScan200JSONResponse{ScanResponseJSONResponse(toScan(scan))}, nil
}
