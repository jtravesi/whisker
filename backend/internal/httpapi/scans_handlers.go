package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scans"
)

// ScanService is the part of *scans.Service the handlers use. Every method
// checks the caller's access again (the authorizer checked first).
type ScanService interface {
	Tools(ctx context.Context) ([]scans.ToolInfo, error)
	Launch(ctx context.Context, p auth.Principal, projectID uuid.UUID, l scans.Launch, meta auth.RequestMeta) (scans.Scan, error)
	List(ctx context.Context, p auth.Principal, projectID uuid.UUID, limit, offset int32) ([]scans.Scan, int64, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (scans.Scan, error)
	Cancel(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, meta auth.RequestMeta) (scans.Scan, error)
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

func (e scanErrorResponse) VisitLaunchScanResponse(w http.ResponseWriter) error { return e.visit(w) }
func (e scanErrorResponse) VisitListScansResponse(w http.ResponseWriter) error  { return e.visit(w) }
func (e scanErrorResponse) VisitGetScanResponse(w http.ResponseWriter) error    { return e.visit(w) }
func (e scanErrorResponse) VisitCancelScanResponse(w http.ResponseWriter) error { return e.visit(w) }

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
		{scans.ErrScanFinished, http.StatusConflict, "scan_finished"},
	}
	for _, c := range cases {
		if errors.Is(err, c.err) {
			return scanErrorResponse{status: c.status, code: c.code}, true
		}
	}
	return scanErrorResponse{}, false
}

func toScan(s scans.Scan) Scan {
	out := Scan{
		Id: s.ID, ProjectId: s.ProjectID, Number: int64(s.Number), Mode: ScanMode(s.Mode), Status: ScanStatus(s.Status),
		LaunchedBy: UserRef{Id: s.LaunchedBy, Username: s.LaunchedByUsername},
		CreatedAt:  s.CreatedAt, StartedAt: s.StartedAt, FinishedAt: s.FinishedAt,
		Tools: make([]ScanTool, 0, len(s.Tools)), Jobs: make([]ScanJob, 0, len(s.Jobs)),
	}
	out.Upload.Id, out.Upload.FileName, out.Upload.FilesDeletedAt = s.UploadID, s.UploadFileName, s.CodeDeletedAt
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

// ListScanTools returns the tools a scan can run on this server.
func (s *Server) ListScanTools(ctx context.Context, _ ListScanToolsRequestObject) (ListScanToolsResponseObject, error) {
	tools, err := s.scans.Tools(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ScanToolInfo, 0, len(tools))
	for _, t := range tools {
		info := ScanToolInfo{Tool: ScanTool(t.Name), Available: !t.DatabaseMissing, DatabaseUpdatedAt: t.DatabaseUpdatedAt}
		if t.DatabaseMissing {
			info.Reason = new(DatabaseMissing)
		}
		out = append(out, info)
	}
	return ListScanTools200JSONResponse{Tools: out}, nil
}

// LaunchScan launches a scan on one of the project's uploads.
func (s *Server) LaunchScan(ctx context.Context, req LaunchScanRequestObject) (LaunchScanResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return scanErrorResponse{status: http.StatusBadRequest, code: "invalid request"}, nil
	}
	l := scans.Launch{Mode: string(req.Body.Mode), UploadID: req.Body.UploadId, Tools: make([]string, 0, len(req.Body.Tools))}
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
	limit, offset := 50, 0
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	if req.Params.Offset != nil {
		offset = *req.Params.Offset
	}
	list, total, err := s.scans.List(ctx, p, req.ProjectId, int32(limit), int32(offset)) //nolint:gosec // bounded by the spec (100, 100000)
	if r, ok := scanError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Scan, 0, len(list))
	for _, sc := range list {
		out = append(out, toScan(sc))
	}
	return ListScans200JSONResponse{Scans: out, Total: total}, nil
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
