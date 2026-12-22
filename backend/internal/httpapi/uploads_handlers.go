package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/uploads"
)

// UploadService is the part of *uploads.Service the handlers use. Every
// method checks the caller's access again (the authorizer checked first).
type UploadService interface {
	Create(ctx context.Context, p auth.Principal, projectID uuid.UUID, fileName string, declaredSize int64, body io.Reader, meta auth.RequestMeta) (uploads.Upload, error)
	List(ctx context.Context, p auth.Principal, projectID uuid.UUID, limit, offset int32) ([]uploads.Upload, int64, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (uploads.Upload, error)
	DeleteProjectCode(ctx context.Context, p auth.Principal, projectID uuid.UUID, meta auth.RequestMeta) (uploads.DeletedCode, error)
	CodeSummary(ctx context.Context, p auth.Principal, projectID uuid.UUID) (uploads.CodeSummary, error)
}

// uploadErrorResponse implements the response interfaces of every upload
// operation, so domain errors are mapped in one place (uploadError).
type uploadErrorResponse struct {
	status int
	code   string
}

func (e uploadErrorResponse) visit(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	return json.NewEncoder(w).Encode(Error{Error: e.code})
}

func (e uploadErrorResponse) VisitUploadCodeResponse(w http.ResponseWriter) error { return e.visit(w) }
func (e uploadErrorResponse) VisitListCodeUploadsResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e uploadErrorResponse) VisitGetCodeUploadResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e uploadErrorResponse) VisitDeleteProjectCodeResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e uploadErrorResponse) VisitGetProjectCodeResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

func uploadError(err error) (uploadErrorResponse, bool) {
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, http.StatusNotFound, "not found"},
		{uploads.ErrNotFound, http.StatusNotFound, "not found"},
		{projects.ErrForbidden, http.StatusForbidden, "forbidden"},
		{projects.ErrArchived, http.StatusConflict, "archived"},
		{uploads.ErrUnsupported, http.StatusBadRequest, "unsupported_archive"},
		{uploads.ErrIncomplete, http.StatusBadRequest, "invalid request"},
		{uploads.ErrInvalidFileName, http.StatusBadRequest, "invalid request"},
		{uploads.ErrTooLarge, http.StatusRequestEntityTooLarge, "too_large"},
		{uploads.ErrBusy, http.StatusTooManyRequests, "busy"},
		{uploads.ErrStorageFull, http.StatusServiceUnavailable, "storage_full"},
	}
	for _, c := range cases {
		if errors.Is(err, c.err) {
			return uploadErrorResponse{status: c.status, code: c.code}, true
		}
	}
	return uploadErrorResponse{}, false
}

func toCodeUpload(u uploads.Upload) CodeUpload {
	out := CodeUpload{
		Id: u.ID, ProjectId: u.ProjectID, FileName: u.FileName, Size: u.Size, Sha256: u.SHA256,
		Format: CodeUploadFormat(u.Format), Status: CodeUploadStatus(u.Status),
		UploadedBy: UserRef{Id: u.UploadedBy, Username: u.UploadedByUsername}, CreatedAt: u.CreatedAt,
		FilesDeletedAt: u.FilesDeletedAt,
	}
	if u.RejectReason != nil {
		reason := CodeUploadRejectReason(*u.RejectReason)
		out.RejectReason = &reason
	}
	if e := u.Extracted; e != nil {
		ext := CodeExtraction{Files: e.Files, Bytes: e.Bytes}
		ext.Skipped.Symlinks = int64(e.Skipped.Symlinks)
		ext.Skipped.Hardlinks = int64(e.Skipped.Hardlinks)
		ext.Skipped.Special = int64(e.Skipped.Special)
		out.Extracted = &ext
	}
	return out
}

// UploadCode stores an uploaded archive, streamed from the request body.
func (s *Server) UploadCode(ctx context.Context, req UploadCodeRequestObject) (UploadCodeResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return uploadErrorResponse{status: http.StatusBadRequest, code: "invalid request"}, nil
	}
	u, err := s.uploads.Create(ctx, p, req.ProjectId, req.Params.Filename, declaredSize(ctx), req.Body, requestMeta(ctx))
	if r, ok := uploadError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return UploadCode201JSONResponse(toCodeUpload(u)), nil
}

// ListCodeUploads returns a page of a project's uploads.
func (s *Server) ListCodeUploads(ctx context.Context, req ListCodeUploadsRequestObject) (ListCodeUploadsResponseObject, error) {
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
	list, total, err := s.uploads.List(ctx, p, req.ProjectId, int32(limit), int32(offset)) //nolint:gosec // bounded by the spec (100, 100000)
	if r, ok := uploadError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]CodeUpload, 0, len(list))
	for _, u := range list {
		out = append(out, toCodeUpload(u))
	}
	return ListCodeUploads200JSONResponse{Uploads: out, Total: total}, nil
}

// GetCodeUpload returns one upload and its status.
func (s *Server) GetCodeUpload(ctx context.Context, req GetCodeUploadRequestObject) (GetCodeUploadResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.uploads.Get(ctx, p, req.ProjectId, req.UploadId)
	if r, ok := uploadError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetCodeUpload200JSONResponse(toCodeUpload(u)), nil
}

// DeleteProjectCode deletes all of a project's uploaded code.
func (s *Server) DeleteProjectCode(ctx context.Context, req DeleteProjectCodeRequestObject) (DeleteProjectCodeResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	n, err := s.uploads.DeleteProjectCode(ctx, p, req.ProjectId, requestMeta(ctx))
	if r, ok := uploadError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return DeleteProjectCode200JSONResponse{Deleted: n.Deleted, InUse: n.InUse}, nil
}

// GetProjectCode reports the project's stored code and the upload limits.
func (s *Server) GetProjectCode(ctx context.Context, req GetProjectCodeRequestObject) (GetProjectCodeResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	c, err := s.uploads.CodeSummary(ctx, p, req.ProjectId)
	if r, ok := uploadError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetProjectCode200JSONResponse{
		Archives: c.Archives, Bytes: c.Bytes,
		RetentionDays: int32(c.RetentionDays), MaxArchiveBytes: c.MaxArchiveBytes, //nolint:gosec // CODE_RETENTION_DAYS is at most 3650
	}, nil
}
