package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// FindingService is the part of *findings.Service the handlers use. Every
// method checks the caller's access again (the authorizer checked first).
type FindingService interface {
	ListForScan(ctx context.Context, p auth.Principal, projectID, scanID uuid.UUID, limit, offset int32) ([]findings.Finding, int64, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (findings.Finding, error)
}

// findingErrorResponse maps domain errors of the finding operations.
type findingErrorResponse struct{ scanErrorResponse }

func (e findingErrorResponse) VisitListScanFindingsResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitGetFindingResponse(w http.ResponseWriter) error { return e.visit(w) }

func findingError(err error) (findingErrorResponse, bool) {
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, http.StatusNotFound, "not found"},
		{findings.ErrNotFound, http.StatusNotFound, "not found"},
		{findings.ErrScanNotFound, http.StatusNotFound, "not found"},
		{projects.ErrForbidden, http.StatusForbidden, "forbidden"},
	}
	for _, c := range cases {
		if errors.Is(err, c.err) {
			return findingErrorResponse{scanErrorResponse{status: c.status, code: c.code}}, true
		}
	}
	return findingErrorResponse{}, false
}

func toFinding(f findings.Finding) Finding {
	out := Finding{
		Id: f.ID, ScanId: f.ScanID, Category: FindingCategory(f.Category), Tool: ScanTool(f.Tool), ToolVersion: f.ToolVersion, RuleId: f.RuleID,
		Title: f.Title, Description: f.Description, Cwe: make([]int64, 0, len(f.CWE)),
		Severity: Severity(f.Severity), Confidence: Confidence(f.Confidence), CreatedAt: f.CreatedAt,
	}
	for _, c := range f.CWE {
		out.Cwe = append(out.Cwe, int64(c))
	}
	out.Cvss.V31 = CVSSScore{Vector: f.CVSS31.Vector, Score: f.CVSS31.Score, Estimated: f.CVSS31.Estimated}
	out.Cvss.V40 = CVSSScore{Vector: f.CVSS40.Vector, Score: f.CVSS40.Score, Estimated: f.CVSS40.Estimated}
	if f.OWASP != nil {
		out.Owasp = &struct {
			Id   string `json:"id"`
			Name string `json:"name"`
		}{Id: f.OWASP.ID, Name: f.OWASP.Name}
	}
	out.Location.File, out.Location.Snippet = f.File, f.Snippet
	out.Location.StartLine, out.Location.StartColumn = optInt64(f.StartLine), optInt64(f.StartCol)
	out.Location.EndLine, out.Location.EndColumn = optInt64(f.EndLine), optInt64(f.EndCol)
	if d := f.Dependency; d != nil {
		out.Location.Dependency = &struct {
			Ecosystem        string  `json:"ecosystem"`
			FixedVersion     *string `json:"fixed_version,omitempty"`
			InstalledVersion string  `json:"installed_version"`
			Package          string  `json:"package"`
		}{Ecosystem: d.Ecosystem, FixedVersion: d.FixedVersion, InstalledVersion: d.InstalledVersion, Package: d.Package}
	}
	if f.SecretType != nil {
		out.Location.Secret = &struct {
			Type string `json:"type"`
		}{Type: *f.SecretType}
	}
	return out
}

func optInt64(n *int32) *int64 {
	if n == nil {
		return nil
	}
	return new(int64(*n))
}

// ListScanFindings returns a page of a scan's findings, most severe first.
func (s *Server) ListScanFindings(ctx context.Context, req ListScanFindingsRequestObject) (ListScanFindingsResponseObject, error) {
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
	list, total, err := s.findings.ListForScan(ctx, p, req.ProjectId, req.ScanId, int32(limit), int32(offset)) //nolint:gosec // bounded by the spec (100, 100000)
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(list))
	for _, f := range list {
		out = append(out, toFinding(f))
	}
	return ListScanFindings200JSONResponse{Findings: out, Total: total}, nil
}

// GetFinding returns one finding.
func (s *Server) GetFinding(ctx context.Context, req GetFindingRequestObject) (GetFindingResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	f, err := s.findings.Get(ctx, p, req.ProjectId, req.FindingId)
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetFinding200JSONResponse(toFinding(f)), nil
}
