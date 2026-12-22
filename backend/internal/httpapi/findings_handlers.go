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
	List(ctx context.Context, p auth.Principal, projectID uuid.UUID, scanID *uuid.UUID, limit, offset int32) ([]findings.Vulnerability, int64, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (findings.Detail, error)
}

// findingErrorResponse maps domain errors of the vulnerability operations.
type findingErrorResponse struct{ scanErrorResponse }

func (e findingErrorResponse) VisitListVulnerabilitiesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitGetVulnerabilityResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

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

func toVulnerability(v findings.Vulnerability) Vulnerability {
	f := v.Lead
	out := Vulnerability{
		Id: v.ID, Status: VulnerabilityStatus(v.Status), New: v.New, FirstScan: toScanRef(v.First), LastScan: toScanRef(v.Last),
		Category: FindingCategory(f.Category), Tool: ScanTool(f.Tool), ToolVersion: f.ToolVersion, RuleId: f.RuleID,
		Title: f.Title, Description: f.Description, Cwe: make([]int64, 0, len(v.CWE)), Cvss: toScores(f.CVSS31, f.CVSS40),
		Severity: Severity(f.Severity), Confidence: Confidence(f.Confidence), Location: toLocation(f),
	}
	for _, c := range v.CWE {
		out.Cwe = append(out.Cwe, int64(c))
	}
	if f.OWASP != nil {
		out.Owasp = &struct {
			Id   string `json:"id"`
			Name string `json:"name"`
		}{Id: f.OWASP.ID, Name: f.OWASP.Name}
	}
	return out
}

func toVulnerabilityDetail(d findings.Detail) VulnerabilityDetail {
	v := toVulnerability(d.Vulnerability)
	out := VulnerabilityDetail{
		Id: v.Id, Status: v.Status, New: v.New, FirstScan: v.FirstScan, LastScan: v.LastScan,
		Category: v.Category, Tool: v.Tool, ToolVersion: v.ToolVersion, RuleId: v.RuleId,
		Title: v.Title, Description: v.Description, Cwe: v.Cwe, Owasp: v.Owasp, Cvss: v.Cvss,
		Severity: v.Severity, Confidence: v.Confidence, Location: v.Location,
		Advisories: make([]Advisory, 0, len(d.Advisories)), Occurrences: make([]Occurrence, 0, len(d.Occurrences)),
		OccurrencesTotal: d.OccurrencesTotal,
	}
	for _, a := range d.Advisories {
		out.Advisories = append(out.Advisories, Advisory{
			Id: a.ID, Cvss: toScores(a.CVSS31, a.CVSS40), Severity: Severity(a.Severity), FixedVersion: a.FixedVersion,
		})
	}
	for _, o := range d.Occurrences {
		out.Occurrences = append(out.Occurrences, Occurrence{
			Scan: toScanRef(o.Scan), Tool: ScanTool(o.Finding.Tool), New: o.New, Location: toLocation(o.Finding),
		})
	}
	return out
}

func toScanRef(s findings.ScanRef) ScanRef { return ScanRef{Id: s.ID, Number: int64(s.Number)} }

func toScores(v31, v40 findings.Score) CVSSScores {
	return CVSSScores{
		V31: CVSSScore{Vector: v31.Vector, Score: v31.Score, Estimated: v31.Estimated},
		V40: CVSSScore{Vector: v40.Vector, Score: v40.Score, Estimated: v40.Estimated},
	}
}

func toLocation(f findings.Finding) FindingLocation {
	out := FindingLocation{
		File: f.File, Snippet: f.Snippet,
		StartLine: optInt64(f.StartLine), StartColumn: optInt64(f.StartCol),
		EndLine: optInt64(f.EndLine), EndColumn: optInt64(f.EndCol),
	}
	if d := f.Dependency; d != nil {
		out.Dependency = &struct {
			Ecosystem        string  `json:"ecosystem"`
			FixedVersion     *string `json:"fixed_version,omitempty"`
			InstalledVersion string  `json:"installed_version"`
			Package          string  `json:"package"`
		}{Ecosystem: d.Ecosystem, FixedVersion: d.FixedVersion, InstalledVersion: d.InstalledVersion, Package: d.Package}
	}
	if f.SecretType != nil {
		out.Secret = &struct {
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

// ListVulnerabilities returns a page of the project's open vulnerabilities,
// or of those a scan found, most severe first.
func (s *Server) ListVulnerabilities(ctx context.Context, req ListVulnerabilitiesRequestObject) (ListVulnerabilitiesResponseObject, error) {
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
	list, total, err := s.findings.List(ctx, p, req.ProjectId, req.Params.ScanId, int32(limit), int32(offset)) //nolint:gosec // bounded by the spec (100, 100000)
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Vulnerability, 0, len(list))
	for _, v := range list {
		out = append(out, toVulnerability(v))
	}
	return ListVulnerabilities200JSONResponse{Vulnerabilities: out, Total: total}, nil
}

// GetVulnerability returns one vulnerability with its occurrences.
func (s *Server) GetVulnerability(ctx context.Context, req GetVulnerabilityRequestObject) (GetVulnerabilityResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	d, err := s.findings.Get(ctx, p, req.ProjectId, req.VulnerabilityId)
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetVulnerability200JSONResponse(toVulnerabilityDetail(d)), nil
}
