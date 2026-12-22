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
	List(ctx context.Context, p auth.Principal, projectID uuid.UUID, f findings.Filter) (findings.Page, error)
	ListAll(ctx context.Context, p auth.Principal, projectID *uuid.UUID, f findings.Filter) (findings.Page, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (findings.Detail, error)
}

// findingErrorResponse maps domain errors of the vulnerability operations.
type findingErrorResponse struct{ scanErrorResponse }

func (e findingErrorResponse) VisitListVulnerabilitiesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitListAllVulnerabilitiesResponse(w http.ResponseWriter) error {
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
		{findings.ErrInvalidQuery, http.StatusBadRequest, "invalid request"},
		{findings.ErrScanNeedsProject, http.StatusBadRequest, "invalid request"},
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

func toProjectVulnerability(p findings.Vulnerability) ProjectVulnerability {
	v := toVulnerability(p)
	out := ProjectVulnerability{
		Id: v.Id, Status: v.Status, New: v.New, FirstScan: v.FirstScan, LastScan: v.LastScan,
		Category: v.Category, Tool: v.Tool, ToolVersion: v.ToolVersion, RuleId: v.RuleId,
		Title: v.Title, Description: v.Description, Cwe: v.Cwe, Owasp: v.Owasp, Cvss: v.Cvss,
		Severity: v.Severity, Confidence: v.Confidence, Location: v.Location,
	}
	out.Project.Id, out.Project.Name, out.Project.CvssVersion = p.Project.ID, p.Project.Name, CvssVersion(p.Project.CVSSVersion)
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

// ListVulnerabilities returns a page of the project's vulnerabilities that
// match the filters, most severe first.
func (s *Server) ListVulnerabilities(ctx context.Context, req ListVulnerabilitiesRequestObject) (ListVulnerabilitiesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	page, err := s.findings.List(ctx, p, req.ProjectId, toFilter(req.Params))
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := VulnerabilityList{
		Vulnerabilities: make([]Vulnerability, 0, len(page.Vulnerabilities)), Total: page.Total,
		Severities: toSeverityCounts(page.Severities), Cwes: toInt64s(page.CWEs),
	}
	for _, v := range page.Vulnerabilities {
		out.Vulnerabilities = append(out.Vulnerabilities, toVulnerability(v))
	}
	return ListVulnerabilities200JSONResponse(out), nil
}

// ListAllVulnerabilities returns a page of the vulnerabilities of every
// project the caller can see. The service applies what that is.
func (s *Server) ListAllVulnerabilities(ctx context.Context, req ListAllVulnerabilitiesRequestObject) (ListAllVulnerabilitiesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Params
	page, err := s.findings.ListAll(ctx, p, r.ProjectId, toFilter(ListVulnerabilitiesParams{
		ScanId: r.ScanId, Q: r.Q, Severity: r.Severity, Cvss: r.Cvss, Status: r.Status, Category: r.Category, Tool: r.Tool,
		Cwe: r.Cwe, Owasp: r.Owasp, New: r.New, Limit: r.Limit, Offset: r.Offset,
	}))
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := AllVulnerabilityList{
		Vulnerabilities: make([]ProjectVulnerability, 0, len(page.Vulnerabilities)), Total: page.Total,
		Projects: page.Projects, CvssVersions: make([]CvssVersion, 0, len(page.CVSSVersions)),
		Severities: toSeverityCounts(page.Severities), Cwes: toInt64s(page.CWEs),
	}
	for _, v := range page.Vulnerabilities {
		out.Vulnerabilities = append(out.Vulnerabilities, toProjectVulnerability(v))
	}
	for _, v := range page.CVSSVersions {
		out.CvssVersions = append(out.CvssVersions, CvssVersion(v))
	}
	return ListAllVulnerabilities200JSONResponse(out), nil
}

func toSeverityCounts(n map[findings.Severity]int64) SeverityCounts {
	return SeverityCounts{
		Critical: n[findings.SeverityCritical], High: n[findings.SeverityHigh], Medium: n[findings.SeverityMedium],
		Low: n[findings.SeverityLow], None: n[findings.SeverityNone],
	}
}

func toInt64s(ns []int32) []int64 {
	out := make([]int64, len(ns))
	for i, n := range ns {
		out[i] = int64(n)
	}
	return out
}

var cvssRanges = map[CVSSRange]findings.Range{
	"9.0-10": {Min: 9.0, Max: 10}, "7.0-8.9": {Min: 7.0, Max: 8.9}, "4.0-6.9": {Min: 4.0, Max: 6.9}, "0.1-3.9": {Min: 0.1, Max: 3.9},
}

// toFilter converts parameters that the spec has already validated.
func toFilter(r ListVulnerabilitiesParams) findings.Filter {
	f := findings.Filter{
		ScanID: r.ScanId, Severity: (*findings.Severity)(r.Severity), Category: (*string)(r.Category), Tool: (*string)(r.Tool), CWE: r.Cwe,
		New: r.New != nil && *r.New, Limit: 50,
	}
	if r.Q != nil {
		f.Query = *r.Q
	}
	if r.Cvss != nil {
		f.CVSS = new(cvssRanges[*r.Cvss])
	}
	if r.Status != nil {
		f.Status = string(*r.Status)
	}
	if r.Owasp != nil {
		f.OWASP = new(string(*r.Owasp) + ":2025")
	}
	if r.Limit != nil {
		f.Limit = int32(*r.Limit) //nolint:gosec // bounded by the spec (100)
	}
	if r.Offset != nil {
		f.Offset = int32(*r.Offset) //nolint:gosec // bounded by the spec (100000)
	}
	return f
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
