package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scoring"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
	"github.com/jtravesi/whisker/backend/internal/triage"
)

// FindingService is the part of *findings.Service the handlers use. Every
// method checks the caller's access again (the authorizer checked first).
type FindingService interface {
	List(ctx context.Context, p auth.Principal, projectID uuid.UUID, f findings.Filter) (findings.Page, error)
	ListAll(ctx context.Context, p auth.Principal, projectID *uuid.UUID, f findings.Filter) (findings.Page, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (findings.Detail, error)
	Dashboard(ctx context.Context, p auth.Principal, projectID uuid.UUID) (findings.Dashboard, error)
	DashboardAll(ctx context.Context, p auth.Principal) (findings.Dashboard, error)
}

// TriageService is the part of *triage.Service the handlers use. It checks
// the caller's access again.
type TriageService interface {
	Save(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, c triage.Change, meta auth.RequestMeta) error
	SaveTexts(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, c triage.TextChange, meta auth.RequestMeta) error
	SaveScore(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, c triage.ScoreChange, meta auth.RequestMeta) error
}

// findingErrorResponse maps domain errors of the vulnerability operations.
type findingErrorResponse struct{ scanErrorResponse }

func (e findingErrorResponse) VisitListVulnerabilitiesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitListAllVulnerabilitiesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitGetProjectDashboardResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitTriageVulnerabilityResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitUpdateVulnerabilityTextsResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e findingErrorResponse) VisitAdjustVulnerabilityScoreResponse(w http.ResponseWriter) error {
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
		{triage.ErrInvalid, http.StatusBadRequest, "invalid request"},
		{triage.ErrSameVector, http.StatusBadRequest, "same_vector"},
		{triage.ErrVectorChanged, http.StatusConflict, "vector_changed"},
		{triage.ErrVersionChanged, http.StatusConflict, "cvss_version_changed"},
		{triage.ErrStatusChanged, http.StatusConflict, "status_changed"},
		{triage.ErrTextsChanged, http.StatusConflict, "texts_changed"},
		{projects.ErrArchived, http.StatusConflict, "archived"},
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
		Title: v.Title, Description: v.Description, Cwe: make([]int64, 0, len(v.CWE)), Cvss: toScores(v.CVSS31, v.CVSS40),
		Severity: Severity(v.Severity), Confidence: Confidence(f.Confidence), Location: toLocation(f), FoundAs: toAllFoundAs(v.FoundAs),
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
		Severity: v.Severity, Confidence: v.Confidence, Location: v.Location, FoundAs: v.FoundAs,
	}
	out.Project.Id, out.Project.Name, out.Project.CvssVersion = p.Project.ID, p.Project.Name, CvssVersion(p.Project.CVSSVersion)
	return out
}

// Items of a vulnerability's detail, which the contract leaves unnamed.
type (
	weakness = struct {
		Id   int64   `json:"id"`
		Name *string `json:"name,omitempty"`
	}
	attackPattern = struct {
		Id   int64  `json:"id"`
		Name string `json:"name"`
	}
)

func toVulnerabilityDetail(d findings.Detail) VulnerabilityDetail {
	v := toVulnerability(d.Vulnerability)
	out := VulnerabilityDetail{
		Id: v.Id, Status: v.Status, New: v.New, FirstScan: v.FirstScan, LastScan: v.LastScan,
		Category: v.Category, Tool: v.Tool, ToolVersion: v.ToolVersion, RuleId: v.RuleId,
		Title: v.Title, Description: v.Description, Cwe: v.Cwe, Owasp: v.Owasp, Cvss: v.Cvss,
		Severity: v.Severity, Confidence: v.Confidence, Location: v.Location, FoundAs: v.FoundAs,
		Advisories: make([]Advisory, 0, len(d.Advisories)), Occurrences: make([]Occurrence, 0, len(d.Occurrences)),
		OccurrencesTotal: d.OccurrencesTotal, Weaknesses: make([]weakness, 0, len(d.CWE)), AttackPatterns: make([]attackPattern, 0, len(d.AttackPatterns)),
		History: make([]HistoryEntry, 0, len(d.History)), HistoryTotal: d.HistoryTotal,
		Texts: ReportTexts{
			Version: d.TextsVersion, Title: toReportText(d.Texts[findings.TextTitle]), Description: toReportText(d.Texts[findings.TextDescription]),
			Impact: toReportText(d.Texts[findings.TextImpact]), Remediation: toReportText(d.Texts[findings.TextRemediation]),
			Reproduction: toReportText(d.Texts[findings.TextReproduction]),
		},
	}
	if c := d.Lead.Context; c != nil {
		out.Location.Context = &CodeContext{Before: c.Before, After: c.After, HiddenLines: make([]int64, len(c.Hidden))}
		for i, n := range c.Hidden {
			out.Location.Context.HiddenLines[i] = int64(n)
		}
	}
	if w := d.Flow; w != nil {
		flow := &DataFlow{Steps: make([]DataFlowStep, len(w.Steps)), Parameters: make([]RequestParameter, len(w.Params))}
		for i, s := range w.Steps {
			flow.Steps[i] = DataFlowStep{Kind: DataFlowStepKind(s.Kind), File: s.File, Line: int64(s.Line), Code: s.Code, Hidden: s.Hidden}
		}
		for i, p := range w.Params {
			flow.Parameters[i] = RequestParameter{Name: p.Name, In: RequestParameterIn(p.Place)}
		}
		out.Location.DataFlow = flow
	}
	if e := d.Evidence; e != nil {
		out.Evidence = &HttpEvidence{
			FoundAs: toFoundAs(e.FoundAs), Request: toHTTPMessage(e.Request), Response: toHTTPMessage(e.Response),
			Urls: e.URLs, UrlsTotal: int64(e.URLTotal),
		}
		if e.Text != "" {
			out.Evidence.Text = &e.Text
		}
		if e.SessionLost {
			out.Evidence.SessionLost = &e.SessionLost
		}
	}
	out.Adjustments.V31, out.Adjustments.V40 = toAdjustment(d.CVSS31), toAdjustment(d.CVSS40)
	for _, id := range d.CWE {
		w := weakness{Id: int64(id)}
		if name := taxonomy.CWE().Name(id); name != "" {
			w.Name = &name
		}
		out.Weaknesses = append(out.Weaknesses, w)
	}
	for _, p := range d.AttackPatterns {
		out.AttackPatterns = append(out.AttackPatterns, attackPattern{Id: int64(p.ID), Name: p.Name})
	}
	if c := d.StatusComment; c != nil {
		out.StatusComment = &StatusComment{Text: c.Text, User: toHistoryUser(c.User), At: c.At}
	}
	for _, h := range d.History {
		e := HistoryEntry{
			Kind: HistoryEntryKind(h.Kind), At: h.At, Comment: h.Comment,
			FromStatus: (*VulnerabilityStatus)(h.From), ToStatus: (*VulnerabilityStatus)(h.To),
			TextField: (*HistoryEntryTextField)(h.Text),
		}
		if c := h.Score; c != nil {
			e.CvssVersion, e.Justification = new(CvssVersion(c.Version)), c.Justification
			e.FromCvss = &HistoryScore{Vector: c.From.Vector, Score: c.From.Score}
			e.ToCvss = &HistoryScore{Vector: c.To.Vector, Score: c.To.Score}
		}
		if h.User != nil {
			e.User = new(toHistoryUser(*h.User))
		}
		if h.Scan != nil {
			e.Scan = new(toScanRef(*h.Scan))
		}
		out.History = append(out.History, e)
	}
	for _, a := range d.Advisories {
		out.Advisories = append(out.Advisories, Advisory{
			Id: a.ID, Cvss: toScores(a.CVSS31, a.CVSS40), Severity: Severity(a.Severity), FixedVersion: a.FixedVersion,
		})
	}
	for _, o := range d.Occurrences {
		item := Occurrence{Scan: toScanRef(o.Scan), Tool: ScanTool(o.Finding.Tool), New: o.New, Location: toLocation(o.Finding)}
		if o.Finding.HTTP != nil {
			item.FoundAs = new(toFoundAs(o.FoundAs))
		}
		out.Occurrences = append(out.Occurrences, item)
	}
	return out
}

func toFoundAs(name string) FoundAs {
	if name == findings.NotSignedIn {
		return FoundAs{}
	}
	return FoundAs{SignedIn: true, TestUser: &name}
}

func toAllFoundAs(names []string) []FoundAs {
	out := make([]FoundAs, len(names))
	for i, n := range names {
		out[i] = toFoundAs(n)
	}
	return out
}

func toHTTPMessage(m findings.Message) HttpMessage {
	out := HttpMessage{Text: m.Text, Cut: m.Cut}
	if m.BinaryType != "" {
		out.Binary = &struct {
			Size int64  `json:"size"`
			Type string `json:"type"`
		}{Size: m.BinarySize, Type: m.BinaryType}
	}
	return out
}

func toReportText(t findings.Text) ReportText {
	out := ReportText{Text: t.Text, Original: t.Original, EditedAt: t.At}
	if t.By != nil {
		out.EditedBy = new(toHistoryUser(*t.By))
	}
	return out
}

func toHistoryUser(u findings.User) MemberUser {
	return MemberUser{Id: u.ID, Username: u.Username, DisplayName: u.DisplayName}
}

func toScanRef(s findings.ScanRef) ScanRef { return ScanRef{Id: s.ID, Number: int64(s.Number)} }

func toScores(v31, v40 findings.Score) CVSSScores {
	return CVSSScores{V31: toScore(v31), V40: toScore(v40)}
}

func toScore(s findings.Score) CVSSScore {
	out := CVSSScore{Vector: s.Vector, Score: s.Score, Estimated: s.Estimated, Adjusted: s.Adjusted != nil}
	switch {
	case s.Estimated && s.FromSeverity:
		out.EstimatedFrom = new(PublishedSeverity)
	case s.Estimated:
		out.EstimatedFrom = new(OtherVersion)
	}
	return out
}

// toAdjustment is nil for a score that is not adjusted.
func toAdjustment(s findings.Score) *CVSSAdjustment {
	if s.Adjusted == nil {
		return nil
	}
	return &CVSSAdjustment{Original: toScore(s.Adjusted.Original), User: toHistoryUser(s.Adjusted.By), At: s.Adjusted.At}
}

func toLocation(f findings.Finding) FindingLocation {
	out := FindingLocation{
		Snippet:   f.Snippet,
		StartLine: optInt64(f.StartLine), StartColumn: optInt64(f.StartCol),
		EndLine: optInt64(f.EndLine), EndColumn: optInt64(f.EndCol),
	}
	if f.File != "" {
		out.File = &f.File
	}
	if h := f.HTTP; h != nil {
		out.Http = &struct {
			Method    string  `json:"method"`
			Parameter *string `json:"parameter,omitempty"`
			Url       string  `json:"url"` //nolint:revive // as generated
		}{Method: h.Method, Parameter: h.Param, Url: h.URL}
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
		Severities: toSeverityCounts(page.Severities), Cwes: toInt64s(page.CWEs), FoundAs: toAllFoundAs(page.FoundAs),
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
		ScanId: r.ScanId, Q: r.Q, Severity: r.Severity, Cvss: r.Cvss, Status: r.Status, Category: r.Category, Tool: r.Tool, Mode: r.Mode,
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

// GetDashboard counts the vulnerabilities of every project the caller can see.
func (s *Server) GetDashboard(ctx context.Context, _ GetDashboardRequestObject) (GetDashboardResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	d, err := s.findings.DashboardAll(ctx, p)
	if err != nil {
		return nil, err
	}
	return GetDashboard200JSONResponse(toDashboard(d)), nil
}

// GetProjectDashboard counts the vulnerabilities of one project.
func (s *Server) GetProjectDashboard(ctx context.Context, req GetProjectDashboardRequestObject) (GetProjectDashboardResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	d, err := s.findings.Dashboard(ctx, p, req.ProjectId)
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetProjectDashboard200JSONResponse(toDashboard(d)), nil
}

// Items of the dashboard, which the contract leaves unnamed.
type (
	owaspCount = struct {
		Code  OWASPCode `json:"code"`
		Count int64     `json:"count"`
		Name  string    `json:"name"`
	}
	modeCount = struct {
		Count int64    `json:"count"`
		Mode  ScanMode `json:"mode"`
	}
	statusCount = struct {
		Count  int64               `json:"count"`
		Status VulnerabilityStatus `json:"status"`
	}
	toolCount = struct {
		Count int64    `json:"count"`
		Tool  ScanTool `json:"tool"`
	}
)

func toDashboard(d findings.Dashboard) Dashboard {
	out := Dashboard{
		Projects: d.Projects, HasFinishedScan: d.HasFinishedScan, Owasp: make([]owaspCount, 0, len(d.OWASP)),
		Modes: make([]modeCount, 0, len(d.Modes)), Tools: make([]toolCount, 0, len(d.Tools)), Statuses: make([]statusCount, 0, len(findings.Statuses)),
	}
	n := toSeverityCounts(d.Severities)
	out.Severities.Critical, out.Severities.High, out.Severities.Medium = n.Critical, n.High, n.Medium
	out.Severities.Low, out.Severities.None = n.Low, n.None
	for _, c := range d.OWASP {
		out.Owasp = append(out.Owasp, owaspCount{Code: OWASPCode(strings.TrimSuffix(c.ID, owaspYear)), Name: c.Name, Count: c.Count})
	}
	for _, c := range d.Modes {
		out.Modes = append(out.Modes, modeCount{Mode: ScanMode(c.Mode), Count: c.Count})
	}
	for _, c := range d.Tools {
		out.Tools = append(out.Tools, toolCount{Tool: ScanTool(c.Tool), Count: c.Count})
	}
	for _, st := range findings.Statuses {
		out.Statuses = append(out.Statuses, statusCount{Status: VulnerabilityStatus(st), Count: d.Statuses[st]})
	}
	return out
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

// values converts a parameter that takes several.
func values[To, From ~string](from *[]From) []To {
	if from == nil {
		return nil
	}
	out := make([]To, len(*from))
	for i, v := range *from {
		out[i] = To(v)
	}
	return out
}

// owaspYear ends the category IDs stored; the API's codes leave it out.
const owaspYear = ":2025"

// foundAsUser goes before the name of a test user in the found_as parameter.
const foundAsUser = "user:"

// toFilter converts parameters that the spec has already validated.
func toFilter(r ListVulnerabilitiesParams) findings.Filter {
	f := findings.Filter{
		ScanID: r.ScanId, Severities: values[findings.Severity](r.Severity), Statuses: values[string](r.Status),
		Categories: values[string](r.Category), Tools: values[string](r.Tool), OWASP: values[string](r.Owasp),
		Modes: values[string](r.Mode), New: r.New != nil && *r.New,
	}
	if r.FoundAs != nil {
		for _, who := range *r.FoundAs {
			// The rest is "nobody".
			name, _ := strings.CutPrefix(who, foundAsUser)
			if name == who {
				name = findings.NotSignedIn
			}
			f.FoundAs = append(f.FoundAs, name)
		}
	}
	f.Limit, f.Offset = pageOf(r.Limit, r.Offset)
	if r.Q != nil {
		f.Query = *r.Q
	}
	if r.Cvss != nil {
		f.CVSS = new(cvssRanges[*r.Cvss])
	}
	if r.Cwe != nil {
		f.CWEs = *r.Cwe
	}
	for i := range f.OWASP {
		f.OWASP[i] += owaspYear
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

// TriageVulnerability changes the status of a vulnerability, comments on it,
// or both. It does not return the vulnerability: a failed read would look like
// a change that was not saved.
func (s *Server) TriageVulnerability(ctx context.Context, req TriageVulnerabilityRequestObject) (TriageVulnerabilityResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	c := triage.Change{Seen: string(req.Body.SeenStatus), Status: string(req.Body.Status)}
	if req.Body.Comment != nil {
		c.Comment = *req.Body.Comment
	}
	err = s.triage.Save(ctx, p, req.ProjectId, req.VulnerabilityId, c, requestMeta(ctx))
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return TriageVulnerability204Response{}, nil
}

// UpdateVulnerabilityTexts edits or restores the texts reports show. Like
// TriageVulnerability, it returns nothing.
func (s *Server) UpdateVulnerabilityTexts(ctx context.Context, req UpdateVulnerabilityTextsRequestObject) (UpdateVulnerabilityTextsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	c := triage.TextChange{Version: req.Body.Version, Texts: req.Body.Texts}
	err = s.triage.SaveTexts(ctx, p, req.ProjectId, req.VulnerabilityId, c, requestMeta(ctx))
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return UpdateVulnerabilityTexts204Response{}, nil
}

// AdjustVulnerabilityScore adjusts or restores the CVSS vector. Like
// TriageVulnerability, it returns nothing.
func (s *Server) AdjustVulnerabilityScore(ctx context.Context, req AdjustVulnerabilityScoreRequestObject) (AdjustVulnerabilityScoreResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	c := triage.ScoreChange{Version: string(req.Body.CvssVersion), Seen: req.Body.SeenVector, Vector: req.Body.Vector}
	if req.Body.Justification != nil {
		c.Justification = *req.Body.Justification
	}
	err = s.triage.SaveScore(ctx, p, req.ProjectId, req.VulnerabilityId, c, requestMeta(ctx))
	if r, ok := findingError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return AdjustVulnerabilityScore204Response{}, nil
}

// ScoreVector calculates the score of a vector, for the CVSS editor.
func (s *Server) ScoreVector(_ context.Context, req ScoreVectorRequestObject) (ScoreVectorResponseObject, error) {
	version, score, err := scoring.Base(req.Params.Vector)
	if err != nil {
		return ScoreVector400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	}
	return ScoreVector200JSONResponse{
		Version: CvssVersion(version), Vector: score.Vector, Score: score.Score, Severity: Severity(findings.Rating(score.Score)),
	}, nil
}
