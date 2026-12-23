package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
	"github.com/jtravesi/whisker/backend/internal/triage"
)

// fakeFindings implements FindingService for HTTP tests and records the
// last filter requested.
type fakeFindings struct {
	mu      sync.Mutex
	err     error
	filter  findings.Filter
	project *uuid.UUID // of ListAll
}

// fakeTriage records the last change.
type fakeTriage struct {
	mu     sync.Mutex
	err    error
	id     uuid.UUID
	change triage.Change
	texts  triage.TextChange
}

func (f *fakeTriage) SaveTexts(_ context.Context, _ auth.Principal, _, id uuid.UUID, c triage.TextChange, _ auth.RequestMeta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.id, f.texts = id, c
	return f.err
}

func (f *fakeTriage) Save(_ context.Context, _ auth.Principal, _, id uuid.UUID, c triage.Change, _ auth.RequestMeta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.id, f.change = id, c
	return f.err
}

func cannedFinding(scanID uuid.UUID) findings.Finding {
	return findings.Finding{
		ID: uuid.New(), ScanID: scanID, Category: "sast", Tool: "opengrep", ToolVersion: "2.2.0", RuleID: "py-code-injection-eval",
		Title: "Code evaluated from a variable", Description: "Desc", CWE: []int{95},
		OWASP:    &findings.OWASP{ID: "A05:2025", Name: "Injection"},
		CVSS31:   findings.Score{Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: 9.8},
		CVSS40:   findings.Score{Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Score: 9.3},
		Severity: findings.SeverityCritical, Confidence: "medium",
		File: "app/views.py", StartLine: new(int32(12)), StartCol: new(int32(5)), EndLine: new(int32(12)), EndCol: new(int32(20)),
		Snippet: new(`eval("<script>" + x)`), CreatedAt: time.Now(),
	}
}

func cannedVulnerability(lead findings.Finding) findings.Vulnerability {
	return findings.Vulnerability{
		ID: uuid.New(), Status: findings.StatusOpen, New: true, Lead: lead, CWE: []int{95, 94},
		Title: lead.Title, Description: lead.Description,
		First: findings.ScanRef{ID: uuid.New(), Number: 3}, Last: findings.ScanRef{ID: lead.ScanID, Number: 5},
	}
}

func (f *fakeFindings) List(_ context.Context, _ auth.Principal, _ uuid.UUID, filter findings.Filter) (findings.Page, error) {
	f.mu.Lock()
	f.filter = filter
	f.mu.Unlock()
	return findings.Page{
		Vulnerabilities: []findings.Vulnerability{cannedVulnerability(cannedFinding(uuid.New()))}, Total: 7,
		Severities: map[findings.Severity]int64{"critical": 1, "high": 2, "medium": 3, "low": 4, "none": 5}, CWEs: []int32{79, 95},
	}, f.err
}

func (f *fakeFindings) ListAll(ctx context.Context, p auth.Principal, project *uuid.UUID, filter findings.Filter) (findings.Page, error) {
	page, err := f.List(ctx, p, uuid.Nil, filter)
	f.mu.Lock()
	f.project = project
	f.mu.Unlock()
	page.Vulnerabilities[0].Project = findings.Project{ID: uuid.New(), Name: "webshop", CVSSVersion: "3.1"}
	page.Projects, page.CVSSVersions = 3, []string{"3.1", "4.0"}
	return page, err
}

func (f *fakeFindings) Get(_ context.Context, _ auth.Principal, _, _ uuid.UUID) (findings.Detail, error) {
	v := cannedVulnerability(cannedFinding(uuid.New()))
	return findings.Detail{
		Vulnerability: v, AttackPatterns: []taxonomy.AttackPattern{{ID: 35, Name: "Leverage Executable Code", Level: "Detailed"}},
		Occurrences: []findings.Occurrence{{Scan: v.Last, Finding: v.Lead}}, OccurrencesTotal: 120,
		StatusComment: &findings.Comment{Text: "<i>why</i>", User: findings.User{ID: uuid.New(), Username: "ana", DisplayName: "Ana"}, At: time.Now()},
		History: []findings.HistoryEntry{
			{Kind: "status", At: time.Now(), User: &findings.User{Username: "ana"}, From: new("open"), To: new("accepted-risk"), Comment: new("<i>why</i>")},
			{Kind: "found", At: time.Now(), Scan: &v.First},
		}, HistoryTotal: 102, TextsVersion: 4,
		Texts: map[string]findings.Text{
			"title":  {Text: "<b>Mine</b>", Original: "Theirs", By: &findings.User{Username: "ana"}, At: new(time.Now())},
			"impact": {Text: "Bad"},
		},
	}, f.err
}

func (w *projectWorld) vulnerabilitiesPath() string {
	return "/api/v1/projects/" + w.project.String() + "/vulnerabilities"
}

func TestListVulnerabilities(t *testing.T) {
	w := newProjectWorld(t)
	scan := uuid.New()
	rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"?limit=10&offset=20&scan_id="+scan.String(), "", w.as("viewer")...)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if want := (findings.Filter{ScanID: &scan, Limit: 10, Offset: 20}); !reflect.DeepEqual(w.ff.filter, want) {
		t.Errorf("filter %+v", w.ff.filter)
	}
	var list VulnerabilityList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || list.Total != 7 || len(list.Vulnerabilities) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if list.Severities != (SeverityCounts{Critical: 1, High: 2, Medium: 3, Low: 4, None: 5}) || !slices.Equal(list.Cwes, []int64{79, 95}) {
		t.Errorf("counts %+v, CWEs %v", list.Severities, list.Cwes)
	}
	v := list.Vulnerabilities[0]
	if v.Status != Open || !v.New || v.FirstScan.Number != 3 || v.LastScan.Number != 5 ||
		v.Tool != Opengrep || v.RuleId != "py-code-injection-eval" || !slices.Equal(v.Cwe, []int64{95, 94}) ||
		v.Owasp == nil || v.Owasp.Id != "A05:2025" || v.Owasp.Name != "Injection" || v.Cvss.V31.Score != 9.8 ||
		v.Cvss.V40.Vector == "" || v.Severity != SeverityCritical || v.Confidence != ConfidenceMedium || v.Location.File != "app/views.py" ||
		*v.Location.StartLine != 12 || *v.Location.StartColumn != 5 || *v.Location.EndColumn != 20 ||
		v.Category != FindingCategorySast || v.Location.Dependency != nil || v.Location.Secret != nil {
		t.Fatalf("vulnerability: %+v", v)
	}
	// The snippet is JSON text, never markup the API renders.
	if *v.Location.Snippet != `eval("<script>" + x)` || strings.Contains(rec.Body.String(), "<script>") {
		t.Errorf("snippet not escaped in JSON: %s", rec.Body)
	}

	rec = serve(w.h, http.MethodGet, w.vulnerabilitiesPath(), "", w.as("viewer")...)
	if rec.Code != http.StatusOK || !reflect.DeepEqual(w.ff.filter, findings.Filter{Limit: 50}) {
		t.Errorf("defaults: %d, %+v", rec.Code, w.ff.filter)
	}
	rec = serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"?q=a%25%20b&severity=none&cvss=7.0-8.9&status=open&status=fixed&category=sca&category=sast&tool=trivy-sca&tool=opengrep&cwe=79&cwe=89&owasp=A05&owasp=A10&new=true", "", w.as("viewer")...)
	want := findings.Filter{
		Query: "a% b", Severities: []findings.Severity{"none"}, CVSS: &findings.Range{Min: 7, Max: 8.9}, Statuses: []string{"open", "fixed"},
		Categories: []string{"sca", "sast"},
		Tools:      []string{"trivy-sca", "opengrep"}, CWEs: []int32{79, 89}, OWASP: []string{"A05:2025", "A10:2025"}, New: true, Limit: 50,
	}
	if rec.Code != http.StatusOK || !reflect.DeepEqual(w.ff.filter, want) {
		t.Errorf("filters: %d, %+v", rec.Code, w.ff.filter)
	}
	for _, query := range []string{
		"?limit=101", "?limit=0", "?offset=-1", "?scan_id=1", "?q=" + strings.Repeat("a", 201), "?severity=info", "?cvss=0-10", "?status=wontfix",
		"?category=dast", "?tool=zap", "?cwe=0", "?cwe=x", "?cwe=2147483648", "?owasp=A11", "?new=maybe",
		"?severity=high&severity=info", "?severity=high,low", "?severity=", "?status=all", "?status=open&status=active", "?cwe=79&cwe=x",
		"?severity=high" + strings.Repeat("&severity=high", 5), "?status=open" + strings.Repeat("&status=open", 5),
		"?category=sca" + strings.Repeat("&category=sca", 3), "?tool=opengrep" + strings.Repeat("&tool=opengrep", 3),
		"?owasp=A01" + strings.Repeat("&owasp=A01", 10), "?cwe=79" + strings.Repeat("&cwe=79", 50),
	} {
		if rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+query, "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, rec.Code)
		}
	}
}

func TestListAllVulnerabilities(t *testing.T) {
	w := newProjectWorld(t)
	const path = "/api/v1/vulnerabilities"
	rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...)
	var list AllVulnerabilityList
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || list.Total != 7 || list.Projects != 3 ||
		!slices.Equal(list.CvssVersions, []CvssVersion{"3.1", "4.0"}) || list.Severities.Medium != 3 || !slices.Equal(list.Cwes, []int64{79, 95}) ||
		len(list.Vulnerabilities) != 1 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	v := list.Vulnerabilities[0]
	if v.Project.Name != "webshop" || v.Project.CvssVersion != "3.1" || v.Title != "Code evaluated from a variable" || !v.New ||
		v.FirstScan.Number != 3 || v.Location.File != "app/views.py" || v.Severity != SeverityCritical || len(v.Cwe) != 2 || v.Owasp == nil {
		t.Errorf("vulnerability: %+v", v)
	}
	if w.ff.project != nil || !reflect.DeepEqual(w.ff.filter, findings.Filter{Limit: 50}) {
		t.Errorf("defaults: %v, %+v", w.ff.project, w.ff.filter)
	}

	project, scan := uuid.New(), uuid.New()
	rec = serve(w.h, http.MethodGet, path+"?project_id="+project.String()+"&scan_id="+scan.String()+
		"&q=a%25%20b&severity=none&cvss=7.0-8.9&status=open&status=fixed&category=sca&category=sast&tool=trivy-sca&tool=opengrep&cwe=79&cwe=89&owasp=A05&owasp=A10&new=true&limit=10&offset=20", "", w.as("viewer")...)
	want := findings.Filter{
		ScanID: &scan, Query: "a% b", Severities: []findings.Severity{"none"}, CVSS: &findings.Range{Min: 7, Max: 8.9}, Statuses: []string{"open", "fixed"},
		Categories: []string{"sca", "sast"},
		Tools:      []string{"trivy-sca", "opengrep"}, CWEs: []int32{79, 89}, OWASP: []string{"A05:2025", "A10:2025"}, New: true, Limit: 10, Offset: 20,
	}
	if rec.Code != http.StatusOK || w.ff.project == nil || *w.ff.project != project || !reflect.DeepEqual(w.ff.filter, want) {
		t.Errorf("filters: %d, %v, %+v", rec.Code, w.ff.project, w.ff.filter)
	}
	for _, query := range []string{"?limit=101", "?offset=-1", "?project_id=webshop", "?severity=info", "?severity=high&severity=info", "?q=" + strings.Repeat("a", 201)} {
		if rec := serve(w.h, http.MethodGet, path+query, "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, rec.Code)
		}
	}
	for err, status := range map[error]int{
		projects.ErrNotFound: 404, findings.ErrScanNotFound: 404, findings.ErrScanNeedsProject: 400, findings.ErrInvalidQuery: 400, errors.New("db on fire"): 500,
	} {
		w.ff.err = err
		if rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...); rec.Code != status {
			t.Errorf("%v: %d", err, rec.Code)
		}
	}
}

func TestGetVulnerability(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
	var v VulnerabilityDetail
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &v) != nil || v.Title != "Code evaluated from a variable" ||
		v.Advisories == nil || len(v.Advisories) != 0 || v.OccurrencesTotal != 120 || len(v.Occurrences) != 1 ||
		v.Occurrences[0].Scan.Number != 5 || v.Occurrences[0].Tool != Opengrep || v.Occurrences[0].Location.File != "app/views.py" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if w := v.Weaknesses; len(w) != 2 || w[0].Id != 95 || w[0].Name == nil || !strings.Contains(*w[0].Name, "Directives") || w[1].Id != 94 {
		t.Errorf("weaknesses: %+v", w)
	}
	if a := v.AttackPatterns; len(a) != 1 || a[0].Id != 35 || a[0].Name != "Leverage Executable Code" {
		t.Errorf("attack patterns: %+v", a)
	}
}

func TestVulnerabilityHistory(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
	var v VulnerabilityDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v.HistoryTotal != 102 || len(v.History) != 2 || v.StatusComment == nil ||
		v.StatusComment.Text != "<i>why</i>" || v.StatusComment.User.DisplayName != "Ana" || strings.Contains(rec.Body.String(), "<i>") {
		t.Fatalf("%v %s", err, rec.Body)
	}
	if h := v.History[0]; h.Kind != "status" || h.User == nil || h.User.Username != "ana" || h.Scan != nil || *h.FromStatus != "open" || *h.ToStatus != "accepted-risk" || *h.Comment != "<i>why</i>" {
		t.Errorf("status: %+v", h)
	}
	if h := v.History[1]; h.Kind != "found" || h.User != nil || h.Scan == nil || h.Scan.Number != 3 || h.FromStatus != nil || h.Comment != nil {
		t.Errorf("found: %+v", h)
	}
}

func TestTriageVulnerability(t *testing.T) {
	w := newProjectWorld(t)
	id := uuid.New()
	path := w.vulnerabilitiesPath() + "/" + id.String() + "/triage"
	rec := serve(w.h, http.MethodPost, path, `{"seen_status":"open","status":"false-positive","comment":"Test code"}`, w.as("analyst")...)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if want := (triage.Change{Seen: "open", Status: "false-positive", Comment: "Test code"}); w.ft.change != want || w.ft.id != id {
		t.Errorf("change %+v of %s", w.ft.change, w.ft.id)
	}
	for _, body := range []string{
		``, `{}`, `{"status":"fixed"}`, `{"seen_status":"open"}`, `{"seen_status":"open","status":"active"}`, `{"seen_status":"open","status":"fixed","user":"x"}`,
		`{"seen_status":"open","status":"fixed","comment":"` + strings.Repeat("a", 2001) + `"}`,
	} {
		if rec := serve(w.h, http.MethodPost, path, body, w.as("analyst")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%.60s: %d", body, rec.Code)
		}
	}
	const valid = `{"seen_status":"open","status":"fixed"}`
	for err, want := range map[error]struct {
		status int
		code   string
	}{
		triage.ErrStatusChanged: {409, "status_changed"}, projects.ErrArchived: {409, "archived"}, triage.ErrInvalid: {400, "invalid request"},
		findings.ErrNotFound: {404, "not found"}, projects.ErrForbidden: {403, "forbidden"}, errors.New("db on fire"): {500, "internal error"},
	} {
		w.ft.err = err
		if rec := serve(w.h, http.MethodPost, path, valid, w.as("analyst")...); rec.Code != want.status || errorCode(t, rec) != want.code {
			t.Errorf("%v: %d %s", err, rec.Code, rec.Body)
		}
	}
	if rec := serve(w.h, http.MethodPost, path, valid); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", rec.Code)
	}
	if rec := serve(w.h, http.MethodPost, path, valid, withCookie("tok-analyst")); rec.Code != http.StatusForbidden {
		t.Errorf("without a CSRF token: %d", rec.Code)
	}
}

func TestReportTexts(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
	var v VulnerabilityDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v.Texts.Version != 4 || strings.Contains(rec.Body.String(), "<b>Mine") {
		t.Fatalf("%v %s", err, rec.Body)
	}
	if x := v.Texts.Title; x.Text != "<b>Mine</b>" || x.Original != "Theirs" || x.EditedBy == nil || x.EditedBy.Username != "ana" || x.EditedAt == nil {
		t.Errorf("title: %+v", x)
	}
	if x := v.Texts.Impact; x.Text != "Bad" || x.EditedBy != nil || x.EditedAt != nil {
		t.Errorf("impact: %+v", x)
	}
}

func TestUpdateVulnerabilityTexts(t *testing.T) {
	w := newProjectWorld(t)
	id := uuid.New()
	path := w.vulnerabilitiesPath() + "/" + id.String() + "/texts"
	rec := serve(w.h, http.MethodPatch, path, `{"version":3,"texts":{"title":"Mine","impact":"","remediation":null}}`, w.as("analyst")...)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	// Null, which restores, is not the same as empty.
	if want := (triage.TextChange{Version: 3, Texts: map[string]*string{"title": new("Mine"), "impact": new(""), "remediation": nil}}); !reflect.DeepEqual(w.ft.texts, want) || w.ft.id != id {
		t.Errorf("change %+v of %s", w.ft.texts, w.ft.id)
	}
	for _, body := range []string{
		``, `{}`, `{"version":1}`, `{"texts":{"title":"x"}}`, `{"version":1,"texts":{}}`, `{"version":1,"texts":{"title":5}}`, `{"version":1,"texts":{"title":"x"},"user":"x"}`,
		`{"version":1,"texts":{"impact":"` + strings.Repeat("a", 10001) + `"}}`, `{"version":1,"texts":{"a":"","b":"","c":"","d":"","e":"","f":""}}`,
	} {
		if rec := serve(w.h, http.MethodPatch, path, body, w.as("analyst")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%.60s: %d", body, rec.Code)
		}
	}
	// The longest texts fit in a request, escaped or not.
	long := strings.Repeat("\\ud83d\\ude00", 10000)
	if rec := serve(w.h, http.MethodPatch, path, `{"version":1,"texts":{"description":"`+long+`","impact":"`+long+`","remediation":"`+long+`","reproduction":"`+long+`"}}`, w.as("analyst")...); rec.Code != http.StatusNoContent {
		t.Errorf("longest: %d %s", rec.Code, rec.Body)
	}
	const valid = `{"version":1,"texts":{"title":"x"}}`
	for err, want := range map[error]struct {
		status int
		code   string
	}{
		triage.ErrTextsChanged: {409, "texts_changed"}, projects.ErrArchived: {409, "archived"}, triage.ErrInvalid: {400, "invalid request"},
		findings.ErrNotFound: {404, "not found"}, projects.ErrForbidden: {403, "forbidden"}, errors.New("db on fire"): {500, "internal error"},
	} {
		w.ft.err = err
		if rec := serve(w.h, http.MethodPatch, path, valid, w.as("analyst")...); rec.Code != want.status || errorCode(t, rec) != want.code {
			t.Errorf("%v: %d %s", err, rec.Code, rec.Body)
		}
	}
	if rec := serve(w.h, http.MethodPatch, path, valid); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", rec.Code)
	}
	if rec := serve(w.h, http.MethodPatch, path, valid, withCookie("tok-analyst")); rec.Code != http.StatusForbidden {
		t.Errorf("without a CSRF token: %d", rec.Code)
	}
}

func TestVulnerabilitiesNeedASession(t *testing.T) {
	w := newProjectWorld(t)
	for _, path := range []string{"/api/v1/vulnerabilities", w.vulnerabilitiesPath(), w.vulnerabilitiesPath() + "/" + uuid.NewString()} {
		if rec := serve(w.h, http.MethodGet, path, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
}

func TestFindingErrors(t *testing.T) {
	w := newProjectWorld(t)
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, 404, "not found"},
		{findings.ErrScanNotFound, 404, "not found"},
		{findings.ErrNotFound, 404, "not found"},
		{findings.ErrInvalidQuery, 400, "invalid request"},
		{projects.ErrForbidden, 403, "forbidden"},
		{errors.New("db on fire"), 500, "internal error"},
	}
	for _, c := range cases {
		w.ff.err = c.err
		rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath(), "", w.as("viewer")...)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("list %v: %d %q", c.err, rec.Code, errorCode(t, rec))
		}
		rec = serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("get %v: %d %q", c.err, rec.Code, errorCode(t, rec))
		}
	}
}

func TestFindingLocations(t *testing.T) {
	sca := cannedFinding(uuid.New())
	sca.Category, sca.Tool, sca.CVSS40.Estimated = "sca", "trivy-sca", true
	sca.StartLine, sca.StartCol, sca.EndLine, sca.EndCol, sca.Snippet = nil, nil, nil, nil, nil
	sca.Dependency = &findings.Dependency{Package: "lodash", InstalledVersion: "4.17.15", Ecosystem: "npm"}
	f := toVulnerability(cannedVulnerability(sca))
	d := f.Location.Dependency
	if f.Category != FindingCategorySca || f.Tool != TrivySca || !f.Cvss.V40.Estimated || f.Cvss.V31.Estimated || f.Location.StartLine != nil ||
		f.Location.Snippet != nil || d == nil || d.Package != "lodash" || d.InstalledVersion != "4.17.15" || d.Ecosystem != "npm" || d.FixedVersion != nil {
		t.Fatalf("got %+v", f)
	}
	secret := cannedFinding(uuid.New())
	secret.Category, secret.Snippet, secret.StartCol, secret.EndCol, secret.SecretType = "secrets", nil, nil, nil, new("npm access token")
	if f := toVulnerability(cannedVulnerability(secret)); f.Location.Secret == nil || f.Location.Secret.Type != "npm access token" || *f.Location.StartLine != 12 || f.Location.Snippet != nil {
		t.Fatalf("got %+v", f)
	}
}

func TestAdvisories(t *testing.T) {
	d := toVulnerabilityDetail(findings.Detail{Vulnerability: cannedVulnerability(cannedFinding(uuid.New())), Advisories: []findings.Advisory{
		{ID: "CVE-2020-8203", CVSS31: findings.Score{Score: 7.4}, CVSS40: findings.Score{Score: 9.1, Estimated: true}, Severity: findings.SeverityCritical, FixedVersion: new("4.17.19")},
		{ID: "CVE-2020-28500", Severity: findings.SeverityMedium},
	}})
	a := d.Advisories
	if len(a) != 2 || a[0].Id != "CVE-2020-8203" || a[0].Cvss.V31.Score != 7.4 || !a[0].Cvss.V40.Estimated || a[0].Severity != SeverityCritical ||
		*a[0].FixedVersion != "4.17.19" || a[1].FixedVersion != nil {
		t.Fatalf("got %+v", a)
	}
}
