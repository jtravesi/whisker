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
	score  triage.ScoreChange
}

func (f *fakeTriage) SaveScore(_ context.Context, _ auth.Principal, _, id uuid.UUID, c triage.ScoreChange, _ auth.RequestMeta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.id, f.score = id, c
	return f.err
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
		Title: "Code Injection", Description: "Desc", CWE: []int{95},
		OWASP:    &findings.OWASP{ID: "A05:2025", Name: "Injection"},
		CVSS31:   findings.Score{Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: 9.8},
		CVSS40:   findings.Score{Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Score: 9.3},
		Severity: findings.SeverityCritical, Confidence: "medium",
		File: "app/views.py", StartLine: new(int32(12)), StartCol: new(int32(5)), EndLine: new(int32(12)), EndCol: new(int32(20)),
		Snippet: new(`eval("<script>" + x)`), CreatedAt: time.Now(),
		Context: &findings.CodeContext{Before: []string{"<b>", ""}, After: []string{}, Hidden: []int32{11}},
	}
}

func cannedVulnerability(lead findings.Finding) findings.Vulnerability {
	return findings.Vulnerability{
		ID: uuid.New(), Status: findings.StatusOpen, New: true, Lead: lead, CWE: []int{95, 94},
		Title: lead.Title, Description: lead.Description, CVSS31: lead.CVSS31, CVSS40: lead.CVSS40, Severity: lead.Severity,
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
		FoundAs: []string{findings.NotSignedIn, "Ana"},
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
		Flow: &findings.Flow{
			Steps:  []findings.FlowStep{{Kind: "source", File: "app/in.py", Line: 3, Hidden: true}, {Kind: "sink", File: "app/views.py", Line: 12, Code: "<b>"}},
			Params: []findings.FlowParam{{Name: "q", Place: "query"}},
		},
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

func (f *fakeFindings) Dashboard(context.Context, auth.Principal, uuid.UUID) (findings.Dashboard, error) {
	return findings.Dashboard{
		Projects: 1, HasFinishedScan: true, Severities: map[findings.Severity]int64{"critical": 1, "high": 2, "medium": 3, "low": 4, "none": 5},
		Statuses: map[string]int64{"open": 14, "confirmed": 1, "fixed": 6},
		OWASP:    []findings.OWASPCount{{OWASP: findings.OWASP{ID: "A05:2025", Name: "Injection"}, Count: 9}},
		Tools:    []findings.ToolCount{{Tool: "trivy-sca", Count: 15}},
		Modes:    []findings.ModeCount{{Mode: "sast", Count: 10}, {Mode: "black_box", Count: 5}},
	}, f.err
}

func (f *fakeFindings) DashboardAll(context.Context, auth.Principal) (findings.Dashboard, error) {
	return findings.Dashboard{}, f.err
}

func TestDashboards(t *testing.T) {
	w := newProjectWorld(t)
	const all = "/api/v1/dashboard"
	one := "/api/v1/projects/" + w.project.String() + "/dashboard"
	for path, want := range map[string]string{
		one: `{"has_finished_scan":true,"modes":[{"count":10,"mode":"sast"},{"count":5,"mode":"black_box"}],"owasp":[{"code":"A05","count":9,"name":"Injection"}],"projects":1,` +
			`"severities":{"critical":1,"high":2,"low":4,"medium":3,"none":5},"statuses":[{"count":14,"status":"open"},{"count":1,"status":"confirmed"},` +
			`{"count":0,"status":"false-positive"},{"count":0,"status":"accepted-risk"},{"count":6,"status":"fixed"}],"tools":[{"count":15,"tool":"trivy-sca"}]}`,
		// Nothing to count: empty lists, never null.
		all: `{"has_finished_scan":false,"modes":[],"owasp":[],"projects":0,"severities":{"critical":0,"high":0,"low":0,"medium":0,"none":0},` +
			`"statuses":[{"count":0,"status":"open"},{"count":0,"status":"confirmed"},{"count":0,"status":"false-positive"},` +
			`{"count":0,"status":"accepted-risk"},{"count":0,"status":"fixed"}],"tools":[]}`,
	} {
		if rec := serve(w.h, http.MethodGet, path, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without a session: %d", path, rec.Code)
		}
		if rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
			t.Errorf("%s: %d\n got %s\nwant %s", path, rec.Code, rec.Body, want)
		}
	}
	w.ff.err = projects.ErrNotFound
	if rec := serve(w.h, http.MethodGet, one, "", w.as("viewer")...); rec.Code != http.StatusNotFound {
		t.Errorf("not found: %d", rec.Code)
	}
	w.ff.err = errors.New("db on fire")
	for _, path := range []string{all, one} {
		if rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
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
	if f := list.FoundAs; len(f) != 2 || f[0].SignedIn || f[0].TestUser != nil || !f[1].SignedIn || *f[1].TestUser != "Ana" {
		t.Errorf("found as %+v", f)
	}
	v := list.Vulnerabilities[0]
	if v.Status != Open || !v.New || v.FirstScan.Number != 3 || v.LastScan.Number != 5 ||
		v.Tool != Opengrep || v.RuleId != "py-code-injection-eval" || !slices.Equal(v.Cwe, []int64{95, 94}) ||
		v.Owasp == nil || v.Owasp.Id != "A05:2025" || v.Owasp.Name != "Injection" || v.Cvss.V31.Score != 9.8 ||
		v.Cvss.V40.Vector == "" || v.Severity != SeverityCritical || v.Confidence != ConfidenceMedium || v.Location.File == nil || *v.Location.File != "app/views.py" ||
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
	rec = serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"?q=a%25%20b&severity=none&cvss=7.0-8.9&status=open&status=fixed&category=sca&category=sast&category=dast&tool=trivy-sca&tool=opengrep&tool=zap&cwe=79&cwe=89&owasp=A05&owasp=A10&new=true&mode=gray_box&mode=sast&mode=white_box&found_as=nobody&found_as=user%3AAna+%26+Co", "", w.as("viewer")...)
	want := findings.Filter{
		Query: "a% b", Severities: []findings.Severity{"none"}, CVSS: &findings.Range{Min: 7, Max: 8.9}, Statuses: []string{"open", "fixed"},
		Categories: []string{"sca", "sast", "dast"},
		Tools:      []string{"trivy-sca", "opengrep", "zap"}, CWEs: []int32{79, 89}, OWASP: []string{"A05:2025", "A10:2025"}, New: true, Limit: 50,
		Modes: []string{"gray_box", "sast", "white_box"}, FoundAs: []string{findings.NotSignedIn, "Ana & Co"},
	}
	if rec.Code != http.StatusOK || !reflect.DeepEqual(w.ff.filter, want) {
		t.Errorf("filters: %d, %+v", rec.Code, w.ff.filter)
	}
	for _, query := range []string{
		"?limit=101", "?limit=0", "?offset=-1", "?scan_id=1", "?q=" + strings.Repeat("a", 201), "?severity=info", "?cvss=0-10", "?status=wontfix",
		"?category=iast", "?tool=nuclei", "?cwe=0", "?cwe=x", "?cwe=2147483648", "?owasp=A11", "?new=maybe",
		"?severity=high&severity=info", "?severity=high,low", "?severity=", "?status=all", "?status=open&status=active", "?cwe=79&cwe=x",
		"?severity=high" + strings.Repeat("&severity=high", 5), "?status=open" + strings.Repeat("&status=open", 5),
		"?category=sca" + strings.Repeat("&category=sca", 4), "?tool=opengrep" + strings.Repeat("&tool=opengrep", 4),
		"?owasp=A01" + strings.Repeat("&owasp=A01", 10), "?cwe=79" + strings.Repeat("&cwe=79", 50),
		"?mode=dast", "?mode=sast" + strings.Repeat("&mode=sast", 4), "?found_as=Ana", "?found_as=user:", "?found_as=user:" + strings.Repeat("a", 65),
		"?found_as=nobody" + strings.Repeat("&found_as=nobody", 50),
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
	if v.Project.Name != "webshop" || v.Project.CvssVersion != "3.1" || v.Title != "Code Injection" || !v.New ||
		v.FirstScan.Number != 3 || v.Location.File == nil || *v.Location.File != "app/views.py" || v.Severity != SeverityCritical || len(v.Cwe) != 2 || v.Owasp == nil {
		t.Errorf("vulnerability: %+v", v)
	}
	if w.ff.project != nil || !reflect.DeepEqual(w.ff.filter, findings.Filter{Limit: 50}) {
		t.Errorf("defaults: %v, %+v", w.ff.project, w.ff.filter)
	}

	project, scan := uuid.New(), uuid.New()
	rec = serve(w.h, http.MethodGet, path+"?project_id="+project.String()+"&scan_id="+scan.String()+
		"&q=a%25%20b&severity=none&cvss=7.0-8.9&status=open&status=fixed&category=sca&category=sast&tool=trivy-sca&tool=opengrep&cwe=79&cwe=89&owasp=A05&owasp=A10&new=true&mode=black_box&limit=10&offset=20", "", w.as("viewer")...)
	want := findings.Filter{
		ScanID: &scan, Query: "a% b", Severities: []findings.Severity{"none"}, CVSS: &findings.Range{Min: 7, Max: 8.9}, Statuses: []string{"open", "fixed"},
		Categories: []string{"sca", "sast"},
		Tools:      []string{"trivy-sca", "opengrep"}, CWEs: []int32{79, 89}, OWASP: []string{"A05:2025", "A10:2025"}, New: true, Limit: 10, Offset: 20,
		Modes: []string{"black_box"},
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
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &v) != nil || v.Title != "Code Injection" ||
		v.Advisories == nil || len(v.Advisories) != 0 || v.OccurrencesTotal != 120 || len(v.Occurrences) != 1 ||
		v.Occurrences[0].Scan.Number != 5 || v.Occurrences[0].Tool != Opengrep || v.Occurrences[0].Location.File == nil || *v.Occurrences[0].Location.File != "app/views.py" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if c := v.Location.Context; c == nil || !slices.Equal(c.Before, []string{"<b>", ""}) || c.After == nil || len(c.After) != 0 ||
		!slices.Equal(c.HiddenLines, []int64{11}) || strings.Contains(rec.Body.String(), "<b>") {
		t.Errorf("lines around: %+v", c)
	}
	if w := v.Location.DataFlow; w == nil || len(w.Steps) != 2 || w.Steps[0] != (DataFlowStep{Kind: "source", File: "app/in.py", Line: 3, Hidden: true}) ||
		w.Steps[1] != (DataFlowStep{Kind: "sink", File: "app/views.py", Line: 12, Code: "<b>"}) || !slices.Equal(w.Parameters, []RequestParameter{{Name: "q", In: "query"}}) {
		t.Errorf("path of the value: %+v", w)
	}
	if v.Occurrences[0].Location.Context != nil {
		t.Error("an occurrence has the lines around")
	}
	if list := serve(w.h, http.MethodGet, w.vulnerabilitiesPath(), "", w.as("viewer")...); list.Code != http.StatusOK || strings.Contains(list.Body.String(), `"context"`) {
		t.Errorf("list: %d %s", list.Code, list.Body)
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

// adjustedFindings has a vulnerability whose 4.0 score was adjusted.
type adjustedFindings struct{ fakeFindings }

func (f *adjustedFindings) Get(ctx context.Context, p auth.Principal, project, id uuid.UUID) (findings.Detail, error) {
	d, err := f.fakeFindings.Get(ctx, p, project, id)
	original, user := d.CVSS40, findings.User{ID: uuid.New(), Username: "ana", DisplayName: "Ana"}
	d.CVSS40 = findings.Score{Vector: "CVSS:4.0/new", Score: 5.1, Adjusted: &findings.Adjustment{Original: original, By: user, At: time.Now()}}
	d.Severity = findings.SeverityMedium
	d.History = []findings.HistoryEntry{
		{Kind: "score_ended", At: time.Now(), Scan: &d.Last, Score: &findings.ScoreChange{Version: "3.1", From: d.CVSS31, To: d.CVSS31}},
		{Kind: "score_adjusted", At: time.Now(), User: &user, Score: &findings.ScoreChange{Version: "4.0", From: original, To: d.CVSS40, Justification: new("<i>why</i>")}},
	}
	return d, err
}

func TestAdjustedScore(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+"/"+uuid.NewString(), "", w.as("viewer")...)
	var v VulnerabilityDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v.Cvss.V40.Adjusted || v.Adjustments.V31 != nil || v.Adjustments.V40 != nil {
		t.Fatalf("not adjusted: %v %s", err, rec.Body)
	}
	d, err := (&adjustedFindings{}).Get(t.Context(), auth.Principal{}, uuid.Nil, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	v = toVulnerabilityDetail(d)
	if v.Cvss.V31.Adjusted || !v.Cvss.V40.Adjusted || v.Cvss.V40.Score != 5.1 || v.Severity != SeverityMedium || v.Adjustments.V31 != nil {
		t.Errorf("scores: %+v, %+v", v.Cvss, v.Adjustments)
	}
	if a := v.Adjustments.V40; a == nil || a.Original.Score != 9.3 || a.Original.Adjusted || a.User.Username != "ana" || a.At.IsZero() {
		t.Errorf("adjustment: %+v", a)
	}
	if h := v.History[0]; h.Kind != ScoreEnded || h.User != nil || h.Scan == nil || *h.CvssVersion != "3.1" || h.Justification != nil {
		t.Errorf("ended: %+v", h)
	}
	if h := v.History[1]; h.Kind != ScoreAdjusted || h.FromCvss.Score != 9.3 || h.ToCvss.Vector != "CVSS:4.0/new" || *h.Justification != "<i>why</i>" || h.Comment != nil {
		t.Errorf("adjusted: %+v", h)
	}
}

func TestAdjustVulnerabilityScore(t *testing.T) {
	w := newProjectWorld(t)
	id := uuid.New()
	path := w.vulnerabilitiesPath() + "/" + id.String() + "/score"
	const valid = `{"cvss_version":"4.0","seen_vector":"CVSS:4.0/a","vector":"CVSS:4.0/b","justification":"Internal"}`
	rec := serve(w.h, http.MethodPost, path, valid, w.as("analyst")...)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if want := (triage.ScoreChange{Version: "4.0", Seen: "CVSS:4.0/a", Vector: new("CVSS:4.0/b"), Justification: "Internal"}); !reflect.DeepEqual(w.ft.score, want) || w.ft.id != id {
		t.Errorf("change %+v of %s", w.ft.score, w.ft.id)
	}
	rec = serve(w.h, http.MethodPost, path, `{"cvss_version":"3.1","seen_vector":"CVSS:3.1/a","vector":null}`, w.as("analyst")...)
	if want := (triage.ScoreChange{Version: "3.1", Seen: "CVSS:3.1/a"}); rec.Code != http.StatusNoContent || !reflect.DeepEqual(w.ft.score, want) {
		t.Errorf("restore: %d %+v", rec.Code, w.ft.score)
	}
	long := strings.Repeat("a", 2001)
	for _, body := range []string{
		``, `{}`, `{"cvss_version":"4.0","seen_vector":"a"}`, `{"cvss_version":"4.0","vector":null}`, `{"seen_vector":"a","vector":null}`,
		`{"cvss_version":"3.0","seen_vector":"a","vector":null}`, `{"cvss_version":"4.0","seen_vector":null,"vector":null}`,
		`{"cvss_version":"4.0","seen_vector":"a","vector":null,"score":1}`, `{"cvss_version":"4.0","seen_vector":"a","vector":"` + long + `"}`,
		`{"cvss_version":"4.0","seen_vector":"a","vector":"b","justification":""}`, `{"cvss_version":"4.0","seen_vector":"a","vector":"b","justification":"` + long + `"}`,
	} {
		if rec := serve(w.h, http.MethodPost, path, body, w.as("analyst")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%.80s: %d", body, rec.Code)
		}
	}
	for err, want := range map[error]struct {
		status int
		code   string
	}{
		triage.ErrVectorChanged: {409, "vector_changed"}, triage.ErrVersionChanged: {409, "cvss_version_changed"}, projects.ErrArchived: {409, "archived"},
		triage.ErrInvalid: {400, "invalid request"}, triage.ErrSameVector: {400, "same_vector"},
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
}

func TestScoreVector(t *testing.T) {
	w := newProjectWorld(t)
	const path = "/api/v1/cvss?vector="
	for vector, want := range map[string]ScoredVector{
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": {Version: "4.0", Score: 9.3, Severity: "critical"},
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":                    {Version: "3.1", Score: 0, Severity: "none"},
	} {
		rec := serve(w.h, http.MethodGet, path+vector, "", w.as("outsider")...)
		want.Vector = vector
		var got ScoredVector
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK || got != want {
			t.Errorf("%s: %d %s", vector, rec.Code, rec.Body)
		}
	}
	for _, vector := range []string{
		"", "x", "CVSS:4.0/AV:N", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X", strings.Repeat("a", 201),
	} {
		if rec := serve(w.h, http.MethodGet, path+vector, "", w.as("viewer")...); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "CVSS:") {
			t.Errorf("%.60s: %d %s", vector, rec.Code, rec.Body)
		}
	}
	if rec := serve(w.h, http.MethodGet, path+"x", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", rec.Code)
	}
}

func TestEstimatedFrom(t *testing.T) {
	for want, s := range map[CVSSScoreEstimatedFrom]findings.Score{
		"": {FromSeverity: true}, OtherVersion: {Estimated: true}, PublishedSeverity: {Estimated: true, FromSeverity: true},
	} {
		if got := toScore(s).EstimatedFrom; (got == nil) != (want == "") || (got != nil && *got != want) {
			t.Errorf("%+v: %v", s, got)
		}
	}
}

func TestVulnerabilityOfTargetShape(t *testing.T) {
	lead := cannedFinding(uuid.New())
	lead.Category, lead.Tool, lead.File, lead.StartLine, lead.StartCol, lead.EndLine, lead.EndCol, lead.Snippet = "dast", "zap", "", nil, nil, nil, nil, nil
	lead.Context = nil
	lead.HTTP = &findings.HTTP{Method: "GET", URL: "http://a.example/<b>", Param: new("q")}
	v := cannedVulnerability(lead)
	v.FoundAs = []string{findings.NotSignedIn, "Ana"}
	out := toVulnerabilityDetail(findings.Detail{Vulnerability: v, Occurrences: []findings.Occurrence{{Finding: lead}, {Finding: lead, FoundAs: "Ana"}}, Evidence: &findings.Evidence{
		FoundAs: "Ana",
		Request: findings.Message{Text: "GET /"}, Response: findings.Message{Text: "HTTP/1.1 200", Cut: true, BinaryType: "image/png", BinarySize: 9},
		URLs: []string{"http://a.example/<b>"}, URLTotal: 600, SessionLost: true,
	}})
	b, err := json.Marshal(struct {
		L FindingLocation
		E *HttpEvidence
		F []FoundAs
		O []*FoundAs
	}{out.Location, out.Evidence, out.FoundAs, []*FoundAs{out.Occurrences[0].FoundAs, out.Occurrences[1].FoundAs}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"L":{"http":{"method":"GET","parameter":"q","url":"http://a.example/\u003cb\u003e"}},` +
		`"E":{"found_as":{"signed_in":true,"test_user":"Ana"},"request":{"cut":false,"text":"GET /"},"response":{"binary":{"size":9,"type":"image/png"},"cut":true,"text":"HTTP/1.1 200"},` +
		`"session_lost":true,"urls":["http://a.example/\u003cb\u003e"],"urls_total":600},` +
		`"F":[{"signed_in":false},{"signed_in":true,"test_user":"Ana"}],"O":[{"signed_in":false},{"signed_in":true,"test_user":"Ana"}]}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	if out.Category != FindingCategoryDast || out.Tool != Zap {
		t.Errorf("%s by %s", out.Category, out.Tool)
	}
	// Code has an empty list, never null, and occurrences without it.
	code := toVulnerabilityDetail(findings.Detail{Vulnerability: cannedVulnerability(cannedFinding(uuid.New())), Occurrences: []findings.Occurrence{{Finding: cannedFinding(uuid.New())}}})
	if code.FoundAs == nil || len(code.FoundAs) != 0 || code.Occurrences[0].FoundAs != nil {
		t.Errorf("of code: %+v, %+v", code.FoundAs, code.Occurrences)
	}
}
