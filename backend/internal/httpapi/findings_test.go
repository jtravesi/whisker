package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// fakeFindings implements FindingService for HTTP tests and records the
// last page and scan requested.
type fakeFindings struct {
	mu            sync.Mutex
	err           error
	limit, offset int32
	scan          *uuid.UUID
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
		First: findings.ScanRef{ID: uuid.New(), Number: 3}, Last: findings.ScanRef{ID: lead.ScanID, Number: 5},
	}
}

func (f *fakeFindings) List(_ context.Context, _ auth.Principal, _ uuid.UUID, scan *uuid.UUID, limit, offset int32) ([]findings.Vulnerability, int64, error) {
	f.mu.Lock()
	f.limit, f.offset, f.scan = limit, offset, scan
	f.mu.Unlock()
	return []findings.Vulnerability{cannedVulnerability(cannedFinding(uuid.New()))}, 7, f.err
}

func (f *fakeFindings) Get(_ context.Context, _ auth.Principal, _, _ uuid.UUID) (findings.Detail, error) {
	v := cannedVulnerability(cannedFinding(uuid.New()))
	return findings.Detail{
		Vulnerability: v, Occurrences: []findings.Occurrence{{Scan: v.Last, Finding: v.Lead}}, OccurrencesTotal: 120,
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
	if w.ff.limit != 10 || w.ff.offset != 20 || w.ff.scan == nil || *w.ff.scan != scan {
		t.Errorf("page %d/%d of scan %v", w.ff.limit, w.ff.offset, w.ff.scan)
	}
	var list VulnerabilityList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || list.Total != 7 || len(list.Vulnerabilities) != 1 {
		t.Fatalf("list: %+v %v", list, err)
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
	if rec.Code != http.StatusOK || w.ff.limit != 50 || w.ff.offset != 0 || w.ff.scan != nil {
		t.Errorf("defaults: %d, %d/%d of scan %v", rec.Code, w.ff.limit, w.ff.offset, w.ff.scan)
	}
	for _, query := range []string{"?limit=101", "?limit=0", "?offset=-1", "?scan_id=1"} {
		if rec := serve(w.h, http.MethodGet, w.vulnerabilitiesPath()+query, "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, rec.Code)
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
}

func TestVulnerabilitiesNeedASession(t *testing.T) {
	w := newProjectWorld(t)
	for _, path := range []string{w.vulnerabilitiesPath(), w.vulnerabilitiesPath() + "/" + uuid.NewString()} {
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
