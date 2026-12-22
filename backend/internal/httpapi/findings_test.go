package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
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
// last page requested.
type fakeFindings struct {
	mu            sync.Mutex
	err           error
	limit, offset int32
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

func (f *fakeFindings) ListForScan(_ context.Context, _ auth.Principal, _, scanID uuid.UUID, limit, offset int32) ([]findings.Finding, int64, error) {
	f.mu.Lock()
	f.limit, f.offset = limit, offset
	f.mu.Unlock()
	return []findings.Finding{cannedFinding(scanID)}, 7, f.err
}

func (f *fakeFindings) Get(_ context.Context, _ auth.Principal, _, _ uuid.UUID) (findings.Finding, error) {
	return cannedFinding(uuid.New()), f.err
}

func (w *projectWorld) findingsPath(scan uuid.UUID) string {
	return w.scansPath() + "/" + scan.String() + "/findings"
}

func TestListScanFindings(t *testing.T) {
	w := newProjectWorld(t)
	scan := uuid.New()
	rec := serve(w.h, http.MethodGet, w.findingsPath(scan)+"?limit=10&offset=20", "", w.as("viewer")...)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if w.ff.limit != 10 || w.ff.offset != 20 {
		t.Errorf("page %d/%d", w.ff.limit, w.ff.offset)
	}
	var list FindingList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || list.Total != 7 || len(list.Findings) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}
	f := list.Findings[0]
	if f.ScanId != scan || f.Tool != Opengrep || f.RuleId != "py-code-injection-eval" || len(f.Cwe) != 1 || f.Cwe[0] != 95 ||
		f.Owasp == nil || f.Owasp.Id != "A05:2025" || f.Owasp.Name != "Injection" || f.Cvss.V31.Score != 9.8 ||
		f.Cvss.V40.Vector == "" || f.Severity != SeverityCritical || f.Confidence != ConfidenceMedium || f.Location.File != "app/views.py" ||
		*f.Location.StartLine != 12 || *f.Location.StartColumn != 5 || *f.Location.EndColumn != 20 ||
		f.Category != FindingCategorySast || f.Location.Dependency != nil || f.Location.Secret != nil {
		t.Fatalf("finding: %+v", f)
	}
	// The snippet is JSON text, never markup the API renders.
	if *f.Location.Snippet != `eval("<script>" + x)` || strings.Contains(rec.Body.String(), "<script>") {
		t.Errorf("snippet not escaped in JSON: %s", rec.Body)
	}
	if rec := serve(w.h, http.MethodGet, w.findingsPath(scan)+"?limit=101", "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
		t.Errorf("limit over 100: %d", rec.Code)
	}
}

func TestGetFinding(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, "/api/v1/projects/"+w.project.String()+"/findings/"+uuid.NewString(), "", w.as("viewer")...)
	var f Finding
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &f) != nil || f.Title != "Code evaluated from a variable" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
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
		rec := serve(w.h, http.MethodGet, w.findingsPath(uuid.New()), "", w.as("viewer")...)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("list %v: %d %q", c.err, rec.Code, errorCode(t, rec))
		}
		rec = serve(w.h, http.MethodGet, "/api/v1/projects/"+w.project.String()+"/findings/"+uuid.NewString(), "", w.as("viewer")...)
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
	f := toFinding(sca)
	d := f.Location.Dependency
	if f.Category != FindingCategorySca || f.Tool != TrivySca || !f.Cvss.V40.Estimated || f.Cvss.V31.Estimated || f.Location.StartLine != nil ||
		f.Location.Snippet != nil || d == nil || d.Package != "lodash" || d.InstalledVersion != "4.17.15" || d.Ecosystem != "npm" || d.FixedVersion != nil {
		t.Fatalf("got %+v", f)
	}
	secret := cannedFinding(uuid.New())
	secret.Category, secret.Snippet, secret.StartCol, secret.EndCol, secret.SecretType = "secrets", nil, nil, nil, new("npm access token")
	if f := toFinding(secret); f.Location.Secret == nil || f.Location.Secret.Type != "npm access token" || *f.Location.StartLine != 12 || f.Location.Snippet != nil {
		t.Fatalf("got %+v", f)
	}
}
