package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// fakeProjects implements ProjectService for HTTP tests: Access follows a
// membership table and every other method succeeds with canned data.
type fakeProjects struct {
	// members maps project ID to user ID to role.
	members map[uuid.UUID]map[uuid.UUID]projects.Role
	err     error // returned by every method except Access, when set
}

func (f *fakeProjects) Access(_ context.Context, p auth.Principal, id uuid.UUID) (projects.Access, error) {
	ms, ok := f.members[id]
	if !ok {
		return projects.Access{}, projects.ErrNotFound
	}
	role, member := ms[p.UserID]
	if !member && !p.IsAdmin() {
		return projects.Access{}, projects.ErrNotFound
	}
	if !member {
		role = projects.RoleAdmin
	}
	return projects.Access{ProjectID: id, Name: "acme-webshop", Role: role, Admin: p.IsAdmin()}, nil
}

func cannedView(id uuid.UUID) projects.View {
	return projects.View{
		ID: id, Name: "acme-webshop", ReportLanguage: "en", CVSSVersion: "4.0",
		CreatedBy: uuid.New(), CreatedByUsername: "jdoe", CreatedAt: time.Now(), MemberCount: 1, MyRole: projects.RoleManager,
	}
}

func cannedMember(userID uuid.UUID) projects.Member {
	return projects.Member{UserID: userID, Username: "lsanz", Role: projects.RoleAnalyst, AddedAt: time.Now()}
}

func (f *fakeProjects) List(context.Context, auth.Principal, projects.ListFilter) ([]projects.View, error) {
	return []projects.View{cannedView(uuid.New())}, f.err
}

func (f *fakeProjects) Get(_ context.Context, _ auth.Principal, id uuid.UUID) (projects.View, error) {
	return cannedView(id), f.err
}

func (f *fakeProjects) Create(context.Context, auth.Principal, projects.Settings, *uuid.UUID, auth.RequestMeta) (projects.View, error) {
	return cannedView(uuid.New()), f.err
}

func (f *fakeProjects) Update(_ context.Context, _ auth.Principal, id uuid.UUID, _ projects.Settings, _ auth.RequestMeta) (projects.View, error) {
	return cannedView(id), f.err
}

func (f *fakeProjects) SetArchived(_ context.Context, _ auth.Principal, id uuid.UUID, _ bool, _ auth.RequestMeta) (projects.View, error) {
	return cannedView(id), f.err
}

func (f *fakeProjects) Delete(context.Context, auth.Principal, uuid.UUID, string, auth.RequestMeta) error {
	return f.err
}

func (f *fakeProjects) Members(context.Context, auth.Principal, uuid.UUID) ([]projects.Member, error) {
	return []projects.Member{cannedMember(uuid.New())}, f.err
}

func (f *fakeProjects) AddMember(_ context.Context, _ auth.Principal, _, userID uuid.UUID, _ projects.Role, _ auth.RequestMeta) (projects.Member, error) {
	return cannedMember(userID), f.err
}

func (f *fakeProjects) ChangeMemberRole(_ context.Context, _ auth.Principal, _, userID uuid.UUID, _ projects.Role, _ auth.RequestMeta) (projects.Member, error) {
	return cannedMember(userID), f.err
}

func (f *fakeProjects) RemoveMember(context.Context, auth.Principal, uuid.UUID, uuid.UUID, auth.RequestMeta) error {
	return f.err
}

func (f *fakeProjects) Candidates(context.Context, auth.Principal, uuid.UUID, string) ([]projects.Candidate, int64, error) {
	return []projects.Candidate{{UserID: uuid.New(), Username: "lsanz"}}, 1, f.err
}

func userPrincipal(name string, role auth.Role) auth.Principal {
	return auth.Principal{UserID: uuid.New(), Username: name, Role: role, Restrictions: []auth.Restriction{}, CSRFToken: "csrf-" + name}
}

// projectWorld is one project with a member of each role, an outsider who
// manages another project, and an admin who is a member of neither.
type projectWorld struct {
	h                     http.Handler
	fp                    *fakeProjects
	fu                    *fakeUploads
	fs                    *fakeScans
	ff                    *fakeFindings
	ft                    *fakeTriage
	fg                    *fakeTargets
	fv                    *fakeTestUsers
	fl                    *fakeLoginTests
	log                   bytes.Buffer
	project, otherProject uuid.UUID
	byName                map[string]auth.Principal
}

func newProjectWorld(t *testing.T) *projectWorld {
	t.Helper()
	return newProjectWorldWith(t, 0)
}

// newProjectWorldWith sets the upload body limit (zero: the default).
func newProjectWorldWith(t *testing.T, maxUpload int64) *projectWorld {
	t.Helper()
	w := &projectWorld{project: uuid.New(), otherProject: uuid.New(), byName: map[string]auth.Principal{}, fu: &fakeUploads{}, fs: &fakeScans{}, ff: &fakeFindings{}, ft: &fakeTriage{}, fg: &fakeTargets{}, fv: &fakeTestUsers{}, fl: &fakeLoginTests{}}
	for _, n := range []string{"viewer", "analyst", "manager", "outsider"} {
		w.byName[n] = userPrincipal(n, auth.RoleUser)
	}
	w.byName["admin"] = userPrincipal("admin", auth.RoleAdmin)
	w.fp = &fakeProjects{members: map[uuid.UUID]map[uuid.UUID]projects.Role{
		w.project: {
			w.byName["viewer"].UserID:  projects.RoleViewer,
			w.byName["analyst"].UserID: projects.RoleAnalyst,
			w.byName["manager"].UserID: projects.RoleManager,
		},
		w.otherProject: {w.byName["outsider"].UserID: projects.RoleManager},
	}}
	fa := &fakeAuth{sessions: map[string]auth.Principal{}}
	for n, p := range w.byName {
		fa.sessions["tok-"+n] = p
	}
	h, err := NewRouter(slog.New(slog.NewTextHandler(&w.log, nil)), NewServer(fa, nil, w.fp, w.fu, w.fs, w.ff, w.ft, w.fg, w.fv, w.fl), fa,
		RouterConfig{Projects: w.fp, MaxUploadBytes: maxUpload})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	w.h = h
	return w
}

func (w *projectWorld) as(name string) []reqOpt {
	return []reqOpt{withCookie("tok-" + name), withHeader(csrfHeader, "csrf-"+name)}
}

// projectSamples holds a valid request for every project-scoped operation.
// A new operation without a sample fails TestProjectRoleMatrix.
var projectSamples = map[string]struct{ query, body string }{
	"GET /api/v1/projects/{projectId}":                                                               {},
	"PATCH /api/v1/projects/{projectId}":                                                             {body: `{"description":"x"}`},
	"DELETE /api/v1/projects/{projectId}":                                                            {query: "?confirm_name=acme-webshop"},
	"POST /api/v1/projects/{projectId}/archive":                                                      {},
	"POST /api/v1/projects/{projectId}/restore":                                                      {},
	"GET /api/v1/projects/{projectId}/members":                                                       {},
	"POST /api/v1/projects/{projectId}/members":                                                      {body: `{"user_id":"` + uuid.NewString() + `","role":"viewer"}`},
	"PATCH /api/v1/projects/{projectId}/members/{userId}":                                            {body: `{"role":"analyst"}`},
	"DELETE /api/v1/projects/{projectId}/members/{userId}":                                           {},
	"GET /api/v1/projects/{projectId}/member-candidates":                                             {query: "?q=la"},
	"GET /api/v1/projects/{projectId}/targets":                                                       {},
	"POST /api/v1/projects/{projectId}/targets":                                                      {body: "{" + targetBody + "}"},
	"GET /api/v1/projects/{projectId}/targets/{targetId}":                                            {},
	"PUT /api/v1/projects/{projectId}/targets/{targetId}":                                            {body: `{"version":1,` + targetBody + "}"},
	"DELETE /api/v1/projects/{projectId}/targets/{targetId}":                                         {},
	"GET /api/v1/projects/{projectId}/targets/{targetId}/authorisations":                             {},
	"POST /api/v1/projects/{projectId}/targets/{targetId}/authorisations":                            {body: `{"version":1}`},
	"POST /api/v1/projects/{projectId}/targets/{targetId}/address-requests":                          {},
	"GET /api/v1/projects/{projectId}/targets/{targetId}/test-users":                                 {},
	"POST /api/v1/projects/{projectId}/targets/{targetId}/test-users":                                {body: "{" + testUserBody + "}"},
	"GET /api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}":                    {},
	"PUT /api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}":                    {body: `{"version":1,` + testUserBody + "}"},
	"DELETE /api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}":                 {},
	"GET /api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}/login-test":         {},
	"POST /api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}/login-test":        {},
	"DELETE /api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}/login-test":      {},
	"GET /api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}/login-test/picture": {},
	"POST /api/v1/projects/{projectId}/uploads":                                                      {query: "?filename=app.zip", body: "PK\x03\x04 archive"},
	"GET /api/v1/projects/{projectId}/uploads":                                                       {},
	"DELETE /api/v1/projects/{projectId}/uploads":                                                    {},
	"GET /api/v1/projects/{projectId}/uploads/{uploadId}":                                            {},
	"GET /api/v1/projects/{projectId}/code":                                                          {},
	"POST /api/v1/projects/{projectId}/scans":                                                        {body: `{"mode":"sast","upload_id":"` + uuid.NewString() + `","tools":["opengrep"]}`},
	"GET /api/v1/projects/{projectId}/dashboard":                                                     {},
	"GET /api/v1/projects/{projectId}/scans":                                                         {},
	"GET /api/v1/projects/{projectId}/scans/{scanId}":                                                {},
	"GET /api/v1/projects/{projectId}/scans/{scanId}/routes":                                         {},
	"GET /api/v1/projects/{projectId}/scans/{scanId}/blocked-requests":                               {},
	"POST /api/v1/projects/{projectId}/scans/{scanId}/cancel":                                        {},
	"GET /api/v1/projects/{projectId}/vulnerabilities":                                               {},
	"GET /api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}":                             {},
	"POST /api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}/triage":                     {body: `{"seen_status":"open","status":"confirmed"}`},
	"PATCH /api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}/texts":                     {body: `{"version":0,"texts":{"impact":null}}`},
	"POST /api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}/score":                      {body: `{"cvss_version":"4.0","seen_vector":"CVSS:4.0/x","vector":null}`},
}

func projectPath(key string, project uuid.UUID) (method, path string) {
	method, path, _ = strings.Cut(key, " ")
	path = strings.ReplaceAll(path, "{projectId}", project.String())
	path = regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, uuid.NewString())
	return method, path
}

// Every project-scoped operation, taken from the spec, admits exactly the
// roles its scope allows; non-members get 404 like an unknown project
// (SEC-30, SEC-31, SEC-32).
func TestProjectRoleMatrix(t *testing.T) {
	spec, err := GetSwagger()
	if err != nil {
		t.Fatal(err)
	}
	policies, err := policiesFromSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	w := newProjectWorld(t)
	rank := map[projects.Role]int{projects.RoleViewer: 1, projects.RoleAnalyst: 2, projects.RoleManager: 3}
	checked := 0
	for key, pol := range policies {
		if pol.projectRole == "" {
			continue
		}
		sample, ok := projectSamples[key]
		if !ok {
			t.Errorf("%s: no sample request in projectSamples", key)
			continue
		}
		checked++
		method, path := projectPath(key, w.project)
		for _, who := range []string{"viewer", "analyst", "manager", "admin", "outsider"} {
			rec := serve(w.h, method, path+sample.query, sample.body, w.as(who)...)
			var wantStatus int
			switch {
			case who == "outsider":
				wantStatus = http.StatusNotFound
			case who == "admin" || rank[projects.Role(who)] >= rank[pol.projectRole]:
				wantStatus = 0 // any 2xx
			default:
				wantStatus = http.StatusForbidden
			}
			if wantStatus == 0 {
				if rec.Code < 200 || rec.Code > 299 {
					t.Errorf("%s as %s: %d %s, want 2xx", key, who, rec.Code, rec.Body)
				}
				continue
			}
			if rec.Code != wantStatus {
				t.Errorf("%s as %s: %d %s, want %d", key, who, rec.Code, rec.Body, wantStatus)
			}
		}
		// A manager of another project cannot reach this one by ID (IDOR),
		// and an unknown project looks the same.
		for _, id := range []uuid.UUID{w.project, uuid.New()} {
			m, p := projectPath(key, id)
			who := "outsider"
			if id != w.project {
				who = "manager"
			}
			if rec := serve(w.h, m, p+sample.query, sample.body, w.as(who)...); rec.Code != http.StatusNotFound || errorCode(t, rec) != "not found" {
				t.Errorf("%s as %s on %s: %d %q, want 404 not found", key, who, id, rec.Code, errorCode(t, rec))
			}
		}
	}
	if checked < len(projectSamples) {
		t.Fatalf("only %d project operations found in the spec, %d samples", checked, len(projectSamples))
	}
}

func TestProjectOperationsNeedCSRF(t *testing.T) {
	w := newProjectWorld(t)
	for key, sample := range projectSamples {
		method, path := projectPath(key, w.project)
		if isSafeMethod(method) {
			continue
		}
		rec := serve(w.h, method, path+sample.query, sample.body, withCookie("tok-manager"))
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "csrf" {
			t.Errorf("%s without CSRF: %d %q", key, rec.Code, errorCode(t, rec))
		}
	}
}

func TestProjectAccessErrorIsGeneric(t *testing.T) {
	w := newProjectWorld(t)
	fa := &fakeAuth{sessions: map[string]auth.Principal{"tok-manager": w.byName["manager"]}}
	h, err := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), NewServer(fa, nil, w.fp, nil, nil, nil, nil, nil, nil, nil), fa, RouterConfig{Projects: failingAccess{}})
	if err != nil {
		t.Fatal(err)
	}
	rec := serve(h, http.MethodGet, "/api/v1/projects/"+uuid.NewString(), "", withCookie("tok-manager"))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("status = %d body %s, want generic 500", rec.Code, rec.Body)
	}
}

type failingAccess struct{}

func (failingAccess) Access(context.Context, auth.Principal, uuid.UUID) (projects.Access, error) {
	return projects.Access{}, errors.New("db down")
}

func TestRouterRequiresProjectResolver(t *testing.T) {
	if _, err := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), NewServer(&fakeAuth{}, nil, nil, nil, nil, nil, nil, nil, nil, nil), &fakeAuth{}, RouterConfig{}); err == nil {
		t.Fatal("NewRouter without a project resolver: expected error")
	}
}

func TestPolicyForProjectScopes(t *testing.T) {
	p, err := policyFor(openapi3.SecurityRequirements{{"sessionCookie": {"project:analyst"}}})
	if err != nil || p.projectRole != projects.RoleAnalyst || p.admin || p.restricted || p.public {
		t.Errorf("policyFor(project:analyst) = %+v, %v", p, err)
	}
	for _, scopes := range [][]string{
		{"project:admin"},
		{"project:"},
		{"project:owner"},
		{"project:viewer", "project:manager"},
		{"project:viewer", "admin"},
		{"project:viewer", "restricted"},
	} {
		if _, err := policyFor(openapi3.SecurityRequirements{{"sessionCookie": scopes}}); err == nil {
			t.Errorf("policyFor(%v): expected error", scopes)
		}
	}
}

// The spec cannot declare a project path without a project check, nor a
// project check without a project (fail closed at start-up).
func TestPoliciesFromSpecRequireProjectScopes(t *testing.T) {
	cases := map[string]func(spec *openapi3.T){
		"project path without project scope": func(spec *openapi3.T) {
			spec.Paths.Find("/api/v1/projects/{projectId}").Get.Security = &openapi3.SecurityRequirements{{"sessionCookie": {}}}
		},
		"project path inheriting the global security": func(spec *openapi3.T) {
			spec.Paths.Find("/api/v1/projects/{projectId}/members").Get.Security = nil
		},
		"project scope without project path": func(spec *openapi3.T) {
			spec.Paths.Find("/api/v1/projects").Get.Security = &openapi3.SecurityRequirements{{"sessionCookie": {"project:viewer"}}}
		},
	}
	for name, mutate := range cases {
		spec, err := GetSwagger()
		if err != nil {
			t.Fatal(err)
		}
		mutate(spec)
		if _, err := policiesFromSpec(spec); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	spec, _ := GetSwagger()
	got, err := policiesFromSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]projects.Role{
		"GET /api/v1/projects/{projectId}":                    projects.RoleViewer,
		"PATCH /api/v1/projects/{projectId}/members/{userId}": projects.RoleManager,
		"GET /api/v1/projects/{projectId}/member-candidates":  projects.RoleManager,
		"GET /api/v1/projects":                                "",
		"POST /api/v1/projects":                               "",
	}
	for k, role := range want {
		if pol, ok := got[k]; !ok || pol.projectRole != role {
			t.Errorf("%s: policy %+v (found %v), want project role %q", k, pol, ok, role)
		}
	}
}

func TestProjectErrorsMapToContractCodes(t *testing.T) {
	w := newProjectWorld(t)
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, 404, "not found"},
		{projects.ErrMemberNotFound, 404, "not found"},
		{projects.ErrForbidden, 403, "forbidden"},
		{projects.ErrInvalidName, 400, "invalid request"},
		{projects.ErrInvalidUser, 400, "invalid_user"},
		{projects.ErrConfirmMismatch, 400, "confirm_mismatch"},
		{projects.ErrNameTaken, 409, "name_taken"},
		{projects.ErrArchived, 409, "archived"},
		{projects.ErrNotArchived, 409, "not_archived"},
		{projects.ErrLastManager, 409, "last_manager"},
		{projects.ErrAlreadyMember, 409, "already_member"},
		{fmt.Errorf("wrapped: %w", projects.ErrLastManager), 409, "last_manager"},
		{errors.New("connection reset by peer"), 500, "internal error"},
	}
	method, path := projectPath("DELETE /api/v1/projects/{projectId}/members/{userId}", w.project)
	for _, c := range cases {
		w.fp.err = c.err
		rec := serve(w.h, method, path, "", w.as("manager")...)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("%v: %d %q, want %d %q", c.err, rec.Code, errorCode(t, rec), c.status, c.code)
		}
	}
}

func TestCreateProjectAndListShapes(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodPost, "/api/v1/projects", `{"name":"billing-api","report_language":"es"}`, w.as("viewer")...)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var p Project
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.CreatedBy.Username != "jdoe" || p.MyRole != EffectiveProjectRoleManager {
		t.Fatalf("project = %+v, %v", p, err)
	}
	for _, body := range []string{
		`{"name":"Bad Name"}`,
		`{"name":"ab"}`,
		`{"name":"ok-name","cvss_version":"2.0"}`,
		`{"name":"ok-name","description":"` + strings.Repeat("x", 501) + `"}`,
		`{"name":"ok-name","owner":"me"}`,
	} {
		if rec := serve(w.h, http.MethodPost, "/api/v1/projects", body, w.as("viewer")...); rec.Code != http.StatusBadRequest {
			t.Errorf("create %s: %d, want 400", body, rec.Code)
		}
	}
	if rec := serve(w.h, http.MethodGet, "/api/v1/projects?status=deleted", "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown status filter: %d, want 400", rec.Code)
	}
	if rec := serve(w.h, http.MethodGet, "/api/v1/projects?status=all&name=acme-webshop", "", w.as("viewer")...); rec.Code != http.StatusOK {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
	cand := "/api/v1/projects/" + w.project.String() + "/member-candidates?q="
	for _, q := range []string{"l", strings.Repeat("a", 65)} {
		if rec := serve(w.h, http.MethodGet, cand+q, "", w.as("manager")...); rec.Code != http.StatusBadRequest {
			t.Errorf("candidates q=%q: %d, want 400", q, rec.Code)
		}
	}
}

func TestProjectScanSummaryShape(t *testing.T) {
	at := time.Date(2026, 12, 19, 18, 2, 0, 0, time.UTC)
	scan := uuid.New()
	v := projects.View{ID: uuid.New(), Name: "acme-webshop", CVSSVersion: "4.0", MyRole: projects.RoleViewer}
	body, err := json.Marshal(toProject(v))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "last_scan") || strings.Contains(string(body), "open_findings") {
		t.Fatalf("summaries of a project without scans: %s", body)
	}
	v.LastScan = &projects.LastScan{ID: scan, Number: 13, Mode: "sast", Status: "done", CreatedAt: at}
	v.OpenFindings = &projects.OpenFindings{Critical: 2, High: 5, Medium: 11, Low: 7}
	body, err = json.Marshal(toProject(v))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		LastScan     map[string]any `json:"last_scan"`
		OpenFindings map[string]any `json:"open_findings"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	wantLast := map[string]any{"id": scan.String(), "number": 13.0, "mode": "sast", "status": "done", "created_at": "2026-12-19T18:02:00Z"}
	wantOpen := map[string]any{"critical": 2.0, "high": 5.0, "medium": 11.0, "low": 7.0}
	if fmt.Sprint(got.LastScan) != fmt.Sprint(wantLast) || fmt.Sprint(got.OpenFindings) != fmt.Sprint(wantOpen) {
		t.Fatalf("summaries: %s", body)
	}
}
