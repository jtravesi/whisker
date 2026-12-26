package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
)

// fakeAuth implements AuthService for HTTP tests.
type fakeAuth struct {
	AuthService // unimplemented methods panic if a test reaches them
	sessions    map[string]auth.Principal
	loginErr    error
	loginP      auth.Principal
	loginArgs   []string
	lastMeta    auth.RequestMeta
	loggedOut   bool
}

func (f *fakeAuth) Authenticate(_ context.Context, token string) (auth.Principal, error) {
	if p, ok := f.sessions[token]; ok {
		return p, nil
	}
	return auth.Principal{}, auth.ErrNoSession
}

func (f *fakeAuth) Login(_ context.Context, username, password string, _ *string, meta auth.RequestMeta) (string, auth.Principal, error) {
	f.loginArgs = []string{username, password}
	f.lastMeta = meta
	if f.loginErr != nil {
		return "", auth.Principal{}, f.loginErr
	}
	return "new-session-token", f.loginP, nil
}

func (f *fakeAuth) Logout(_ context.Context, _ auth.Principal, meta auth.RequestMeta) error {
	f.loggedOut = true
	f.lastMeta = meta
	return nil
}

func (f *fakeAuth) SessionMaxAge() time.Duration { return 12 * time.Hour }

var (
	alice = auth.Principal{
		UserID: uuid.MustParse("6f1c2b1e-0000-4000-8000-000000000001"), Username: "alice",
		Role: auth.RoleUser, Restrictions: []auth.Restriction{}, CSRFToken: "csrf-alice",
	}
	restrictedAdmin = auth.Principal{
		UserID: uuid.MustParse("6f1c2b1e-0000-4000-8000-000000000002"), Username: "root",
		Role: auth.RoleAdmin, Restrictions: []auth.Restriction{auth.RestrictionMFAEnrollment}, CSRFToken: "csrf-root",
	}
)

func newAuthRouter(t *testing.T, fa *fakeAuth) http.Handler {
	t.Helper()
	if fa.sessions == nil {
		fa.sessions = map[string]auth.Principal{"tok-alice": alice, "tok-root": restrictedAdmin}
	}
	h, err := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), NewServer(fa, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil), fa, RouterConfig{Projects: &fakeProjects{}})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	return h
}

type reqOpt func(*http.Request)

func withCookie(token string) reqOpt {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token}) }
}

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

func serve(h http.Handler, method, target, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(context.Background(), method, target, rd)
	req.Host = "whisker.test"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error
}

func TestPoliciesFromSpec(t *testing.T) {
	spec, err := GetSwagger()
	if err != nil {
		t.Fatal(err)
	}
	got, err := policiesFromSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]policy{
		"GET /api/v1/health":       {public: true},
		"POST /api/v1/auth/login":  {public: true},
		"POST /api/v1/auth/logout": {restricted: true},
		"GET /api/v1/auth/me":      {restricted: true},
		"GET /api/v1/scan-tools":   {},
		"GET /api/v1/cvss":         {},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: policy = %+v, want %+v", k, got[k], w)
		}
	}
}

func TestPolicyForRejectsUnknownSecurity(t *testing.T) {
	bad := []openapi3.SecurityRequirements{
		{{"sessionCookie": {"superuser"}}},
		{{"bearer": {}}},
		{{"sessionCookie": {}}, {"sessionCookie": {"admin"}}},
		{{}},
	}
	for _, reqs := range bad {
		if _, err := policyFor(reqs); err == nil {
			t.Errorf("policyFor(%v): expected error", reqs)
		}
	}
	if p, err := policyFor(openapi3.SecurityRequirements{{"sessionCookie": {"admin", "restricted"}}}); err != nil ||
		!p.admin || !p.restricted || p.public {
		t.Errorf("policyFor(admin, restricted) = %+v, %v", p, err)
	}
}

// Every operation that is not explicitly public must reject a request
// without a session (SEC-30, SEC-32). New endpoints are covered automatically.
func TestDenyByDefaultForEveryOperation(t *testing.T) {
	spec, err := GetSwagger()
	if err != nil {
		t.Fatal(err)
	}
	policies, err := policiesFromSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	h := newAuthRouter(t, &fakeAuth{})
	param := regexp.MustCompile(`\{[^}]+\}`)
	checked := 0
	for key, p := range policies {
		if p.public {
			continue
		}
		method, path, _ := strings.Cut(key, " ")
		// Path and required query parameters are bound before the
		// authorizer runs, so the request carries valid ones to reach it.
		path = param.ReplaceAllString(path, uuid.NewString()) + requiredQuery(t, spec, method, key)
		for _, cookie := range []string{"", "unknown-token"} {
			var opts []reqOpt
			if cookie != "" {
				opts = append(opts, withCookie(cookie))
			}
			rec := serve(h, method, path, "", opts...)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s with cookie %q: status = %d, want 401", key, cookie, rec.Code)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no protected operations found")
	}
}

// validQuery holds a valid value for each required query parameter. A new
// required parameter without one fails TestDenyByDefaultForEveryOperation.
var validQuery = map[string]string{
	"confirm_name": "acme-webshop",
	"q":            "ab",
	"filename":     "app.zip",
	"vector":       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
}

func requiredQuery(t *testing.T, spec *openapi3.T, method, key string) string {
	t.Helper()
	_, path, _ := strings.Cut(key, " ")
	op := spec.Paths.Find(path).GetOperation(method)
	q := url.Values{}
	for _, ref := range op.Parameters {
		prm := ref.Value
		if prm.In != openapi3.ParameterInQuery || !prm.Required {
			continue
		}
		v, ok := validQuery[prm.Name]
		if !ok {
			t.Fatalf("%s: no valid value for required query parameter %q in validQuery", key, prm.Name)
		}
		q.Set(prm.Name, v)
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

func TestRouteWithoutPolicyIsDenied(t *testing.T) {
	az := &authorizer{policies: map[string]policy{}, authn: &fakeAuth{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	r := chi.NewRouter()
	r.With(az.middleware).Get("/api/v1/unlisted", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if rec := serve(r, http.MethodGet, "/api/v1/unlisted", ""); rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestRestrictedAndAdminRules(t *testing.T) {
	fa := &fakeAuth{sessions: map[string]auth.Principal{"tok-alice": alice, "tok-root": restrictedAdmin}}
	az := &authorizer{
		policies: map[string]policy{
			"GET /full":  {},
			"GET /admin": {admin: true},
		},
		authn:  fa,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	r := chi.NewRouter()
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	r.With(az.middleware).Get("/full", ok)
	r.With(az.middleware).Get("/admin", ok)

	cases := []struct {
		path, token string
		status      int
		code        string
	}{
		{"/full", "tok-alice", http.StatusOK, ""},
		{"/full", "tok-root", http.StatusForbidden, "restricted"},
		{"/admin", "tok-alice", http.StatusForbidden, "forbidden"},
	}
	for _, c := range cases {
		rec := serve(r, http.MethodGet, c.path, "", withCookie(c.token))
		if rec.Code != c.status || (c.code != "" && errorCode(t, rec) != c.code) {
			t.Errorf("%s as %s: %d %q, want %d %q", c.path, c.token, rec.Code, errorCode(t, rec), c.status, c.code)
		}
	}
}

func TestLoginSetsSessionCookie(t *testing.T) {
	fa := &fakeAuth{loginP: restrictedAdmin}
	h := newAuthRouter(t, fa)
	rec := serve(h, http.MethodPost, "/api/v1/auth/login", `{"username":"root","password":"a long password"}`,
		withHeader("Origin", "https://whisker.test"), withHeader("Sec-Fetch-Site", "same-origin"),
		withHeader("X-Forwarded-For", "198.51.100.7, 203.0.113.9"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	cookie := rec.Header().Get("Set-Cookie")
	for _, part := range []string{"__Host-whisker_session=new-session-token", "Path=/", "Max-Age=43200", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(cookie, part) {
			t.Errorf("Set-Cookie %q lacks %q", cookie, part)
		}
	}
	if strings.Contains(cookie, "Domain=") {
		t.Errorf("__Host- cookie must not set Domain: %q", cookie)
	}
	var body LoginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.User.Username != "root" || body.User.CsrfToken != "csrf-root" ||
		len(body.User.Restrictions) != 1 || body.User.Restrictions[0] != MfaEnrollment {
		t.Errorf("body = %+v", body)
	}
	if fa.lastMeta.ClientIP == nil || *fa.lastMeta.ClientIP != netip.MustParseAddr("203.0.113.9") || fa.lastMeta.RequestID == "" {
		t.Errorf("request meta = %+v", fa.lastMeta)
	}
}

func TestLoginErrors(t *testing.T) {
	cases := []struct {
		err  error
		code string
	}{
		{auth.ErrInvalidCredentials, "invalid_credentials"},
		{auth.ErrMFARequired, "mfa_required"},
	}
	for _, c := range cases {
		h := newAuthRouter(t, &fakeAuth{loginErr: c.err})
		rec := serve(h, http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`)
		if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != c.code {
			t.Errorf("%v: %d %q, want 401 %q", c.err, rec.Code, errorCode(t, rec), c.code)
		}
		if rec.Header().Get("Set-Cookie") != "" {
			t.Errorf("%v: failed login set a cookie", c.err)
		}
	}
}

func TestLoginRejectsCrossOrigin(t *testing.T) {
	cases := map[string]reqOpt{
		"foreign Origin":  withHeader("Origin", "https://evil.example"),
		"null Origin":     withHeader("Origin", "null"),
		"cross-site":      withHeader("Sec-Fetch-Site", "cross-site"),
		"same-site":       withHeader("Sec-Fetch-Site", "same-site"),
		"port mismatch":   withHeader("Origin", "https://whisker.test:8443"),
		"scheme not http": withHeader("Origin", "ftp://whisker.test"),
	}
	for name, opt := range cases {
		fa := &fakeAuth{loginP: alice}
		h := newAuthRouter(t, fa)
		rec := serve(h, http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`, opt)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", name, rec.Code)
		}
		if fa.loginArgs != nil {
			t.Errorf("%s: Login was called", name)
		}
	}
}

func TestLoginValidatesBody(t *testing.T) {
	bodies := []string{
		`{"username":"a"}`,
		`{"username":"a","password":"b","extra":true}`,
		`{"username":"a","password":"b","code":"12ab56"}`,
		`{"username":"` + strings.Repeat("a", 65) + `","password":"b"}`,
		`not json`,
	}
	for _, b := range bodies {
		fa := &fakeAuth{loginP: alice}
		rec := serve(newAuthRouter(t, fa), http.MethodPost, "/api/v1/auth/login", b)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %s: status = %d, want 400", b, rec.Code)
		}
		if fa.loginArgs != nil {
			t.Errorf("body %s: Login was called", b)
		}
	}
}

func TestCurrentUser(t *testing.T) {
	h := newAuthRouter(t, &fakeAuth{})
	// A restricted session may read its own user (restricted scope).
	rec := serve(h, http.MethodGet, "/api/v1/auth/me", "", withCookie("tok-root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var me CurrentUser
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.Username != "root" || me.GlobalRole != GlobalRoleAdmin || me.CsrfToken != "csrf-root" {
		t.Errorf("me = %+v", me)
	}
}

func TestSourceURL(t *testing.T) {
	fa := &fakeAuth{loginP: alice, sessions: map[string]auth.Principal{"tok-root": restrictedAdmin}}
	for _, want := range []string{"", "https://git.example.com/fork"} {
		srv := NewServer(fa, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil)
		srv.SourceURL = want
		h, err := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), srv, fa, RouterConfig{Projects: &fakeProjects{}})
		if err != nil {
			t.Fatal(err)
		}
		var me CurrentUser
		var login LoginResponse
		for into, rec := range map[any]*httptest.ResponseRecorder{
			&me: serve(h, http.MethodGet, "/api/v1/auth/me", "", withCookie("tok-root")),
			&login: serve(h, http.MethodPost, "/api/v1/auth/login", `{"username":"alice","password":"pw"}`,
				withHeader("Origin", "https://whisker.test"), withHeader("Sec-Fetch-Site", "same-origin")),
		} {
			if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("%d %s, %v", rec.Code, rec.Body, err)
			}
		}
		for _, u := range []CurrentUser{me, login.User} {
			if u.Username == "" || (u.SourceUrl == nil) != (want == "") || u.SourceUrl != nil && *u.SourceUrl != want {
				t.Errorf("with %q: %+v", want, u)
			}
		}
	}
}

func TestLogoutRequiresCSRFToken(t *testing.T) {
	cases := []struct {
		name   string
		opts   []reqOpt
		status int
	}{
		{"no token", []reqOpt{withCookie("tok-alice")}, http.StatusForbidden},
		{"wrong token", []reqOpt{withCookie("tok-alice"), withHeader(csrfHeader, "csrf-root")}, http.StatusForbidden},
		{"foreign origin", []reqOpt{withCookie("tok-alice"), withHeader(csrfHeader, "csrf-alice"), withHeader("Origin", "https://evil.example")}, http.StatusForbidden},
		{"valid", []reqOpt{withCookie("tok-alice"), withHeader(csrfHeader, "csrf-alice"), withHeader("Origin", "https://whisker.test")}, http.StatusNoContent},
	}
	for _, c := range cases {
		fa := &fakeAuth{}
		rec := serve(newAuthRouter(t, fa), http.MethodPost, "/api/v1/auth/logout", "", c.opts...)
		if rec.Code != c.status {
			t.Errorf("%s: status = %d, want %d", c.name, rec.Code, c.status)
		}
		if fa.loggedOut != (c.status == http.StatusNoContent) {
			t.Errorf("%s: loggedOut = %v", c.name, fa.loggedOut)
		}
		if c.status == http.StatusNoContent {
			cookie := rec.Header().Get("Set-Cookie")
			if !strings.Contains(cookie, "__Host-whisker_session=;") || !strings.Contains(cookie, "Max-Age=0") {
				t.Errorf("logout cookie = %q, want expired session cookie", cookie)
			}
		}
	}
}

func TestLoginRateLimitedPerClient(t *testing.T) {
	fa := &fakeAuth{loginErr: auth.ErrInvalidCredentials}
	h := newAuthRouter(t, fa)
	body := `{"username":"a","password":"b"}`
	xff := withHeader("X-Forwarded-For", "198.51.100.20")
	for i := range loginBurst {
		if rec := serve(h, http.MethodPost, "/api/v1/auth/login", body, xff); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i+1, rec.Code)
		}
	}
	if rec := serve(h, http.MethodPost, "/api/v1/auth/login", body, xff); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: status = %d, want 429", rec.Code)
	}
	other := withHeader("X-Forwarded-For", "198.51.100.21")
	if rec := serve(h, http.MethodPost, "/api/v1/auth/login", body, other); rec.Code != http.StatusUnauthorized {
		t.Fatalf("other client: status = %d, want 401", rec.Code)
	}
}

func TestLoginBusyIs503(t *testing.T) {
	h := newAuthRouter(t, &fakeAuth{loginErr: auth.ErrBusy})
	rec := serve(h, http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestChunkedOversizedBodyIs413(t *testing.T) {
	h := newAuthRouter(t, &fakeAuth{loginP: alice})
	big := `{"username":"a","password":"` + strings.Repeat("x", maxRequestBody) + `"}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/auth/login", strings.NewReader(big))
	req.ContentLength = -1 // chunked: limitBody cannot reject it up front
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
}

func TestValidationLogsNeverContainThePassword(t *testing.T) {
	var logs strings.Builder
	fa := &fakeAuth{loginP: alice}
	h, err := NewRouter(slog.New(slog.NewJSONHandler(&logs, nil)), NewServer(fa, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil), fa, RouterConfig{Projects: &fakeProjects{}})
	if err != nil {
		t.Fatal(err)
	}
	const secret = "my-real-password-123"
	for _, body := range []string{
		`{"username":"a","password":"` + secret + `","extra":1}`,
		`{"password":"` + secret + `"}`,
		`{"username":"a","password":"` + secret + `","code":"abc"}`,
	} {
		if rec := serve(h, http.MethodPost, "/api/v1/auth/login", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status = %d, want 400", body, rec.Code)
		}
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("validation log contains the password: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "request rejected by schema validation") {
		t.Fatalf("validation failures not logged: %s", logs.String())
	}
}
