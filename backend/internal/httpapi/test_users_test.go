package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

const testUserBody = `"name":"Customer","method":"login_page","settings":{"username":"test@example.com","login_page":{"url":"https://login.example.com/"}},"credentials":{"password":"Password-Value-1"}`

// fakeTestUsers implements TestUserService with canned data.
type fakeTestUsers struct {
	err     error
	user    testusers.TestUser
	in      signin.Input
	file    *testusers.File
	version int32
	called  bool
}

func (f *fakeTestUsers) one() (testusers.TestUser, error) {
	f.called = true
	u := f.user
	if u.ID == uuid.Nil {
		u = testusers.TestUser{ID: uuid.New(), Name: "Customer", Method: signin.MethodPage, Readable: true, Version: 1, Settings: signin.Settings{Username: "test@example.com", Page: &signin.Page{URL: "https://login.example.com/"}}}
	}
	return u, f.err
}

func (f *fakeTestUsers) List(context.Context, auth.Principal, uuid.UUID, uuid.UUID) ([]testusers.TestUser, error) {
	u, err := f.one()
	return []testusers.TestUser{u}, err
}

func (f *fakeTestUsers) Get(context.Context, auth.Principal, uuid.UUID, uuid.UUID, uuid.UUID) (testusers.TestUser, error) {
	return f.one()
}

func (f *fakeTestUsers) Add(_ context.Context, _ auth.Principal, _, _ uuid.UUID, in signin.Input, file *testusers.File, _ auth.RequestMeta) (testusers.TestUser, error) {
	f.in, f.file = in, file
	return f.one()
}

func (f *fakeTestUsers) Update(_ context.Context, _ auth.Principal, _, _, _ uuid.UUID, version int32, in signin.Input, file *testusers.File, _ auth.RequestMeta) (testusers.TestUser, error) {
	f.version, f.in, f.file = version, in, file
	return f.one()
}

func (f *fakeTestUsers) Delete(context.Context, auth.Principal, uuid.UUID, uuid.UUID, uuid.UUID, auth.RequestMeta) error {
	f.called = true
	return f.err
}

func testUsersPath(w *projectWorld) string {
	return "/api/v1/projects/" + w.project.String() + "/targets/" + uuid.NewString() + "/test-users"
}

// Viewers and Analysts see the name, the method and the version, and nothing
// else of how it signs in.
func TestListTestUsers(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, testUsersPath(w), "", w.as("viewer")...)
	var got struct {
		TestUsers []map[string]any `json:"test_users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.TestUsers) != 1 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if u := got.TestUsers[0]; len(u) != 5 || u["version"] != 1.0 || u["name"] != "Customer" || u["method"] != "login_page" || u["credentials_readable"] != true || u["id"] == nil {
		t.Errorf("test user = %v", u)
	}
}

// What they need to know before launching a scan with it.
func TestListTestUsersThatStop(t *testing.T) {
	w := newProjectWorld(t)
	at := time.Date(2028, 3, 12, 0, 0, 0, 0, time.UTC)
	later := at.Add(time.Hour)
	scan := uuid.New()
	w.fv.user = testusers.TestUser{ID: uuid.New(), Name: "Partner", Method: signin.MethodToken, UsedBy: &testusers.UsedBy{ID: scan, Number: 26, Status: "running"}, Settings: signin.Settings{
		Tokens:      &signin.Tokens{Items: []signin.TokenItem{{Name: "a"}, {Name: "b", ExpiresAt: &later}, {Name: "c", ExpiresAt: &at}}},
		Certificate: &signin.Certificate{Subject: "CN=secret-subject", NotAfter: later},
	}}
	rec := serve(w.h, http.MethodGet, testUsersPath(w), "", w.as("viewer")...)
	for _, want := range []string{
		`"in_use_by":{"id":"` + scan.String() + `","number":26,"status":"running"}`,
		`"token_expires_at":"2028-03-12T00:00:00Z"`, `"certificate_expires_at":"2028-03-12T01:00:00Z"`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s has no %s", rec.Body, want)
		}
	}
	if strings.Contains(rec.Body.String(), "secret-subject") {
		t.Errorf("settings for a Viewer: %s", rec.Body)
	}
}

// Everything that the contract has goes in and comes out again.
func TestTestUserSettings(t *testing.T) {
	at := time.Date(2028, 3, 12, 0, 0, 0, 0, time.UTC)
	hosts := `[{"host":"staging.example.com","port":443}]`
	sh := []scope.Host{{Name: "staging.example.com", Port: 443}}
	for _, tt := range []struct {
		method, settings string
		want             signin.Settings
	}{
		{"login_page", `{"username":"a","login_page":{"url":"https://a.example.com/","steps":[{"action":"click","selector":"#a"},{"action":"wait","seconds":3}]},"totp":{"algorithm":"SHA256","digits":8,"period":60}}`,
			signin.Settings{Username: "a", Page: &signin.Page{URL: "https://a.example.com/", Steps: []signin.Step{{Action: "click", Selector: "#a"}, {Action: "wait", Seconds: 3}}}, TOTP: &signin.TOTP{Algorithm: "SHA256", Digits: 8, Period: 60}}},
		{"login_request", `{"login_request":{"http_method":"PUT","url":"https://a.example.com/","open_first":"https://a.example.com/b","format":"json","body":"{}","token":{"header":"X: {{token}}","location":"$.a"}},"check":{"url":"https://a.example.com/","text":"Hi","shown":"signed_out"}}`,
			signin.Settings{Request: &signin.Request{HTTPMethod: "PUT", URL: "https://a.example.com/", OpenFirst: "https://a.example.com/b", JSON: true, Body: "{}", Token: &signin.AnswerToken{Location: "$.a", Header: "X: {{token}}"}}, Check: &signin.Check{URL: "https://a.example.com/", Text: "Hi", SignedOut: true}}},
		{"login_request", `{"login_request":{"http_method":"POST","url":"https://a.example.com/","format":"form","body":"a=b"},"check":{"url":"https://a.example.com/","text":"Hi","shown":"signed_in"}}`,
			signin.Settings{Request: &signin.Request{HTTPMethod: "POST", URL: "https://a.example.com/", Body: "a=b"}, Check: &signin.Check{URL: "https://a.example.com/", Text: "Hi"}}},
		{"oauth2", `{"oauth2":{"token_url":"https://a.example.com/","grant":"password","client_id":"c","scopes":"a b","client_auth":"basic"}}`,
			signin.Settings{OAuth: &signin.OAuth{TokenURL: "https://a.example.com/", PasswordGrant: true, ClientID: "c", Scopes: "a b", BasicHeader: true}}},
		{"oauth2", `{"oauth2":{"token_url":"https://a.example.com/","grant":"client_credentials","client_id":"c","client_auth":"body"}}`,
			signin.Settings{OAuth: &signin.OAuth{TokenURL: "https://a.example.com/", ClientID: "c"}}},
		{"http_auth", `{"http_auth":{"scheme":"ntlm","domain":"D","host":{"host":"evil.example.com","port":1}}}`, signin.Settings{HTTP: &signin.HTTPAuth{Scheme: "ntlm", Domain: "D"}}},
		{"token", `{"token":{"items":[{"kind":"header","name":"X","expires_at":"2028-03-12T00:00:00Z"},{"kind":"cookie","name":"s"}],"hosts":` + hosts + `}}`,
			signin.Settings{Tokens: &signin.Tokens{Items: []signin.TokenItem{{Name: "X"}, {Cookie: true, Name: "s"}}, Hosts: sh}}},
		{"client_certificate", `{"certificate":{"hosts":` + hosts + `,"subject":"CN=forged"}}`, signin.Settings{Certificate: &signin.Certificate{Hosts: sh}}},
		{"recorded_script", `{"recorded_script":{"file_name":"a.zst","statements":9,"marks":["code"]}}`, signin.Settings{Script: &signin.Script{FileName: "a.zst"}}},
	} {
		w := newProjectWorld(t)
		rec := serve(w.h, http.MethodPost, testUsersPath(w), `{"name":"n","method":"`+tt.method+`","settings":`+tt.settings+`}`, w.as("manager")...)
		if rec.Code != http.StatusCreated || string(w.fv.in.Method) != tt.method || !reflect.DeepEqual(w.fv.in.Settings, tt.want) || w.fv.file != nil {
			t.Errorf("%s: %d %s\n%+v", tt.settings, rec.Code, rec.Body, w.fv.in)
			continue
		}
		// Back, with what whisker adds.
		s := tt.want
		if s.HTTP != nil {
			s.HTTP.Host = sh[0]
		}
		if s.Tokens != nil {
			s.Tokens.Items[0].ExpiresAt = &at
		}
		if s.Certificate != nil {
			s.Certificate.Subject, s.Certificate.Issuer, s.Certificate.NotAfter = "CN=a", "CN=b", at
		}
		if s.Script != nil {
			s.Script.Statements, s.Script.Marks = 3, []string{"password"}
		}
		w.fv.user = testusers.TestUser{ID: uuid.New(), Name: "n", Method: signin.Method(tt.method), Settings: s, Version: 2, Credentials: []testusers.Credential{
			{Kind: signin.KindPassword, SetBy: "jdoe", SetAt: at}, {Kind: signin.TokenItem{Name: "X-Api-Key"}.Kind(), SetBy: "jdoe", SetAt: at},
		}}
		rec = serve(w.h, http.MethodGet, testUsersPath(w)+"/"+uuid.NewString(), "", w.as("manager")...)
		var got TestUser
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		in, _ := testUserInput(got.Name, got.Method, got.Settings, nil)
		back, _ := testUserInput("n", SignInMethod(tt.method), toSignInSettings(s), nil)
		if !reflect.DeepEqual(in, back) || len(got.Credentials) != 2 || got.Credentials[0].Name != nil || got.Credentials[1].Kind != TestUserCredentialKindHeader || *got.Credentials[1].Name != "x-api-key" {
			t.Errorf("%s: back %s", tt.method, rec.Body)
		}
		for _, want := range map[string][]string{"http_auth": {`"host":{"host":"staging`}, "token": {`"expires_at":"2028`}, "client_certificate": {`"subject":"CN=a"`, `"expires_at":"2028`}, "recorded_script": {`"statements":3`, `"marks":["password"]`}}[tt.method] {
			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("%s: no %s in %s", tt.method, want, rec.Body)
			}
		}
	}
}

func TestTestUserCredentials(t *testing.T) {
	w := newProjectWorld(t)
	file := base64.StdEncoding.EncodeToString([]byte("p12"))
	body := `{"version":7,"name":"n","method":"token","settings":{},"credentials":{"password":"p","client_secret":"c","totp_seed":"t","step_values":["s"],"token_values":["","v"],"script":"z","certificate":{"file":"` + file + `","password":"q"}}}`
	rec := serve(w.h, http.MethodPut, testUsersPath(w)+"/"+uuid.NewString(), body, w.as("manager")...)
	want := signin.Credentials{Password: "p", ClientSecret: "c", TOTPSeed: "t", StepValues: []signin.Secret{"s"}, TokenValues: []signin.Secret{"", "v"}, Script: "z"}
	if rec.Code != http.StatusOK || w.fv.version != 7 || !reflect.DeepEqual(w.fv.in.Credentials, want) || string(w.fv.file.Content) != "p12" || w.fv.file.Password != "q" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// Whatever fails, no credential reaches the answer or the log (SEC-41).
func TestTestUserErrors(t *testing.T) {
	w := newProjectWorld(t)
	path := testUsersPath(w)
	body := "{" + testUserBody + "}"
	for _, tt := range []struct {
		err    error
		status int
		code   string
	}{
		{testusers.ErrNotFound, 404, "not found"}, {targets.ErrNotFound, 404, "not found"}, {testusers.ErrNameTaken, 409, "name_taken"}, {testusers.ErrLimit, 409, "test_user_limit"},
		{testusers.ErrChanged, 409, "test_user_changed"}, {testusers.ErrInUse, 409, "test_user_in_use"}, {projects.ErrArchived, 409, "archived"}, {signin.ErrBusy, 503, "busy"},
		{fmt.Errorf("db: %+v", signin.Credentials{Password: "Password-Value-1"}), 500, "internal error"},
	} {
		w.fv.err = tt.err
		if rec := serve(w.h, http.MethodPost, path, body, w.as("manager")...); rec.Code != tt.status || errorCode(t, rec) != tt.code {
			t.Errorf("%v: %d %s", tt.err, rec.Code, rec.Body)
		}
	}
	two := 2
	w.fv.err = &signin.InvalidError{Fields: []signin.FieldError{{Field: signin.FieldPassword, Reason: signin.ReasonAgain}, {Field: signin.FieldScript, Index: &two, Reason: signin.ReasonStatement, Detail: "ZestActionInvoke"}}}
	rec := serve(w.h, http.MethodPost, path, body, w.as("manager")...)
	if want := `{"error":"invalid_test_user","fields":[{"field":"password","reason":"required_again"},{"detail":"ZestActionInvoke","field":"script","index":2,"reason":"statement_not_allowed"}]}`; rec.Code != 400 || strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("invalid: %d %s", rec.Code, rec.Body)
	}
	// Requests that the contract refuses.
	w.fv.err, w.fv.called = errors.New("must not be called"), false
	answers := ""
	for _, bad := range []string{
		strings.Replace(body, `"Password-Value-1"`, `["Password-Value-1"]`, 1), strings.Replace(body, `"Password-Value-1"`, `8675309`, 1),
		strings.Replace(body, `"credentials":{`, `"credentials":{"certificate":{"file":"Password-Value-1 "},`, 1),
		// A wrong name would delete what it stands for.
		strings.Replace(body, `"login_page":{`, `"topt":{},"login_page":{`, 1), strings.Replace(body, `"url"`, `"uri":"","url"`, 1), strings.Replace(body, `"password"`, `"passwd":"","password"`, 1),
		body[:len(body)-1], strings.Replace(body, `"login_page","settings"`, `"Password-Value-1","settings"`, 1),
	} {
		rec := serve(w.h, http.MethodPost, path, bad, w.as("manager")...)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
		answers += rec.Body.String()
	}
	if w.fv.called {
		t.Error("the service was called")
	}
	for _, v := range []string{"Password-Value-1", "8675309"} {
		if strings.Contains(w.log.String()+answers, v) {
			t.Errorf("%s in the answer or the log: %s", v, w.log.String())
		}
	}
}

// Only test users have room for a script.
func TestTestUserBodyLimit(t *testing.T) {
	w := newProjectWorld(t)
	size := func(method string, n int) string {
		version := ""
		if method == http.MethodPut {
			version = `"version":1,`
		}
		return `{` + version + `"name":"n","method":"recorded_script","settings":{"recorded_script":{}},"credentials":{"script":"` + strings.Repeat("a", n) + `"}}`
	}
	path, one := testUsersPath(w), testUsersPath(w)+"/"+uuid.NewString()
	for _, tt := range []struct {
		method, path string
		size, want   int
	}{
		{http.MethodPost, path, maxTestUserBody - 1000, 201}, {http.MethodPut, one, maxTestUserBody - 1000, 200}, {http.MethodPost, path, maxTestUserBody, 413}, {http.MethodPut, one, maxTestUserBody, 413},
		{http.MethodPut, strings.TrimSuffix(path, "/test-users"), maxRequestBody, 413}, {http.MethodDelete, one, maxRequestBody, 413},
	} {
		if rec := serve(w.h, tt.method, tt.path, size(tt.method, tt.size), w.as("manager")...); rec.Code != tt.want {
			t.Errorf("%s %s with %d bytes: %d, want %d", tt.method, tt.path, tt.size, rec.Code, tt.want)
		}
	}
}
