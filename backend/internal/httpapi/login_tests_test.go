package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/logintests"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

// fakeLoginTests implements LoginTestService with canned data.
type fakeLoginTests struct {
	err    error
	test   logintests.Test
	called string
}

func (f *fakeLoginTests) Start(context.Context, auth.Principal, uuid.UUID, uuid.UUID, uuid.UUID, auth.RequestMeta) (logintests.Test, error) {
	f.called = "start"
	return f.test, f.err
}

func (f *fakeLoginTests) Get(context.Context, auth.Principal, uuid.UUID, uuid.UUID, uuid.UUID) (logintests.Test, error) {
	f.called = "get"
	return f.test, f.err
}

func (f *fakeLoginTests) Picture(context.Context, auth.Principal, uuid.UUID, uuid.UUID, uuid.UUID) ([]byte, error) {
	f.called = "picture"
	return []byte("\x89PNG"), f.err
}

func (f *fakeLoginTests) Cancel(context.Context, auth.Principal, uuid.UUID, uuid.UUID, uuid.UUID, auth.RequestMeta) error {
	f.called = "cancel"
	return f.err
}

func loginTestPath(w *projectWorld) string {
	return testUsersPath(w) + "/" + uuid.NewString() + "/login-test"
}

// Analysts and Managers test logins. A Viewer sees neither the result nor the
// picture, which can show the user name.
func TestLoginTestRoles(t *testing.T) {
	for _, op := range []struct {
		name, method, suffix string
		status               int
	}{
		{"get", http.MethodGet, "", 200}, {"start", http.MethodPost, "", 201}, {"cancel", http.MethodDelete, "", 204}, {"picture", http.MethodGet, "/picture", 200},
	} {
		for user, want := range map[string]int{"manager": op.status, "analyst": op.status, "admin": op.status, "viewer": 403, "outsider": 404} {
			w := newProjectWorld(t)
			rec := serve(w.h, op.method, loginTestPath(w)+op.suffix, "", w.as(user)...)
			if rec.Code != want || (w.fl.called == op.name) != (want == op.status) {
				t.Errorf("%s as %s: %d, called %q", op.name, user, rec.Code, w.fl.called)
			}
		}
	}
}

func TestLoginTestAnswers(t *testing.T) {
	w := newProjectWorld(t)
	at, id, two := time.Date(2026, 12, 25, 10, 14, 0, 0, time.UTC), uuid.New(), 2
	get := func(l logintests.Test) string {
		t.Helper()
		w.fl.test = l
		rec := serve(w.h, http.MethodGet, loginTestPath(w), "", w.as("analyst")...)
		if rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		var v any
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(v)
		return string(b)
	}
	base := logintests.Test{ID: id, StartedBy: "sam", CreatedAt: at, Status: logintests.Queued, Ahead: 1, Steps: []logintests.Step{{Step: engine.StepSend, State: logintests.Pending}}}
	if got, want := get(base), `{"ahead":1,"created_at":"2026-12-25T10:14:00Z","has_picture":false,"id":"`+id.String()+`","needed_requests":[],"started_by":"sam","status":"queued","steps":[{"state":"pending","step":"send_request"}],"time_limit_seconds":180}`; got != want {
		t.Errorf("queued = %s", got)
	}
	base.Status, base.StartedAt, base.FinishedAt, base.HasPicture = logintests.Failed, &at, &at, true
	base.Steps = []logintests.Step{{Step: engine.StepSend, State: engine.Done, Millis: 1200}, {Step: engine.StepCheck, State: logintests.StepFailed}}
	base.Outcome = &logintests.Outcome{
		Result: engine.Result{Status: engine.Failed, Index: &two, Reason: engine.ReasonHost, Detail: "no", Gateway: "unreachable", URL: "https://a.example.com/", Host: &scope.Host{Name: "login.example.com", Port: 443}},
		Needed: []gateway.Request{{Method: "POST", URL: "https://a.example.com/login"}},
	}
	got := get(base)
	for _, want := range []string{
		`"position":2`, `"reason":"host_out_of_scope"`, `"detail":"no"`, `"connection_problem":"unreachable"`, `"url":"https://a.example.com/"`, `"host":{"host":"login.example.com","port":443}`,
		`"needed_requests":[{"method":"POST","url":"https://a.example.com/login"}]`, `"has_picture":true`, `"finished_at":`, `"started_at":`,
		`"steps":[{"milliseconds":1200,"state":"done","step":"send_request"},{"state":"failed","step":"check_session"}]`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
	if strings.Contains(got, "ahead") {
		t.Errorf("a finished one has some ahead: %s", got)
	}
	base.Status = logintests.Passed
	base.Outcome = &logintests.Outcome{Result: engine.Result{Status: engine.Passed, Ends: &at, Proof: &engine.Proof{
		URL: "https://a.example.com/account", Shows: "Sign out", With: engine.Answer{Status: 200}, Without: engine.Answer{Status: 302, Location: "/login"}, Cookies: []string{"sid"},
	}}}
	got = get(base)
	for _, want := range []string{
		`"session_ends_at":"2026-12-25T10:14:00Z"`,
		`"proof":{"cookies":["sid"],"headers":[],"shows":"Sign out","sign_in_form":false,"url":"https://a.example.com/account","with":{"status":200},"without":{"location":"/login","status":302}}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}

	rec := serve(w.h, http.MethodGet, loginTestPath(w)+"/picture", "", w.as("analyst")...)
	if h := rec.Header(); rec.Body.String() != "\x89PNG" || h.Get("Content-Type") != "image/png" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("picture: %v %q", rec.Header(), rec.Body)
	}
}

func TestLoginTestErrors(t *testing.T) {
	w := newProjectWorld(t)
	for _, tt := range []struct {
		err    error
		status int
		code   string
	}{
		{testusers.ErrNotFound, 404, "not found"}, {targets.ErrNotFound, 404, "not found"}, {logintests.ErrNotTested, 404, "not found"}, {projects.ErrArchived, 409, "archived"},
		{testusers.ErrInUse, 409, "test_user_in_use"}, {logintests.ErrActive, 409, "login_test_active"}, {logintests.ErrFinished, 409, "login_test_finished"}, {testusers.ErrOutdated, 409, "test_user_outdated"},
		{testusers.ErrUnreadable, 409, "credentials_unreadable"}, {testusers.ErrExpired, 409, "certificate_expired"},
		{targets.ErrNotAuthorised, 409, "target_not_authorised"}, {targets.ErrNotChecked, 409, "target_not_checked"}, {targets.ErrNotApproved, 409, "address_not_approved"},
		{errors.New("db"), 500, "internal error"},
	} {
		w.fl.err = tt.err
		for method, suffix := range map[string]string{http.MethodPost: "", http.MethodDelete: "", http.MethodGet: "/picture"} {
			if rec := serve(w.h, method, loginTestPath(w)+suffix, "", w.as("manager")...); rec.Code != tt.status || errorCode(t, rec) != tt.code {
				t.Errorf("%s %v: %d %s", method, tt.err, rec.Code, rec.Body)
			}
		}
	}
}

// Everybody in the project sees how the last login test went.
func TestListTestUsersWithLoginTest(t *testing.T) {
	w := newProjectWorld(t)
	w.fv.user = testusers.TestUser{ID: uuid.New(), Name: "Customer", LastTest: &testusers.LastTest{Status: "passed", By: "sam", At: time.Date(2026, 12, 25, 10, 14, 0, 0, time.UTC)}}
	rec := serve(w.h, http.MethodGet, testUsersPath(w), "", w.as("viewer")...)
	if want := `"last_login_test":{"at":"2026-12-25T10:14:00Z","by":"sam","status":"passed"}`; !strings.Contains(rec.Body.String(), want) {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
