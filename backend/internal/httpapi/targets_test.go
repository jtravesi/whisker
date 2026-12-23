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
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/targets"
)

const targetBody = `"name":"staging-shop","start_url":"https://staging.example.com/","hosts":[{"host":"staging.example.com","port":443}],` +
	`"allowed_paths":[],"excluded_paths":["/logout"],"max_requests_per_second":10,"accept_invalid_certificates":false`

// fakeTargets implements TargetService with canned data.
type fakeTargets struct {
	err     error
	target  *targets.Target
	in      targets.Input
	version int32
	end     bool
}

func cannedTarget() targets.Target {
	return targets.Target{
		Input: targets.Input{
			Name: "staging-shop", StartURL: "https://staging.example.com/", MaxRequestsPerSec: 10,
			Scope: scope.Scope{Hosts: []scope.Host{{Name: "staging.example.com", Port: 443}}, Allowed: []string{}, Excluded: []string{"/logout"}},
		},
		ID: uuid.New(), Version: 1, CreatedAt: time.Now(), UpdatedAt: time.Now(), CreatedBy: targets.User{ID: uuid.New(), Username: "jdoe"},
	}
}

func (f *fakeTargets) one() (targets.Target, error) {
	if f.target != nil {
		return *f.target, f.err
	}
	return cannedTarget(), f.err
}

func (f *fakeTargets) List(context.Context, auth.Principal, uuid.UUID) ([]targets.Target, error) {
	t, err := f.one()
	return []targets.Target{t}, err
}

func (f *fakeTargets) Get(context.Context, auth.Principal, uuid.UUID, uuid.UUID) (targets.Target, error) {
	return f.one()
}

func (f *fakeTargets) Add(_ context.Context, _ auth.Principal, _ uuid.UUID, in targets.Input, _ auth.RequestMeta) (targets.Target, error) {
	f.in = in
	return f.one()
}

func (f *fakeTargets) Update(_ context.Context, _ auth.Principal, _, _ uuid.UUID, version int32, in targets.Input, end bool, _ auth.RequestMeta) (targets.Target, error) {
	f.version, f.in, f.end = version, in, end
	return f.one()
}

func (f *fakeTargets) Delete(context.Context, auth.Principal, uuid.UUID, uuid.UUID, auth.RequestMeta) error {
	return f.err
}

func (f *fakeTargets) Authorise(_ context.Context, _ auth.Principal, _, _ uuid.UUID, version int32, _ string, _ auth.RequestMeta) (targets.Target, error) {
	f.version = version
	return f.one()
}

func (f *fakeTargets) Authorisations(context.Context, auth.Principal, uuid.UUID, uuid.UUID) ([]targets.Authorisation, error) {
	return []targets.Authorisation{}, f.err
}

func TestTargetErrors(t *testing.T) {
	w := newProjectWorld(t)
	one := 1
	path := "/api/v1/projects/" + w.project.String() + "/targets/" + uuid.NewString()
	for _, c := range []struct {
		err    error
		status int
		body   string
	}{
		{targets.ErrNotFound, 404, `{"error":"not found"}`},
		{projects.ErrNotFound, 404, `{"error":"not found"}`},
		{projects.ErrForbidden, 403, `{"error":"forbidden"}`},
		{projects.ErrArchived, 409, `{"error":"archived"}`},
		{targets.ErrNameTaken, 409, `{"error":"name_taken"}`},
		{targets.ErrLimit, 409, `{"error":"target_limit"}`},
		{targets.ErrChanged, 409, `{"error":"target_changed"}`},
		{&targets.InvalidError{Fields: []targets.FieldError{{Field: targets.FieldHosts, Index: &one, Reason: targets.ReasonDuplicate}}}, 400,
			`{"error":"invalid_target","fields":[{"field":"hosts","index":1,"reason":"duplicate"}]}`},
		{&targets.WidenedError{Changes: []scope.Change{{Kind: scope.HostAdded, Host: &scope.Host{Name: "b.example", Port: 443}}, {Kind: scope.ExcludedPathRemoved, Path: "/logout"}}}, 409,
			`{"error":"scope_widened","widened":[{"host":{"host":"b.example","port":443},"kind":"host_added"},{"kind":"excluded_path_removed","path":"/logout"}]}`},
		{errors.New("db down"), 500, `{"error":"internal error"}`},
	} {
		w.fg.err = c.err
		rec := serve(w.h, http.MethodPut, path, `{"version":3,`+targetBody+`}`, w.as("manager")...)
		var got, want any
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		_ = json.Unmarshal([]byte(c.body), &want)
		g, _ := json.Marshal(got)
		x, _ := json.Marshal(want)
		if rec.Code != c.status || string(g) != string(x) {
			t.Errorf("%v: %d %s, want %d %s", c.err, rec.Code, rec.Body, c.status, c.body)
		}
	}
}

func TestUpdateTargetRequest(t *testing.T) {
	w := newProjectWorld(t)
	path := "/api/v1/projects/" + w.project.String() + "/targets/" + uuid.NewString()
	if rec := serve(w.h, http.MethodPut, path, `{"version":3,"end_authorisation":true,`+targetBody+`}`, w.as("manager")...); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if w.fg.version != 3 || !w.fg.end || w.fg.in.Name != "staging-shop" || len(w.fg.in.Scope.Hosts) != 1 || w.fg.in.Scope.Excluded[0] != "/logout" {
		t.Errorf("service got %+v", w.fg)
	}
	for name, body := range map[string]string{
		"no version":    "{" + targetBody + "}",
		"unknown field": `{"version":1,"project_id":"x",` + targetBody + "}",
		"no hosts":      `{"version":1,"name":"a","start_url":"https://a.example/","allowed_paths":[],"excluded_paths":[],"max_requests_per_second":10,"accept_invalid_certificates":false}`,
	} {
		if rec := serve(w.h, http.MethodPut, path, body, w.as("manager")...); rec.Code != 400 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

// Values outside the limits reach the service, which says which field is
// wrong: the contract must not refuse them first.
func TestTargetLimitsReachTheService(t *testing.T) {
	w := newProjectWorld(t)
	path := "/api/v1/projects/" + w.project.String() + "/targets"
	many := strings.TrimSuffix(strings.Repeat(`{"host":"a.example","port":70000},`, 21), ",")
	for name, hosts := range map[string]string{"none": "", "too many": many} {
		body := `{"name":"` + strings.Repeat("a", 65) + `","start_url":"x","hosts":[` + hosts + `],"allowed_paths":[],"excluded_paths":[],"max_requests_per_second":0,"accept_invalid_certificates":false}`
		if rec := serve(w.h, http.MethodPost, path, body, w.as("manager")...); rec.Code != 201 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	body := `{"version":1,"reference":"` + strings.Repeat("a", 201) + `"}`
	if rec := serve(w.h, http.MethodPost, path+"/"+uuid.NewString()+"/authorisations", body, w.as("manager")...); rec.Code != 201 {
		t.Errorf("reference: %d %s", rec.Code, rec.Body)
	}
}

func TestTargetAuthorisationStates(t *testing.T) {
	w := newProjectWorld(t)
	path := "/api/v1/projects/" + w.project.String() + "/targets/" + uuid.NewString()
	state := func(a *targets.Authorisation) Target {
		t.Helper()
		tg := cannedTarget()
		tg.Authorisation = a
		w.fg.target = &tg
		rec := serve(w.h, http.MethodGet, path, "", w.as("viewer")...)
		var out Target
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}
	if got := state(nil); got.AuthorisationState != NotRecorded || got.Authorisation != nil {
		t.Errorf("none: %+v", got)
	}
	a := targets.Authorisation{ID: uuid.New(), Scope: cannedTarget().Scope, Reference: "ACME-1", RecordedAt: time.Now()}
	if got := state(&a); got.AuthorisationState != Authorised || got.Authorisation.Reference != "ACME-1" || got.Authorisation.End != nil {
		t.Errorf("valid: %+v", got)
	}
	a.End = &targets.End{At: time.Now(), Widened: []scope.Change{{Kind: scope.AllowedPathsRemoved}}}
	if got := state(&a); got.AuthorisationState != ScopeChanged || len(got.Authorisation.End.Widened) != 1 {
		t.Errorf("ended: %+v", got)
	}
}
