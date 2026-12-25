package targets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
)

var meta = auth.RequestMeta{RequestID: "req-1"}

type fixture struct {
	svc                                       *Service
	dns                                       *fakeDNS
	projects                                  *projects.Service
	q                                         *sqlc.Queries
	ctx                                       context.Context
	manager, analyst, viewer, outsider, admin auth.Principal
	project, other                            uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	dns := &fakeDNS{}
	f := &fixture{svc: NewService(pool, dns), dns: dns, projects: projects.NewService(pool), q: sqlc.New(pool), ctx: context.Background()}
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f.svc.now = func() time.Time { return at }
	user := func(name string, role auth.Role) auth.Principal {
		u, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Username: name, GlobalRole: string(role), PasswordHash: "unused"})
		if err != nil {
			t.Fatal(err)
		}
		return auth.Principal{UserID: u.ID, Username: u.Username, Role: role}
	}
	f.manager, f.analyst, f.viewer = user("manager", auth.RoleUser), user("analyst", auth.RoleUser), user("viewer", auth.RoleUser)
	f.outsider, f.admin = user("outsider", auth.RoleUser), user("root", auth.RoleAdmin)
	create := func(p auth.Principal, name string) uuid.UUID {
		v, err := f.projects.Create(f.ctx, p, projects.Settings{Name: &name}, nil, meta)
		if err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	f.project, f.other = create(f.manager, "acme-webshop"), create(f.outsider, "billing-api")
	for u, r := range map[uuid.UUID]projects.Role{f.analyst.UserID: projects.RoleAnalyst, f.viewer.UserID: projects.RoleViewer} {
		if _, err := f.projects.AddMember(f.ctx, f.manager, f.project, u, r, meta); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func input() Input {
	return Input{
		Name: "staging-shop", StartURL: "https://staging.example.com/", MaxRequestsPerSec: 10,
		Scope: scope.Scope{Hosts: []scope.Host{{Name: "staging.example.com", Port: 443}}, Excluded: []string{"/logout"}},
	}
}

func (f *fixture) add(t *testing.T, in Input) Target {
	t.Helper()
	tg, err := f.svc.Add(f.ctx, f.manager, f.project, in, meta)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func (f *fixture) authorise(t *testing.T, tg Target) Target {
	t.Helper()
	out, err := f.svc.Authorise(f.ctx, f.manager, f.project, tg.ID, tg.Version, " Contract 14 ", meta)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// audits returns the audit entries about targets, oldest first.
func (f *fixture) audits(t *testing.T) []string {
	t.Helper()
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range all {
		if !strings.HasPrefix(e.Action, "target_") {
			continue
		}
		var d map[string]any
		if err := json.Unmarshal(e.Details, &d); err != nil {
			t.Fatal(err)
		}
		if e.ProjectID == nil || *e.ProjectID != f.project || d["project_name"] != "acme-webshop" || d["target_id"] == nil {
			t.Errorf("%s: %v", e.Action, d)
		}
		s := fmt.Sprintf("%s %v", strings.TrimPrefix(e.Action, "target_"), d["target_name"])
		if d["fields"] != nil {
			s += fmt.Sprint(" ", d["fields"])
		}
		out = append(out, s)
	}
	return out
}

func wantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: err = %v, want %v", what, got, want)
	}
}

func TestAddTarget(t *testing.T) {
	f := newFixture(t)
	in := input()
	in.Name, in.StartURL = "  Staging Shop ", "HTTPS://Staging.Example.com"
	in.Scope.Hosts = []scope.Host{{Name: "Staging.example.com.", Port: 443}, {Name: "::ffff:10.0.0.1", Port: 8080}}
	in.Scope.Excluded = []string{"/logout/"}
	tg := f.add(t, in)
	if tg.Name != "Staging Shop" || tg.StartURL != "https://staging.example.com/" || tg.Version != 1 || tg.CreatedBy.Username != "manager" ||
		!slices.Equal(tg.Scope.Hosts, []scope.Host{{Name: "staging.example.com", Port: 443}, {Name: "10.0.0.1", Port: 8080}}) ||
		len(tg.Scope.Allowed) != 0 || !slices.Equal(tg.Scope.Excluded, []string{"/logout"}) || tg.Authorisation != nil || tg.Authorised() {
		t.Fatalf("target = %+v", tg)
	}
	got, err := f.svc.Get(f.ctx, f.viewer, f.project, tg.ID)
	if err != nil || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", tg) {
		t.Fatalf("get = %+v, %v", got, err)
	}

	in = input()
	in.Name = "STAGING shop"
	_, err = f.svc.Add(f.ctx, f.manager, f.project, in, meta)
	wantErr(t, "same name in other case", err, ErrNameTaken)
	in.Name = "a first one"
	f.add(t, in)
	ts, err := f.svc.List(f.ctx, f.analyst, f.project)
	if err != nil || len(ts) != 2 || ts[0].Name != "a first one" || len(ts[1].Scope.Hosts) != 2 {
		t.Fatalf("list = %+v, %v", ts, err)
	}
	if got := f.audits(t); fmt.Sprint(got) != "[added Staging Shop added a first one]" {
		t.Errorf("audit = %q", got)
	}
	for i := range MaxTargets - 2 {
		in.Name = fmt.Sprint("target ", i)
		f.add(t, in)
	}
	in.Name = "one too many"
	_, err = f.svc.Add(f.ctx, f.manager, f.project, in, meta)
	wantErr(t, "over the limit", err, ErrLimit)
}

func TestInvalidTarget(t *testing.T) {
	paths := make([]string, scope.MaxPaths+1)
	for i := range paths {
		paths[i] = fmt.Sprint("/", i)
	}
	for name, c := range map[string]struct {
		change func(*Input)
		want   string
	}{
		"empty name":         {func(in *Input) { in.Name = "  " }, "name:invalid"},
		"name with controls": {func(in *Input) { in.Name = "a\u202eb" }, "name:invalid"},
		"long name":          {func(in *Input) { in.Name = strings.Repeat("é", 65) }, "name:out_of_range"},
		"no hosts":           {func(in *Input) { in.Scope.Hosts = nil }, "hosts:out_of_range"},
		"too many paths":     {func(in *Input) { in.Scope.Excluded = paths }, "excluded_paths:out_of_range"},
		"too slow":           {func(in *Input) { in.MaxRequestsPerSec = 0 }, "max_requests_per_second:out_of_range"},
		"too fast":           {func(in *Input) { in.MaxRequestsPerSec = 51 }, "max_requests_per_second:out_of_range"},
		"other host":         {func(in *Input) { in.StartURL = "https://www.example.com/" }, "start_url:out_of_scope"},
		"other port":         {func(in *Input) { in.StartURL = "http://staging.example.com/" }, "start_url:out_of_scope"},
		"excluded start":     {func(in *Input) { in.StartURL += "Logout/x" }, "start_url:out_of_scope"},
		"start not allowed":  {func(in *Input) { in.Scope.Allowed = []string{"/shop"} }, "start_url:out_of_scope"},
		"sign-in host that is allowed": {func(in *Input) {
			in.Scope.SignIn = []scope.Host{{Name: "login.example.com", Port: 443}, {Name: "Staging.example.com.", Port: 443}, {Name: "staging.example.com", Port: 8443}}
		}, "sign_in_hosts[1]:duplicate"},
		"wrong sign-in hosts": {func(in *Input) {
			in.Scope.SignIn = []scope.Host{{Name: "login.example.com", Port: 443}, {Name: "LOGIN.example.com", Port: 443}, {Name: "*.example.com", Port: 443}, {Name: "a.example", Port: 0}}
		}, "sign_in_hosts[1]:duplicate sign_in_hosts[2]:invalid sign_in_hosts[3]:invalid"},
		"too many sign-in hosts": {func(in *Input) {
			for i := range scope.MaxSignInHosts + 1 {
				in.Scope.SignIn = append(in.Scope.SignIn, scope.Host{Name: "login.example.com", Port: i + 1})
			}
		}, "sign_in_hosts:out_of_range"},
		"start URL on a sign-in host": {func(in *Input) {
			in.StartURL, in.Scope.SignIn = "https://login.example.com/", []scope.Host{{Name: "login.example.com", Port: 443}}
		}, "start_url:out_of_scope"},
		"everything at once": {func(in *Input) {
			in.StartURL = "htp//staging"
			in.Scope.Hosts = append(in.Scope.Hosts, scope.Host{Name: "STAGING.example.com", Port: 443}, scope.Host{Name: "*.example.com", Port: 443})
			in.Scope.Allowed = []string{"/a", "/a/", "b"}
		}, "hosts[1]:duplicate hosts[2]:invalid allowed_paths[1]:duplicate allowed_paths[2]:invalid start_url:invalid"},
	} {
		in := input()
		c.change(&in)
		_, err := in.normalise()
		var bad *InvalidError
		if !errors.As(err, &bad) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, e := range bad.Fields {
			s := string(e.Field)
			if e.Index != nil {
				s += fmt.Sprintf("[%d]", *e.Index)
			}
			got = append(got, s+":"+string(e.Reason))
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestWideningEndsAuthorisation(t *testing.T) {
	f := newFixture(t)
	tg := f.authorise(t, f.add(t, input()))
	if !tg.Authorised() || tg.Version != 1 || tg.Authorisation.Reference != "Contract 14" || tg.Authorisation.RecordedBy.Username != "manager" ||
		!slices.Equal(tg.Authorisation.Scope.Hosts, tg.Scope.Hosts) || !slices.Equal(tg.Authorisation.Scope.Excluded, []string{"/logout"}) {
		t.Fatalf("authorised = %+v", tg.Authorisation)
	}
	first := tg.Authorisation.ID

	// Narrowing, and what is not scope, keep it.
	in := tg.Input
	in.Name, in.MaxRequestsPerSec, in.AcceptInvalidCerts, in.StartURL = "shop", 5, true, "https://staging.example.com/home"
	in.Scope.Excluded = []string{"/logout", "/admin"}
	tg, err := f.svc.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, false, meta)
	if err != nil || !tg.Authorised() || tg.Version != 2 || tg.Name != "shop" || !tg.AcceptInvalidCerts {
		t.Fatalf("narrowed = %+v, %v", tg, err)
	}

	// Widening is refused until it is accepted, and changes nothing.
	in = tg.Input
	in.Scope.Hosts = append(slices.Clone(in.Scope.Hosts), scope.Host{Name: "shop.example.com", Port: 443})
	in.Scope.Excluded = []string{"/admin"}
	_, err = f.svc.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, false, meta)
	var widened *WidenedError
	if !errors.As(err, &widened) || len(widened.Changes) != 2 || widened.Changes[0].Host.Name != "shop.example.com" || widened.Changes[1].Path != "/logout" {
		t.Fatalf("widening = %+v, %v", widened, err)
	}
	if got, _ := f.svc.Get(f.ctx, f.viewer, f.project, tg.ID); got.Version != 2 || !got.Authorised() || len(got.Scope.Hosts) != 1 {
		t.Fatalf("a refused edit changed the target: %+v", got)
	}
	tg, err = f.svc.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, true, meta)
	if err != nil || tg.Authorised() || tg.Authorisation == nil || tg.Authorisation.ID != first || tg.Authorisation.End == nil ||
		tg.Authorisation.End.By.Username != "manager" || len(tg.Authorisation.End.Widened) != 2 || len(tg.Authorisation.Scope.Hosts) != 1 {
		t.Fatalf("widened = %+v, %v", tg.Authorisation, err)
	}

	// Undoing the change does not bring it back; widening again is free.
	in.Scope.Hosts, in.Scope.Excluded = in.Scope.Hosts[:1], []string{"/logout", "/admin"}
	if tg, err = f.svc.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, false, meta); err != nil || tg.Authorised() {
		t.Fatalf("undone = %+v, %v", tg, err)
	}
	in.Scope.Excluded = nil
	if tg, err = f.svc.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, false, meta); err != nil || tg.Authorised() || len(tg.Authorisation.End.Widened) != 2 {
		t.Fatalf("widened again = %+v, %v", tg, err)
	}

	tg = f.authorise(t, tg)
	as, err := f.svc.Authorisations(f.ctx, f.viewer, f.project, tg.ID)
	if err != nil || !tg.Authorised() || len(as) != 2 || as[0].ID != tg.Authorisation.ID || as[0].End != nil || as[1].ID != first || as[1].End == nil {
		t.Fatalf("authorisations = %+v, %v", as, err)
	}
	want := "added staging-shop|authorised staging-shop|updated shop [name start_url excluded_paths max_requests_per_second accept_invalid_certificates]|" +
		"updated shop [hosts excluded_paths]|authorisation_ended shop|updated shop [hosts excluded_paths]|updated shop [excluded_paths]|authorised shop"
	if got := strings.Join(f.audits(t), "|"); got != want {
		t.Errorf("audit = %q", got)
	}
}

// A new sign-in host ends the authorisation too (F-008).
func TestSignInHostsWiden(t *testing.T) {
	f := newFixture(t)
	login, api := scope.Host{Name: "login.example.com", Port: 443}, scope.Host{Name: "api.example.com", Port: 443}
	first := input()
	first.Scope.Hosts = append(first.Scope.Hosts, api)
	tg := f.authorise(t, f.add(t, first))
	update := func(end bool, hosts, signIn []scope.Host) error {
		in := tg.Input
		in.Scope.Hosts, in.Scope.SignIn = hosts, signIn
		got, err := f.svc.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, in, end, meta)
		if err == nil {
			tg = got
		}
		return err
	}
	both, one := tg.Scope.Hosts, tg.Scope.Hosts[:1]

	var widened *WidenedError
	if err := update(false, both, []scope.Host{login}); !errors.As(err, &widened) || len(widened.Changes) != 1 ||
		widened.Changes[0].Kind != scope.SignInHostAdded || *widened.Changes[0].Host != login {
		t.Fatalf("widening = %+v, %v", widened, err)
	}
	if err := update(true, both, []scope.Host{login}); err != nil || tg.Authorised() || !slices.Equal(tg.Scope.SignIn, []scope.Host{login}) || len(tg.SignInChecks) != 1 {
		t.Fatalf("widened = %+v, %v", tg, err)
	}
	tg = f.authorise(t, tg)
	if got := tg.Authorisation.Scope; !slices.Equal(got.SignIn, []scope.Host{login}) || !slices.Equal(got.Hosts, both) {
		t.Errorf("authorised scope = %+v", got)
	}
	// An allowed host that is now only for signing in is less than before.
	if err := update(false, one, []scope.Host{login, api}); err != nil || !tg.Authorised() || !slices.Equal(tg.Scope.SignIn, []scope.Host{login, api}) {
		t.Fatalf("narrowed = %+v, %v", tg, err)
	}
	if err := update(false, both, []scope.Host{login}); !errors.As(err, &widened) || len(widened.Changes) != 1 || widened.Changes[0].Kind != scope.HostAdded {
		t.Fatalf("allowed again = %+v, %v", widened, err)
	}
	if err := update(false, one, nil); err != nil || !tg.Authorised() || len(tg.Scope.SignIn) != 0 {
		t.Fatalf("removed = %+v, %v", tg, err)
	}
	want := "added staging-shop|authorised staging-shop|updated staging-shop [sign_in_hosts]|authorisation_ended staging-shop|authorised staging-shop|" +
		"updated staging-shop [hosts sign_in_hosts]|updated staging-shop [sign_in_hosts]"
	if got := strings.Join(f.audits(t), "|"); got != want {
		t.Errorf("audit = %q", got)
	}
}

func TestStaleAndEmptyChanges(t *testing.T) {
	f := newFixture(t)
	tg := f.add(t, input())
	same, err := f.svc.Update(f.ctx, f.manager, f.project, tg.ID, 1, input(), false, meta)
	if err != nil || same.Version != 1 {
		t.Fatalf("nothing changed: %+v, %v", same, err)
	}
	in := input()
	in.MaxRequestsPerSec = 20
	if _, err := f.svc.Update(f.ctx, f.manager, f.project, tg.ID, 1, in, false, meta); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Update(f.ctx, f.manager, f.project, tg.ID, 1, in, true, meta)
	wantErr(t, "stale edit", err, ErrChanged)
	_, err = f.svc.Authorise(f.ctx, f.manager, f.project, tg.ID, 1, "", meta)
	wantErr(t, "stale authorisation", err, ErrChanged)

	var bad *InvalidError
	for _, ref := range []string{strings.Repeat("a", 201), "a\nb"} {
		if _, err := f.svc.Authorise(f.ctx, f.manager, f.project, tg.ID, 2, ref, meta); !errors.As(err, &bad) || bad.Fields[0].Field != FieldReference {
			t.Errorf("reference %q: %v", ref, err)
		}
	}
	in = input()
	in.Name = "other"
	f.add(t, in)
	in.Name = "Staging-Shop"
	ts, _ := f.svc.List(f.ctx, f.manager, f.project)
	_, err = f.svc.Update(f.ctx, f.manager, f.project, ts[0].ID, 1, in, false, meta)
	wantErr(t, "renamed to a taken name", err, ErrNameTaken)
}

func TestTargetAccess(t *testing.T) {
	f := newFixture(t)
	tg := f.add(t, input())
	changes := func(p auth.Principal, project uuid.UUID) map[string]error {
		out := map[string]error{}
		in := input()
		in.Name = "by " + p.Username
		_, out["add"] = f.svc.Add(f.ctx, p, project, in, meta)
		_, out["update"] = f.svc.Update(f.ctx, p, project, tg.ID, 1, input(), false, meta)
		_, out["authorise"] = f.svc.Authorise(f.ctx, p, project, tg.ID, 1, "", meta)
		out["delete"] = f.svc.Delete(f.ctx, p, project, tg.ID, meta)
		return out
	}
	reads := func(p auth.Principal, project uuid.UUID) map[string]error {
		out := map[string]error{}
		_, out["get"] = f.svc.Get(f.ctx, p, project, tg.ID)
		_, out["authorisations"] = f.svc.Authorisations(f.ctx, p, project, tg.ID)
		return out
	}
	each := func(who string, errs map[string]error, want error) {
		t.Helper()
		for op, err := range errs {
			wantErr(t, who+" "+op, err, want)
		}
	}
	each("viewer", changes(f.viewer, f.project), projects.ErrForbidden)
	each("analyst", changes(f.analyst, f.project), projects.ErrForbidden)
	each("outsider", changes(f.outsider, f.project), projects.ErrNotFound)
	each("viewer", reads(f.viewer, f.project), nil)
	each("outsider", reads(f.outsider, f.project), projects.ErrNotFound)
	_, err := f.svc.List(f.ctx, f.outsider, f.project)
	wantErr(t, "outsider list", err, projects.ErrNotFound)

	// Another project's target is never found through one's own (IDOR).
	each("own project", reads(f.outsider, f.other), ErrNotFound)
	errs := changes(f.outsider, f.other)
	wantErr(t, "own project add", errs["add"], nil)
	delete(errs, "add")
	each("own project", errs, ErrNotFound)

	// Archived: read-only, for admins too.
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, meta); err != nil {
		t.Fatal(err)
	}
	each("archived", changes(f.manager, f.project), projects.ErrArchived)
	each("archived, admin", changes(f.admin, f.project), projects.ErrArchived)
	each("archived", reads(f.viewer, f.project), nil)
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, false, meta); err != nil {
		t.Fatal(err)
	}
	each("admin", changes(f.admin, f.project), nil)
	each("deleted", reads(f.admin, f.project), ErrNotFound)

	// Deleting the project deletes its targets.
	f.authorise(t, f.add(t, input()))
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, meta); err != nil {
		t.Fatal(err)
	}
	if err := f.projects.Delete(f.ctx, f.manager, f.project, "acme-webshop", meta); err != nil {
		t.Fatal(err)
	}
	if n, err := f.q.CountTargets(f.ctx, f.project); err != nil || n != 0 {
		t.Errorf("targets left: %d, %v", n, err)
	}
}
