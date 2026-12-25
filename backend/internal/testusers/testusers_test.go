package testusers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/targets"
)

var meta = auth.RequestMeta{RequestID: "req-1"}

type publicDNS struct{}

func (publicDNS) Resolve(_ context.Context, names []string) (gateway.Answer, error) {
	out := gateway.Answer{Addresses: map[string][]netip.Addr{}}
	for _, n := range names {
		out.Addresses[n] = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	return out, nil
}

// fakeOpener opens nothing: it returns what it has.
type fakeOpener struct {
	out   signin.OpenedCertificate
	err   error
	calls int
}

func (f *fakeOpener) Open(context.Context, []byte, signin.Secret) (signin.OpenedCertificate, error) {
	f.calls++
	return f.out, f.err
}

type fixture struct {
	svc                                       *Service
	opener                                    *fakeOpener
	pool                                      *pgxpool.Pool
	projects                                  *projects.Service
	targets                                   *targets.Service
	q                                         *sqlc.Queries
	ctx                                       context.Context
	manager, analyst, viewer, outsider, admin auth.Principal
	project, other, target, otherTarget       uuid.UUID
}

func box(t *testing.T, b byte) *secrets.Box {
	t.Helper()
	out, err := secrets.New(slices.Repeat([]byte{b}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	f := &fixture{
		opener: &fakeOpener{}, pool: pool, projects: projects.NewService(pool), targets: targets.NewService(pool, publicDNS{}), q: sqlc.New(pool), ctx: context.Background(),
	}
	f.svc = NewService(pool, box(t, 1), f.opener)
	user := func(name string, role auth.Role) auth.Principal {
		u, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Username: name, GlobalRole: string(role), PasswordHash: "unused"})
		if err != nil {
			t.Fatal(err)
		}
		return auth.Principal{UserID: u.ID, Username: u.Username, Role: role}
	}
	f.manager, f.analyst, f.viewer = user("manager", auth.RoleUser), user("analyst", auth.RoleUser), user("viewer", auth.RoleUser)
	f.outsider, f.admin = user("outsider", auth.RoleUser), user("root", auth.RoleAdmin)
	create := func(p auth.Principal, name string) (project, target uuid.UUID) {
		v, err := f.projects.Create(f.ctx, p, projects.Settings{Name: &name}, nil, meta)
		if err != nil {
			t.Fatal(err)
		}
		tg, err := f.targets.Add(f.ctx, p, v.ID, targets.Input{
			Name: "staging-shop", StartURL: "https://staging.example.com/", MaxRequestsPerSec: 10,
			Scope: scope.Scope{Hosts: []scope.Host{{Name: "staging.example.com", Port: 443}}, SignIn: []scope.Host{{Name: "login.example.com", Port: 443}}},
		}, meta)
		if err != nil {
			t.Fatal(err)
		}
		return v.ID, tg.ID
	}
	f.project, f.target = create(f.manager, "acme-webshop")
	f.other, f.otherTarget = create(f.outsider, "billing-api")
	for u, r := range map[uuid.UUID]projects.Role{f.analyst.UserID: projects.RoleAnalyst, f.viewer.UserID: projects.RoleViewer} {
		if _, err := f.projects.AddMember(f.ctx, f.manager, f.project, u, r, meta); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func page(name string) signin.Input {
	return signin.Input{
		Name: name, Method: signin.MethodPage,
		Settings: signin.Settings{
			Username: "test@example.com", Page: &signin.Page{URL: "https://login.example.com/"}, TOTP: &signin.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30},
		},
		Credentials: signin.Credentials{Password: "Password-Value-1", TOTPSeed: "JBSWY3DPEHPK3PXP"},
	}
}

func (f *fixture) add(t *testing.T, in signin.Input, file *File) TestUser {
	t.Helper()
	u, err := f.svc.Add(f.ctx, f.manager, f.project, f.target, in, file, meta)
	if err != nil {
		t.Fatalf("%v %+v", err, err)
	}
	return u
}

func (f *fixture) update(u TestUser, in signin.Input, file *File) (TestUser, error) {
	return f.svc.Update(f.ctx, f.manager, f.project, f.target, u.ID, u.Version, in, file, meta)
}

func kinds(u TestUser) []string {
	var out []string
	for _, c := range u.Credentials {
		out = append(out, string(c.Kind))
	}
	return out
}

// value decrypts a credential as whatever signs in will.
func (f *fixture) value(t *testing.T, u TestUser, k signin.Kind) string {
	t.Helper()
	var v []byte
	if err := f.pool.QueryRow(f.ctx, "SELECT value FROM target_test_user_credentials WHERE test_user_id = $1 AND kind = $2", u.ID, string(k)).Scan(&v); err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.box.Open(v, boundTo(u.ID, k))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func (f *fixture) audits(t *testing.T) []string {
	t.Helper()
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range all {
		if !strings.HasPrefix(e.Action, "test_user_") {
			continue
		}
		var d map[string]any
		if err := json.Unmarshal(e.Details, &d); err != nil {
			t.Fatal(err)
		}
		if d["project_name"] != "acme-webshop" || d["target_name"] != "staging-shop" || d["target_id"] != f.target.String() || d["test_user_id"] == nil {
			t.Errorf("%s: %v", e.Action, d)
		}
		s := fmt.Sprintf("%s %v %v", strings.TrimPrefix(e.Action, "test_user_"), d["test_user_name"], d["method"])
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

func TestLifeOfATestUser(t *testing.T) {
	f := newFixture(t)
	u := f.add(t, page("Customer"), nil)
	if u.Name != "Customer" || u.Version != 1 || u.CreatedBy != "manager" || !u.Readable || !slices.Equal(kinds(u), []string{"password", "totp_seed"}) ||
		u.Credentials[0].SetBy != "manager" || u.Credentials[0].SetAt.IsZero() {
		t.Fatalf("added = %+v", u)
	}

	// Without changes nothing is written.
	in := page("Customer")
	in.Credentials = signin.Credentials{}
	if same, err := f.update(u, in, nil); err != nil || same.Version != 1 {
		t.Fatalf("same = %+v, %v", same, err)
	}
	// An admin types the password again: the seed is still the manager's.
	in.Name, in.Settings.Username, in.Credentials.Password = "Shopper", "other@example.com", "Password-Value-2"
	u2, err := f.svc.Update(f.ctx, f.admin, f.project, f.target, u.ID, 1, in, nil, meta)
	if err != nil {
		t.Fatal(err)
	}
	if u2.Version != 2 || u2.Credentials[0].SetBy != "root" || u2.Credentials[1].SetBy != "manager" ||
		f.value(t, u2, signin.KindPassword) != "Password-Value-2" || f.value(t, u2, signin.KindTOTPSeed) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("edited = %+v", u2)
	}
	_, err = f.update(u, in, nil)
	wantErr(t, "old version", err, ErrChanged)

	// It goes to another place: everything again, and nothing was saved.
	in.Settings.Page.URL, in.Credentials.Password = "https://staging.example.com/login", ""
	var bad *signin.InvalidError
	if _, err := f.update(u2, in, nil); !errors.As(err, &bad) || len(bad.Fields) != 2 || bad.Fields[0].Reason != signin.ReasonAgain {
		t.Fatalf("err = %v", err)
	}
	// Another method leaves nothing of the first.
	basic := signin.Input{
		Name: "Shopper", Method: signin.MethodHTTP, Settings: signin.Settings{Username: "a", HTTP: &signin.HTTPAuth{Scheme: signin.SchemeBasic}},
		Credentials: signin.Credentials{Password: "Password-Value-3"},
	}
	u3, err := f.update(u2, basic, nil)
	if err != nil || !slices.Equal(kinds(u3), []string{"password"}) || u3.Settings.Page != nil {
		t.Fatalf("other method = %+v, %v", u3, err)
	}
	if err := f.svc.Delete(f.ctx, f.manager, f.project, f.target, u.ID, meta); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM target_test_user_credentials").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d credentials left, %v", left, err)
	}
	_, err = f.svc.Get(f.ctx, f.manager, f.project, f.target, u.ID)
	wantErr(t, "deleted", err, ErrNotFound)
	if got, want := f.audits(t), []string{
		"added Customer login_page", "updated Shopper login_page [name password username]",
		"updated Shopper http_auth [http_auth login_page method password totp totp_seed username]", "deleted Shopper http_auth",
	}; !slices.Equal(got, want) {
		t.Errorf("audit = %q", got)
	}
}

// No credential is readable in the database, in what the service returns or
// in the audit log.
func TestCredentialsStayHidden(t *testing.T) {
	f := newFixture(t)
	f.opener.out = signin.OpenedCertificate{PEM: "Key-Value-1", Subject: "CN=a", Issuer: "CN=b", NotAfter: time.Now()}
	in := signin.Input{
		Name: "Token", Method: signin.MethodToken,
		Settings: signin.Settings{
			Tokens:      &signin.Tokens{Items: []signin.TokenItem{{Name: "X-Api-Key"}}, Hosts: []scope.Host{{Name: "staging.example.com", Port: 443}}},
			Certificate: &signin.Certificate{Hosts: []scope.Host{{Name: "login.example.com", Port: 443}}},
		},
		Credentials: signin.Credentials{TokenValues: []signin.Secret{"Token-Value-1"}},
	}
	u := f.add(t, in, &File{Content: []byte("File-Value-1"), Password: "File-Password-1"})
	f.add(t, page("Customer"), nil)
	if f.value(t, u, signin.KindCertificate) != "Key-Value-1" || f.value(t, u, "header:x-api-key") != "Token-Value-1" {
		t.Error("not stored")
	}
	all, err := f.svc.List(f.ctx, f.viewer, f.project, f.target)
	if err != nil || len(all) != 2 {
		t.Fatal(all, err)
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	var rows string
	if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT string_agg(t::text, '') FROM target_test_users t)
		|| (SELECT string_agg(encode(value, 'escape') || kind, '') FROM target_test_user_credentials) || (SELECT string_agg(a::text, '') FROM audit_log a)`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(b), rows, fmt.Sprintf("%+v", all)} {
		for _, v := range []string{"Token-Value-1", "Key-Value-1", "File-Value-1", "File-Password-1", "Password-Value-1", "JBSWY3DP"} {
			if strings.Contains(out, v) {
				t.Errorf("%s is readable", v)
			}
		}
	}
}

func TestOtherRowsAndKeys(t *testing.T) {
	f := newFixture(t)
	a, b := f.add(t, page("A"), nil), f.add(t, page("B"), nil)
	// A credential moved to another test user is of no use there.
	if _, err := f.pool.Exec(f.ctx, `UPDATE target_test_user_credentials SET value = (SELECT value FROM target_test_user_credentials WHERE test_user_id = $1 AND kind = 'password')
		WHERE test_user_id = $2 AND kind = 'password'`, a.ID, b.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Get(f.ctx, f.manager, f.project, f.target, b.ID)
	if err != nil || got.Readable {
		t.Fatalf("moved = %+v, %v", got, err)
	}
	f.svc.box = box(t, 2)
	got, err = f.svc.Get(f.ctx, f.manager, f.project, f.target, a.ID)
	if err != nil || got.Readable || len(got.Credentials) != 2 {
		t.Fatalf("another key = %+v, %v", got, err)
	}
	in := page("A")
	in.Credentials.TOTPSeed = ""
	var bad *signin.InvalidError
	if _, err := f.update(got, in, nil); !errors.As(err, &bad) || len(bad.Fields) != 1 || bad.Fields[0].Field != signin.FieldTOTPSeed || bad.Fields[0].Reason != signin.ReasonAgain {
		t.Fatalf("err = %v", err)
	}
	if got, err = f.update(got, page("A"), nil); err != nil || !got.Readable {
		t.Errorf("typed again = %+v, %v", got, err)
	}
}

// The number of a one-time code is of no use with another period: all the next
// ones would look as if they had been used.
func TestAnotherPeriodForgetsTheLastCode(t *testing.T) {
	f := newFixture(t)
	in := page("Customer")
	in.Settings.TOTP.Period = 30
	u := f.add(t, in, nil)
	if _, err := f.pool.Exec(f.ctx, "UPDATE target_test_users SET last_code = 100"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		period int
		want   int64
	}{{"Shopper", 30, 100}, {"Shopper", 60, 0}} {
		in.Name, in.Settings.TOTP.Period = c.name, c.period
		got, err := f.update(u, in, nil)
		if err != nil || got.LastCode != c.want {
			t.Errorf("%+v: last code %d, %v", c, got.LastCode, err)
		}
		u = got
	}
}

func TestLimitAndNames(t *testing.T) {
	f := newFixture(t)
	a := f.add(t, page("Customer"), nil)
	_, err := f.svc.Add(f.ctx, f.manager, f.project, f.target, page("CUSTOMER"), nil, meta)
	wantErr(t, "same name", err, ErrNameTaken)
	// Two people add the second one at once.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = f.svc.Add(f.ctx, f.manager, f.project, f.target, page(fmt.Sprint("Admin ", i)), nil, meta)
		})
	}
	wg.Wait()
	added := 0
	for _, err := range errs {
		if err == nil {
			added++
		} else {
			wantErr(t, "third", err, ErrLimit)
		}
	}
	us, err := f.svc.List(f.ctx, f.manager, f.project, f.target)
	if err != nil || added != 1 || len(us) != 2 {
		t.Fatalf("%d added, %d test users, %v", added, len(us), err)
	}
	in := page("customer")
	in.Credentials = signin.Credentials{}
	_, err = f.update(us[1], in, nil)
	wantErr(t, "renamed to the other", err, ErrNameTaken)
	// The first slot is free again.
	if err := f.svc.Delete(f.ctx, f.manager, f.project, f.target, a.ID, meta); err != nil {
		t.Fatal(err)
	}
	f.add(t, page("Customer"), nil)
	// They go with their target.
	if err := f.targets.Delete(f.ctx, f.manager, f.project, f.target, meta); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM target_test_users").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d left, %v", left, err)
	}
}

func TestAccess(t *testing.T) {
	f := newFixture(t)
	u := f.add(t, page("Customer"), nil)
	file := &File{Content: []byte("x")}
	ops := map[string]func(p auth.Principal, project, target, id uuid.UUID) error{
		"get": func(p auth.Principal, project, target, id uuid.UUID) error {
			_, err := f.svc.Get(f.ctx, p, project, target, id)
			return err
		},
		"add": func(p auth.Principal, project, target, _ uuid.UUID) error {
			_, err := f.svc.Add(f.ctx, p, project, target, page("x"), file, meta)
			return err
		},
		"update": func(p auth.Principal, project, target, id uuid.UUID) error {
			_, err := f.svc.Update(f.ctx, p, project, target, id, 1, page("x"), file, meta)
			return err
		},
		"delete": func(p auth.Principal, project, target, id uuid.UUID) error {
			return f.svc.Delete(f.ctx, p, project, target, id, meta)
		},
	}
	for name, op := range ops {
		wantErr(t, name+" as viewer", op(f.viewer, f.project, f.target, u.ID), projects.ErrForbidden)
		wantErr(t, name+" as analyst", op(f.analyst, f.project, f.target, u.ID), projects.ErrForbidden)
		wantErr(t, name+" as outsider", op(f.outsider, f.project, f.target, u.ID), projects.ErrNotFound)
		wantErr(t, name+" with another project's target", op(f.outsider, f.other, f.target, u.ID), targets.ErrNotFound)
		if name != "add" {
			wantErr(t, name+" with another target's test user", op(f.outsider, f.other, f.otherTarget, u.ID), ErrNotFound)
		}
	}
	for _, p := range []auth.Principal{f.viewer, f.analyst, f.manager, f.admin} {
		if us, err := f.svc.List(f.ctx, p, f.project, f.target); err != nil || len(us) != 1 {
			t.Errorf("list as %s: %v, %v", p.Username, us, err)
		}
	}
	_, err := f.svc.List(f.ctx, f.outsider, f.project, f.target)
	wantErr(t, "list as outsider", err, projects.ErrNotFound)
	_, err = f.svc.List(f.ctx, f.outsider, f.other, f.target)
	wantErr(t, "list another's target", err, targets.ErrNotFound)

	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, meta); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"add", "update", "delete"} {
		wantErr(t, name+" archived", ops[name](f.manager, f.project, f.target, u.ID), projects.ErrArchived)
	}
	if err := ops["get"](f.manager, f.project, f.target, u.ID); err != nil {
		t.Errorf("get archived: %v", err)
	}
	if f.opener.calls != 0 {
		t.Errorf("%d files opened for people who may not", f.opener.calls)
	}
}

func TestCertificateErrors(t *testing.T) {
	f := newFixture(t)
	in := signin.Input{Name: "Cert", Method: signin.MethodCertificate, Settings: signin.Settings{Certificate: &signin.Certificate{Hosts: []scope.Host{{Name: "staging.example.com", Port: 443}}}}}
	f.opener.err = signin.ErrBusy
	_, err := f.svc.Add(f.ctx, f.manager, f.project, f.target, in, &File{Content: []byte("x")}, meta)
	wantErr(t, "busy", err, signin.ErrBusy)
	f.opener.err, f.opener.out = nil, signin.OpenedCertificate{Problem: signin.ReasonWrongPassword, Field: signin.FieldCertificatePassword}
	var bad *signin.InvalidError
	if _, err := f.svc.Add(f.ctx, f.manager, f.project, f.target, in, &File{Content: []byte("x")}, meta); !errors.As(err, &bad) || bad.Fields[0].Reason != signin.ReasonWrongPassword {
		t.Errorf("err = %v", err)
	}
	if len(f.audits(t)) != 0 {
		t.Error("audited")
	}
}
