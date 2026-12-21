package projects

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
)

var testMeta = func() auth.RequestMeta {
	ip := netip.MustParseAddr("192.0.2.10")
	return auth.RequestMeta{RequestID: "req-1", ClientIP: &ip}
}()

type fixture struct {
	svc *Service
	q   *sqlc.Queries
	ctx context.Context
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	svc := NewService(pool)
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return at }
	return &fixture{svc: svc, q: sqlc.New(pool), ctx: context.Background()}
}

// user creates an account and returns it as a signed-in principal.
func (f *fixture) user(t *testing.T, name string, role auth.Role) auth.Principal {
	t.Helper()
	u, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{
		Username: name, DisplayName: "", GlobalRole: string(role), PasswordHash: "unused",
	})
	if err != nil {
		t.Fatal(err)
	}
	return auth.Principal{UserID: u.ID, Username: u.Username, Role: role}
}

func (f *fixture) disable(t *testing.T, p auth.Principal) {
	t.Helper()
	if err := f.q.DisableUser(f.ctx, sqlc.DisableUserParams{ID: p.UserID, Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func ptr[T any](v T) *T { return &v }

func (f *fixture) create(t *testing.T, p auth.Principal, name string) View {
	t.Helper()
	v, err := f.svc.Create(f.ctx, p, Settings{Name: &name}, nil, testMeta)
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	return v
}

func (f *fixture) add(t *testing.T, p auth.Principal, project uuid.UUID, u auth.Principal, role Role) {
	t.Helper()
	if _, err := f.svc.AddMember(f.ctx, p, project, u.UserID, role, testMeta); err != nil {
		t.Fatalf("add %s as %s: %v", u.Username, role, err)
	}
}

// auditFor returns the audit entries about a project, oldest first.
func (f *fixture) auditFor(t *testing.T, project uuid.UUID) []sqlc.AuditLog {
	t.Helper()
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []sqlc.AuditLog
	for _, e := range all {
		if e.ProjectID != nil && *e.ProjectID == project {
			out = append(out, e)
		}
	}
	return out
}

func actions(es []sqlc.AuditLog) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Action)
	}
	return out
}

func wantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: err = %v, want %v", what, got, want)
	}
}

func TestCreateProject(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	admin := f.user(t, "root", auth.RoleAdmin)
	alex := f.user(t, "alex", auth.RoleUser)

	for _, name := range []string{"ab", "Acme", "acme_shop", "acme shop", "-", string(make([]byte, 65))} {
		_, err := f.svc.Create(f.ctx, jane, Settings{Name: ptr(name)}, nil, testMeta)
		wantErr(t, "name "+name, err, ErrInvalidName)
	}
	_, err := f.svc.Create(f.ctx, jane, Settings{Name: ptr("acme"), CVSSVersion: ptr("2.0")}, nil, testMeta)
	wantErr(t, "cvss 2.0", err, ErrInvalidInput)

	v, err := f.svc.Create(f.ctx, jane, Settings{Name: ptr("acme-webshop"), Description: ptr("  Web shop  "), ReportLanguage: ptr("es")}, nil, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	if v.MyRole != RoleManager || v.MemberCount != 1 || v.Description != "Web shop" || v.ReportLanguage != "es" ||
		v.CVSSVersion != "4.0" || v.CreatedByUsername != "jane" || v.ArchivedAt != nil {
		t.Fatalf("view = %+v", v)
	}
	if got := actions(f.auditFor(t, v.ID)); fmt.Sprint(got) != "[project_created member_added]" {
		t.Fatalf("audit = %v", got)
	}
	ev := f.auditFor(t, v.ID)[1]
	var details map[string]any
	_ = json.Unmarshal(ev.Details, &details)
	if *ev.ActorUserID != jane.UserID || *ev.TargetUserID != jane.UserID || details["role"] != "manager" ||
		details["project_name"] != "acme-webshop" || ev.RequestID == nil || *ev.RequestID != "req-1" {
		t.Fatalf("member_added entry = %+v %v", ev, details)
	}

	_, err = f.svc.Create(f.ctx, alex, Settings{Name: ptr("acme-webshop")}, nil, testMeta)
	wantErr(t, "duplicate name", err, ErrNameTaken)

	// Only admins choose the first Manager, and only an active user.
	_, err = f.svc.Create(f.ctx, jane, Settings{Name: ptr("billing-api")}, &alex.UserID, testMeta)
	wantErr(t, "non-admin first manager", err, ErrForbidden)
	_, err = f.svc.Create(f.ctx, admin, Settings{Name: ptr("billing-api")}, ptr(uuid.New()), testMeta)
	wantErr(t, "unknown first manager", err, ErrInvalidUser)
	dis := f.user(t, "gone", auth.RoleUser)
	f.disable(t, dis)
	_, err = f.svc.Create(f.ctx, admin, Settings{Name: ptr("billing-api")}, &dis.UserID, testMeta)
	wantErr(t, "disabled first manager", err, ErrInvalidUser)

	b, err := f.svc.Create(f.ctx, admin, Settings{Name: ptr("billing-api")}, &alex.UserID, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	if b.MyRole != RoleAdmin {
		t.Errorf("admin who picked another manager: my role = %s, want admin", b.MyRole)
	}
	ms, err := f.svc.Members(f.ctx, alex, b.ID)
	if err != nil || len(ms) != 1 || ms[0].UserID != alex.UserID || ms[0].Role != RoleManager {
		t.Fatalf("members = %+v, %v", ms, err)
	}
}

func TestVisibility(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	alex := f.user(t, "alex", auth.RoleUser)
	admin := f.user(t, "root", auth.RoleAdmin)
	a := f.create(t, jane, "acme-webshop")
	b := f.create(t, alex, "billing-api")
	f.add(t, alex, b.ID, jane, RoleViewer)
	old := f.create(t, jane, "old-landing")
	if _, err := f.svc.SetArchived(f.ctx, jane, old.ID, true, testMeta); err != nil {
		t.Fatal(err)
	}

	names := func(p auth.Principal, st Status, name *string) string {
		vs, err := f.svc.List(f.ctx, p, ListFilter{Status: st, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, v := range vs {
			out += v.Name + ":" + string(v.MyRole) + " "
		}
		return out
	}
	cases := []struct {
		who    auth.Principal
		status Status
		name   *string
		want   string
	}{
		{alex, StatusActive, nil, "billing-api:manager "},
		{jane, StatusActive, nil, "acme-webshop:manager billing-api:viewer "},
		{jane, "", nil, "acme-webshop:manager billing-api:viewer "},
		{jane, StatusArchived, nil, "old-landing:manager "},
		{jane, StatusAll, nil, "acme-webshop:manager billing-api:viewer old-landing:manager "},
		{admin, StatusAll, nil, "acme-webshop:admin billing-api:admin old-landing:admin "},
		{jane, StatusAll, ptr("billing-api"), "billing-api:viewer "},
		{alex, StatusAll, ptr("acme-webshop"), ""},
	}
	for _, c := range cases {
		if got := names(c.who, c.status, c.name); got != c.want {
			t.Errorf("list as %s (%s, %v): %q, want %q", c.who.Username, c.status, c.name, got, c.want)
		}
	}
	if _, err := f.svc.List(f.ctx, jane, ListFilter{Status: "deleted"}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("unknown status: %v", err)
	}

	// A project the caller cannot see is indistinguishable from none.
	for _, id := range []uuid.UUID{a.ID, uuid.New()} {
		_, err := f.svc.Get(f.ctx, alex, id)
		wantErr(t, "get as outsider", err, ErrNotFound)
		_, err = f.svc.Access(f.ctx, alex, id)
		wantErr(t, "access as outsider", err, ErrNotFound)
		_, err = f.svc.Members(f.ctx, alex, id)
		wantErr(t, "members as outsider", err, ErrNotFound)
		_, err = f.svc.Update(f.ctx, alex, id, Settings{Description: ptr("x")}, testMeta)
		wantErr(t, "update as outsider", err, ErrNotFound)
	}
	acc, err := f.svc.Access(f.ctx, admin, a.ID)
	if err != nil || !acc.Admin || acc.Role != RoleAdmin || !acc.Allows(RoleManager) {
		t.Errorf("admin access = %+v, %v", acc, err)
	}
	acc, err = f.svc.Access(f.ctx, jane, b.ID)
	if err != nil || acc.Allows(RoleAnalyst) || !acc.Allows(RoleViewer) {
		t.Errorf("viewer access = %+v, %v", acc, err)
	}
}

func TestUpdateProject(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	sam := f.user(t, "sam", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	f.create(t, jane, "billing-api")
	f.add(t, jane, a.ID, sam, RoleAnalyst)

	_, err := f.svc.Update(f.ctx, sam, a.ID, Settings{Description: ptr("x")}, testMeta)
	wantErr(t, "analyst update", err, ErrForbidden)
	_, err = f.svc.Update(f.ctx, jane, a.ID, Settings{Name: ptr("billing-api")}, testMeta)
	wantErr(t, "rename to a taken name", err, ErrNameTaken)
	_, err = f.svc.Update(f.ctx, jane, a.ID, Settings{Description: ptr(string(make([]rune, 501)))}, testMeta)
	wantErr(t, "long description", err, ErrInvalidInput)

	v, err := f.svc.Update(f.ctx, jane, a.ID, Settings{Name: ptr("acme-shop"), CVSSVersion: ptr("3.1"), ReportLanguage: ptr("en")}, testMeta)
	if err != nil || v.Name != "acme-shop" || v.CVSSVersion != "3.1" {
		t.Fatalf("update = %+v, %v", v, err)
	}
	if _, err := f.svc.Update(f.ctx, jane, a.ID, Settings{Name: ptr("acme-shop")}, testMeta); err != nil {
		t.Fatal(err)
	}
	es := f.auditFor(t, a.ID)
	var updates []map[string]any
	for _, e := range es {
		if e.Action == string(audit.ActionProjectUpdated) {
			var d map[string]any
			_ = json.Unmarshal(e.Details, &d)
			updates = append(updates, d)
		}
	}
	if len(updates) != 1 || fmt.Sprint(updates[0]["fields"]) != "[name cvss_version]" ||
		updates[0]["previous_name"] != "acme-webshop" || updates[0]["project_name"] != "acme-shop" {
		t.Fatalf("project_updated entries = %v (a change-free update must not be audited)", updates)
	}
}

func TestArchivedProjectIsReadOnly(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	sam := f.user(t, "sam", auth.RoleUser)
	lola := f.user(t, "lola", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	f.add(t, jane, a.ID, sam, RoleViewer)

	_, err := f.svc.SetArchived(f.ctx, sam, a.ID, true, testMeta)
	wantErr(t, "viewer archives", err, ErrForbidden)
	v, err := f.svc.SetArchived(f.ctx, jane, a.ID, true, testMeta)
	if err != nil || v.ArchivedAt == nil {
		t.Fatalf("archive = %+v, %v", v, err)
	}
	_, err = f.svc.SetArchived(f.ctx, jane, a.ID, true, testMeta)
	wantErr(t, "archive twice", err, ErrArchived)
	_, err = f.svc.Update(f.ctx, jane, a.ID, Settings{Description: ptr("x")}, testMeta)
	wantErr(t, "update archived", err, ErrArchived)
	_, err = f.svc.AddMember(f.ctx, jane, a.ID, lola.UserID, RoleViewer, testMeta)
	wantErr(t, "add member to archived", err, ErrArchived)
	_, err = f.svc.ChangeMemberRole(f.ctx, jane, a.ID, sam.UserID, RoleAnalyst, testMeta)
	wantErr(t, "change role in archived", err, ErrArchived)
	err = f.svc.RemoveMember(f.ctx, jane, a.ID, sam.UserID, testMeta)
	wantErr(t, "remove member from archived", err, ErrArchived)
	// Reading still works.
	if _, err := f.svc.Members(f.ctx, sam, a.ID); err != nil {
		t.Fatal(err)
	}

	v, err = f.svc.SetArchived(f.ctx, jane, a.ID, false, testMeta)
	if err != nil || v.ArchivedAt != nil {
		t.Fatalf("restore = %+v, %v", v, err)
	}
	_, err = f.svc.SetArchived(f.ctx, jane, a.ID, false, testMeta)
	wantErr(t, "restore active", err, ErrNotArchived)
	if got := actions(f.auditFor(t, a.ID)); fmt.Sprint(got) != "[project_created member_added member_added project_archived project_restored]" {
		t.Fatalf("audit = %v", got)
	}
}

func TestDeleteProject(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	sam := f.user(t, "sam", auth.RoleUser)
	admin := f.user(t, "root", auth.RoleAdmin)
	a := f.create(t, jane, "acme-webshop")
	f.add(t, jane, a.ID, sam, RoleAnalyst)

	err := f.svc.Delete(f.ctx, jane, a.ID, "acme-webshop", testMeta)
	wantErr(t, "delete active", err, ErrNotArchived)
	if _, err := f.svc.SetArchived(f.ctx, jane, a.ID, true, testMeta); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "analyst deletes", f.svc.Delete(f.ctx, sam, a.ID, "acme-webshop", testMeta), ErrForbidden)
	wantErr(t, "wrong confirmation", f.svc.Delete(f.ctx, jane, a.ID, "acme", testMeta), ErrConfirmMismatch)

	if err := f.svc.Delete(f.ctx, admin, a.ID, "acme-webshop", testMeta); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Get(f.ctx, admin, a.ID)
	wantErr(t, "get deleted", err, ErrNotFound)
	if ms, err := f.q.ListProjectMembers(f.ctx, sqlc.ListProjectMembersParams{ProjectID: a.ID}); err != nil || len(ms) != 0 {
		t.Fatalf("members after delete = %v, %v", ms, err)
	}

	// The history stays, and the search still names the deleted project.
	if got := actions(f.auditFor(t, a.ID)); fmt.Sprint(got) != "[project_created member_added member_added project_archived project_deleted]" {
		t.Fatalf("audit = %v", got)
	}
	rows, err := audit.NewReader(f.q).Search(f.ctx, audit.Filter{Action: string(audit.ActionProjectDeleted)})
	if err != nil || len(rows) != 1 || rows[0].ProjectID == nil || *rows[0].ProjectID != a.ID || rows[0].ProjectName != nil {
		t.Fatalf("search = %+v, %v", rows, err)
	}
	var d map[string]any
	_ = json.Unmarshal(rows[0].Details, &d)
	if d["project_name"] != "acme-webshop" {
		t.Fatalf("details = %v", d)
	}

	// The name can be reused.
	f.create(t, sam, "acme-webshop")
}

func TestMembers(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	sam := f.user(t, "sam", auth.RoleUser)
	lola := f.user(t, "lola", auth.RoleUser)
	alex := f.user(t, "alex", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	b := f.create(t, alex, "billing-api")
	f.add(t, jane, a.ID, sam, RoleAnalyst)

	_, err := f.svc.AddMember(f.ctx, sam, a.ID, lola.UserID, RoleViewer, testMeta)
	wantErr(t, "analyst adds", err, ErrForbidden)
	_, err = f.svc.AddMember(f.ctx, alex, a.ID, lola.UserID, RoleViewer, testMeta)
	wantErr(t, "outsider adds", err, ErrNotFound)
	_, err = f.svc.AddMember(f.ctx, jane, a.ID, sam.UserID, RoleViewer, testMeta)
	wantErr(t, "add twice", err, ErrAlreadyMember)
	_, err = f.svc.AddMember(f.ctx, jane, a.ID, uuid.New(), RoleViewer, testMeta)
	wantErr(t, "add unknown user", err, ErrInvalidUser)
	_, err = f.svc.AddMember(f.ctx, jane, a.ID, lola.UserID, RoleAdmin, testMeta)
	wantErr(t, "add as admin role", err, ErrInvalidInput)

	// A member of another project is not a member here (IDOR).
	_, err = f.svc.ChangeMemberRole(f.ctx, jane, a.ID, alex.UserID, RoleViewer, testMeta)
	wantErr(t, "change role of a member of another project", err, ErrMemberNotFound)
	wantErr(t, "remove a member of another project", f.svc.RemoveMember(f.ctx, jane, a.ID, alex.UserID, testMeta), ErrMemberNotFound)
	if ms, _ := f.svc.Members(f.ctx, alex, b.ID); len(ms) != 1 {
		t.Fatalf("project b members changed: %+v", ms)
	}

	m, err := f.svc.ChangeMemberRole(f.ctx, jane, a.ID, sam.UserID, RoleViewer, testMeta)
	if err != nil || m.Role != RoleViewer {
		t.Fatalf("change role = %+v, %v", m, err)
	}
	f.add(t, jane, a.ID, lola, RoleAnalyst)
	f.disable(t, lola)
	dis := f.user(t, "gone", auth.RoleUser)
	f.disable(t, dis)
	_, err = f.svc.AddMember(f.ctx, jane, a.ID, dis.UserID, RoleViewer, testMeta)
	wantErr(t, "add disabled user", err, ErrInvalidUser)

	ms, err := f.svc.Members(f.ctx, sam, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, m := range ms {
		got += fmt.Sprintf("%s:%s:%v ", m.Username, m.Role, m.Disabled)
	}
	if got != "jane:manager:false lola:analyst:true sam:viewer:false " {
		t.Fatalf("members = %q", got)
	}

	if err := f.svc.RemoveMember(f.ctx, jane, a.ID, sam.UserID, testMeta); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Get(f.ctx, sam, a.ID)
	wantErr(t, "removed member reads", err, ErrNotFound)

	var changed map[string]any
	for _, e := range f.auditFor(t, a.ID) {
		if e.Action == string(audit.ActionMemberRoleChanged) {
			_ = json.Unmarshal(e.Details, &changed)
			if *e.TargetUserID != sam.UserID {
				t.Errorf("role change target = %v", e.TargetUserID)
			}
		}
	}
	if changed["from"] != "analyst" || changed["to"] != "viewer" {
		t.Fatalf("member_role_changed details = %v", changed)
	}
}

func TestLastManager(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	sam := f.user(t, "sam", auth.RoleUser)
	admin := f.user(t, "root", auth.RoleAdmin)
	a := f.create(t, jane, "acme-webshop")

	wantErr(t, "remove last manager", f.svc.RemoveMember(f.ctx, jane, a.ID, jane.UserID, testMeta), ErrLastManager)
	_, err := f.svc.ChangeMemberRole(f.ctx, jane, a.ID, jane.UserID, RoleAnalyst, testMeta)
	wantErr(t, "demote last manager", err, ErrLastManager)

	// A disabled manager still counts: an admin assigns a new one.
	f.disable(t, jane)
	wantErr(t, "remove disabled last manager", f.svc.RemoveMember(f.ctx, admin, a.ID, jane.UserID, testMeta), ErrLastManager)
	f.add(t, admin, a.ID, sam, RoleManager)
	if err := f.svc.RemoveMember(f.ctx, admin, a.ID, jane.UserID, testMeta); err != nil {
		t.Fatal(err)
	}

	// Removing both managers at once: the project row lock serialises the
	// two changes, so exactly one succeeds.
	b := f.create(t, sam, "billing-api")
	lola := f.user(t, "lola", auth.RoleUser)
	f.add(t, sam, b.ID, lola, RoleManager)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, target := range []auth.Principal{sam, lola} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = f.svc.RemoveMember(f.ctx, admin, b.ID, target.UserID, testMeta)
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrLastManager):
		default:
			t.Fatalf("concurrent remove: %v", err)
		}
	}
	n, err := f.q.CountProjectManagers(f.ctx, b.ID)
	if ok != 1 || err != nil || n != 1 {
		t.Fatalf("successes = %d (%v), managers left = %d, %v", ok, errs, n, err)
	}
}

func TestCandidates(t *testing.T) {
	f := newFixture(t)
	jane := f.user(t, "jane", auth.RoleUser)
	sam := f.user(t, "sam", auth.RoleUser)
	a := f.create(t, jane, "acme-webshop")
	f.add(t, jane, a.ID, sam, RoleAnalyst)
	f.user(t, "la_ura", auth.RoleUser)
	f.user(t, "laxura", auth.RoleUser)
	gone := f.user(t, "la_gone", auth.RoleUser)
	f.disable(t, gone)
	for i := range 12 {
		f.user(t, fmt.Sprintf("bulk%02d", i), auth.RoleUser)
	}

	search := func(p auth.Principal, q string) ([]string, int64, error) {
		cs, total, err := f.svc.Candidates(f.ctx, p, a.ID, q)
		names := make([]string, 0, len(cs))
		for _, c := range cs {
			names = append(names, c.Username)
		}
		return names, total, err
	}
	// "_" matches itself only; disabled users and members never appear.
	if got, total, err := search(jane, "la_"); err != nil || fmt.Sprint(got) != "[la_ura]" || total != 1 {
		t.Errorf("search la_ = %v %d %v", got, total, err)
	}
	if got, _, err := search(jane, "%%"); err != nil || len(got) != 0 {
		t.Errorf("search %%%% = %v %v", got, err)
	}
	if got, _, err := search(jane, "jan"); err != nil || len(got) != 0 {
		t.Errorf("members must not be candidates: %v %v", got, err)
	}
	if got, total, err := search(jane, "bulk"); err != nil || len(got) != MaxCandidates || total != 12 {
		t.Errorf("search bulk = %d results, total %d, %v", len(got), total, err)
	}
	for _, q := range []string{"l", " l ", string(make([]rune, 65))} {
		_, _, err := search(jane, q)
		wantErr(t, fmt.Sprintf("query %q", q), err, ErrInvalidQuery)
	}
	_, _, err := search(sam, "la")
	wantErr(t, "analyst searches", err, ErrForbidden)
	outsider := f.user(t, "alex", auth.RoleUser)
	_, _, err = search(outsider, "la")
	wantErr(t, "outsider searches", err, ErrNotFound)
}
