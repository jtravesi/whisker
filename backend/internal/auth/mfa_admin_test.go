package auth

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// codeAt returns the TOTP code of secret at t.
func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := b32.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return hotp(key, totpStep(at))
}

// login signs in and fails the test on error.
func (f *fixture) login(t *testing.T, username, password string, code *string) (string, Principal) {
	t.Helper()
	token, p, err := f.svc.Login(context.Background(), username, password, code, testMeta)
	if err != nil {
		t.Fatalf("Login(%s): %v", username, err)
	}
	return token, p
}

// enrolledUser creates an account, sets a known password and enrolls MFA.
// It returns the user, password and TOTP secret.
func (f *fixture) enrolledUser(t *testing.T, username string, role Role) (sqlc.User, string, string) {
	t.Helper()
	ctx := context.Background()
	u, temp := f.createUser(t, username, role)
	_, p := f.login(t, username, temp, nil)
	const pw = "a strong new password"
	if err := f.svc.ChangePassword(ctx, p, temp, pw, testMeta); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	setup, err := f.svc.SetupMFA(ctx, p)
	if err != nil {
		t.Fatalf("SetupMFA: %v", err)
	}
	if err := f.svc.ConfirmMFA(ctx, p, codeAt(t, setup.Secret, f.clock.t), testMeta); err != nil {
		t.Fatalf("ConfirmMFA: %v", err)
	}
	f.clock.advance(totpPeriod) // the confirmed step is used
	return f.user(t, u.ID), pw, setup.Secret
}

func TestMFAEnrollment(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.svc.Bootstrap(ctx, "root", "a long bootstrap password"); err != nil {
		t.Fatal(err)
	}
	token, p := f.login(t, "root", "a long bootstrap password", nil)
	if len(p.Restrictions) != 1 || p.Restrictions[0] != RestrictionMFAEnrollment {
		t.Fatalf("restrictions = %v", p.Restrictions)
	}

	setup, err := f.svc.SetupMFA(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(setup.OtpauthURI, "otpauth://totp/whisker:root?") || !strings.Contains(setup.OtpauthURI, setup.Secret) {
		t.Errorf("otpauth URI = %s", setup.OtpauthURI)
	}
	// Stored encrypted: the raw column never holds the base32 secret.
	raw := f.user(t, p.UserID)
	if raw.MfaPendingSecret == nil || bytes.Contains(raw.MfaPendingSecret, []byte(setup.Secret)) {
		t.Fatal("pending secret missing or stored in clear")
	}

	if err := f.svc.ConfirmMFA(ctx, p, "000000", testMeta); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if err := f.svc.ConfirmMFA(ctx, p, codeAt(t, setup.Secret, f.clock.t), testMeta); err != nil {
		t.Fatalf("ConfirmMFA: %v", err)
	}
	enrolled := f.user(t, p.UserID)
	if !enrolled.MfaEnabled || enrolled.MfaPendingSecret != nil || bytes.Contains(enrolled.MfaSecret, []byte(setup.Secret)) {
		t.Fatalf("after confirm: enabled=%v pending=%v", enrolled.MfaEnabled, enrolled.MfaPendingSecret != nil)
	}
	// The same session loses the restriction (computed per request).
	again, err := f.svc.Authenticate(ctx, token)
	if err != nil || again.Restricted() {
		t.Fatalf("after enrollment: %+v, %v", again.Restrictions, err)
	}
	if _, err := f.svc.SetupMFA(ctx, again); !errors.Is(err, ErrMFAAlreadyEnabled) {
		t.Fatalf("setup while enabled: %v", err)
	}
	if last := lastAction(f.auditFor(t, p.UserID)); last.Action != string(audit.ActionMFAEnrolled) {
		t.Errorf("audit = %s", last.Action)
	}
}

func TestMFASetupExpires(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, temp := f.createUser(t, "ana", RoleUser)
	_, p := f.login(t, "ana", temp, nil)
	setup, err := f.svc.SetupMFA(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	f.clock.advance(mfaSetupTTL + time.Second)
	if err := f.svc.ConfirmMFA(ctx, p, codeAt(t, setup.Secret, f.clock.t), testMeta); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expired setup: %v, want ErrInvalidCode", err)
	}
}

func TestLoginWithMFA(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, pw, secret := f.enrolledUser(t, "lucas", RoleUser)

	if _, _, err := f.svc.Login(ctx, "lucas", pw, nil, testMeta); !errors.Is(err, ErrMFARequired) {
		t.Fatalf("no code: %v", err)
	}
	if fresh := f.user(t, u.ID); fresh.FailedLogins != 0 {
		t.Fatalf("missing code was counted as a failure")
	}
	code := codeAt(t, secret, f.clock.t)
	f.login(t, "lucas", pw, &code)

	// The same code cannot be used twice (replay).
	if _, _, err := f.svc.Login(ctx, "lucas", pw, &code, testMeta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replayed code: %v", err)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for range 4 {
		_, _, _ = f.svc.Login(ctx, "lucas", pw, &wrong, testMeta)
	}
	fresh := f.user(t, u.ID)
	if fresh.FailedLogins != 5 || fresh.LockedUntil == nil {
		t.Fatalf("bad codes not counted: failed=%d locked=%v", fresh.FailedLogins, fresh.LockedUntil)
	}
	if last := lastAction(f.auditFor(t, u.ID)); last.Action != string(audit.ActionAccountLocked) {
		t.Errorf("last audit = %s", last.Action)
	}
}

func TestDisableMFA(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	admin, adminPw, adminSecret := f.enrolledUser(t, "maria", RoleAdmin)
	code := codeAt(t, adminSecret, f.clock.t)
	_, ap := f.login(t, admin.Username, adminPw, &code)
	if err := f.svc.DisableMFA(ctx, ap, adminPw, code, testMeta); !errors.Is(err, ErrAdminMFARequired) {
		t.Fatalf("admin disable: %v", err)
	}

	u, pw, secret := f.enrolledUser(t, "lucas", RoleUser)
	code = codeAt(t, secret, f.clock.t)
	_, p := f.login(t, "lucas", pw, &code)
	f.clock.advance(totpPeriod)
	if err := f.svc.DisableMFA(ctx, p, "wrong password!!", codeAt(t, secret, f.clock.t), testMeta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if f.user(t, u.ID).FailedLogins != 1 {
		t.Fatal("wrong password not counted")
	}
	if err := f.svc.DisableMFA(ctx, p, pw, codeAt(t, secret, f.clock.t), testMeta); err != nil {
		t.Fatalf("DisableMFA: %v", err)
	}
	if fresh := f.user(t, u.ID); fresh.MfaEnabled || fresh.MfaSecret != nil {
		t.Fatal("MFA still on")
	}
	if last := lastAction(f.auditFor(t, u.ID)); last.Action != string(audit.ActionMFADisabled) || last.Outcome != "success" {
		t.Errorf("audit = %+v", last)
	}
}

func TestChangePassword(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "laura", RoleUser)
	token1, p1 := f.login(t, "laura", temp, nil)
	token2, _ := f.login(t, "laura", temp, nil)

	cases := map[string]struct {
		current, next string
		want          error
	}{
		"wrong current": {"not my password", "a fine new password", ErrInvalidCredentials},
		"too short":     {temp, "short", ErrPasswordTooShort},
		"short as name": {temp, "Laura", ErrPasswordTooShort},
		"same":          {temp, temp, ErrSamePassword},
	}
	for name, c := range cases {
		if err := f.svc.ChangePassword(ctx, p1, c.current, c.next, testMeta); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if f.user(t, u.ID).FailedLogins != 1 {
		t.Error("wrong current password not counted")
	}

	if err := f.svc.ChangePassword(ctx, p1, temp, "a fine new password", testMeta); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if f.user(t, u.ID).PasswordMustChange {
		t.Error("must-change not cleared")
	}
	if p, err := f.svc.Authenticate(ctx, token1); err != nil || p.Restricted() {
		t.Errorf("current session: %+v, %v", p.Restrictions, err)
	}
	if _, err := f.svc.Authenticate(ctx, token2); !errors.Is(err, ErrNoSession) {
		t.Errorf("other session survived: %v", err)
	}
	if _, _, err := f.svc.Login(ctx, "laura", temp, nil, testMeta); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("old password still works: %v", err)
	}
	f.login(t, "laura", "a fine new password", nil)
}

func TestAdminActions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	admin, _, _ := f.enrolledUser(t, "maria", RoleAdmin)
	actor := admin.ID
	u, temp := f.createUser(t, "lucas", RoleUser)
	token, _ := f.login(t, "lucas", temp, nil)

	assertSignedOut := func(what string) {
		t.Helper()
		if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
			t.Fatalf("%s did not sign the user out: %v", what, err)
		}
		token, _ = f.login(t, "lucas", temp, nil)
	}
	assertAudit := func(action audit.Action) {
		t.Helper()
		last := lastAction(f.auditFor(t, u.ID))
		if last.Action != string(action) || last.ActorUserID == nil || *last.ActorUserID != actor {
			t.Fatalf("audit = %s by %v, want %s by %s", last.Action, last.ActorUserID, action, actor)
		}
	}

	name := "Lucas Pérez"
	got, err := f.svc.UpdateUser(ctx, actor, u.ID, UserUpdate{DisplayName: &name}, testMeta)
	if err != nil || got.DisplayName != name {
		t.Fatalf("rename: %+v, %v", got.DisplayName, err)
	}
	assertAudit(audit.ActionUserUpdated)
	if _, err := f.svc.Authenticate(ctx, token); err != nil {
		t.Fatal("rename signed the user out")
	}

	adminRole := RoleAdmin
	if _, err := f.svc.UpdateUser(ctx, actor, u.ID, UserUpdate{Role: &adminRole}, testMeta); err != nil {
		t.Fatalf("role change: %v", err)
	}
	assertAudit(audit.ActionRoleChanged)
	assertSignedOut("role change")
	userRole := RoleUser
	if _, err := f.svc.UpdateUser(ctx, actor, u.ID, UserUpdate{Role: &userRole}, testMeta); err != nil {
		t.Fatal(err)
	}
	token, _ = f.login(t, "lucas", temp, nil)

	if _, err := f.svc.SetDisabled(ctx, actor, u.ID, true, testMeta); err != nil {
		t.Fatalf("disable: %v", err)
	}
	assertAudit(audit.ActionUserDisabled)
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatal("disable did not sign out")
	}
	if _, _, err := f.svc.Login(ctx, "lucas", temp, nil, testMeta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("disabled user signed in")
	}
	if got, err := f.svc.SetDisabled(ctx, actor, u.ID, false, testMeta); err != nil || got.DisabledAt != nil {
		t.Fatalf("enable: %v", err)
	}
	assertAudit(audit.ActionUserEnabled)
	token, _ = f.login(t, "lucas", temp, nil)

	for range 5 {
		_, _, _ = f.svc.Login(ctx, "lucas", "wrong password!!", nil, testMeta)
	}
	if StatusOf(f.user(t, u.ID), f.clock.t) != StatusLocked {
		t.Fatal("not locked")
	}
	if got, err := f.svc.Unlock(ctx, actor, u.ID, testMeta); err != nil || got.LockedUntil != nil || got.FailedLogins != 0 {
		t.Fatalf("unlock: %+v, %v", got, err)
	}
	assertAudit(audit.ActionAccountUnlocked)

	newTemp, err := f.svc.ResetPassword(ctx, actor, u.ID, testMeta)
	if err != nil || newTemp == temp {
		t.Fatalf("reset password: %v", err)
	}
	assertAudit(audit.ActionPasswordReset)
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatal("reset password did not sign out")
	}
	if _, _, err := f.svc.Login(ctx, "lucas", temp, nil, testMeta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("old password still works")
	}
	temp = newTemp
	_, p := f.login(t, "lucas", temp, nil)
	if len(p.Restrictions) != 1 || p.Restrictions[0] != RestrictionPasswordChange {
		t.Fatalf("after reset: restrictions = %v", p.Restrictions)
	}

	if _, err := f.svc.UpdateUser(ctx, actor, uuid.New(), UserUpdate{DisplayName: &name}, testMeta); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
}

func TestResetMFASignsOut(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	admin, _, _ := f.enrolledUser(t, "maria", RoleAdmin)
	u, pw, secret := f.enrolledUser(t, "lucas", RoleUser)
	code := codeAt(t, secret, f.clock.t)
	token, _ := f.login(t, "lucas", pw, &code)

	if _, err := f.svc.ResetMFA(ctx, &admin.ID, u.ID, testMeta); err != nil {
		t.Fatalf("ResetMFA: %v", err)
	}
	if fresh := f.user(t, u.ID); fresh.MfaEnabled || fresh.MfaSecret != nil {
		t.Fatal("MFA not cleared")
	}
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatal("reset MFA did not sign out")
	}
	if last := lastAction(f.auditFor(t, u.ID)); last.Action != string(audit.ActionMFAReset) {
		t.Errorf("audit = %s", last.Action)
	}
}

func TestAdminInvariants(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	maria, _, _ := f.enrolledUser(t, "maria", RoleAdmin)
	userRole := RoleUser

	// Self-lockout, regardless of other admins.
	if _, err := f.svc.SetDisabled(ctx, maria.ID, maria.ID, true, testMeta); !errors.Is(err, ErrSelfLockout) {
		t.Errorf("self-disable: %v", err)
	}
	if _, err := f.svc.UpdateUser(ctx, maria.ID, maria.ID, UserUpdate{Role: &userRole}, testMeta); !errors.Is(err, ErrSelfLockout) {
		t.Errorf("self-demote: %v", err)
	}

	// Another admin without MFA cannot remove the only admin with MFA.
	root, _ := f.createUser(t, "root", RoleAdmin)
	if _, err := f.svc.SetDisabled(ctx, root.ID, maria.ID, true, testMeta); !errors.Is(err, ErrLastMFAAdmin) {
		t.Errorf("disable last MFA admin: %v", err)
	}
	if _, err := f.svc.UpdateUser(ctx, root.ID, maria.ID, UserUpdate{Role: &userRole}, testMeta); !errors.Is(err, ErrLastMFAAdmin) {
		t.Errorf("demote last MFA admin: %v", err)
	}
	if _, err := f.svc.ResetMFA(ctx, &root.ID, maria.ID, testMeta); !errors.Is(err, ErrLastMFAAdmin) {
		t.Errorf("reset MFA of last MFA admin: %v", err)
	}
	// The CLI (no actor) may, to recover a locked-out instance.
	if _, err := f.svc.ResetMFA(ctx, nil, maria.ID, testMeta); err != nil {
		t.Fatalf("CLI reset of last MFA admin: %v", err)
	}
	last := lastAction(f.auditFor(t, maria.ID))
	if last.Action != string(audit.ActionMFAReset) || !strings.Contains(string(last.Details), `"via": "cli"`) && !strings.Contains(string(last.Details), `"via":"cli"`) {
		t.Errorf("CLI reset audit = %s %s", last.Action, last.Details)
	}

	// With a second admin with MFA, the first can be changed.
	f2 := newFixture(t)
	a, _, _ := f2.enrolledUser(t, "anna", RoleAdmin)
	b, _, _ := f2.enrolledUser(t, "bert", RoleAdmin)
	if _, err := f2.svc.UpdateUser(ctx, a.ID, b.ID, UserUpdate{Role: &userRole}, testMeta); err != nil {
		t.Errorf("demote with another MFA admin left: %v", err)
	}
}

func TestAuditSearch(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	admin, _, _ := f.enrolledUser(t, "maria", RoleAdmin)
	u, temp := f.createUser(t, "lucas", RoleUser)
	_, _, _ = f.svc.Login(ctx, "lucas", "wrong password!!", nil, testMeta)
	f.clock.advance(time.Hour)
	f.login(t, "lucas", temp, nil)
	if _, err := f.svc.ResetPassword(ctx, admin.ID, u.ID, testMeta); err != nil {
		t.Fatal(err)
	}

	r := audit.NewReader(f.q)
	all, err := r.Search(ctx, audit.Filter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(all); i++ {
		if all[i].ID >= all[i-1].ID {
			t.Fatal("not newest first")
		}
	}
	for _, e := range all {
		if strings.Contains(string(e.Details), temp) {
			t.Fatal("temporary password in audit details")
		}
	}

	byAction, _ := r.Search(ctx, audit.Filter{Action: string(audit.ActionPasswordReset), Limit: 100})
	if len(byAction) != 1 || byAction[0].ActorUsername == nil || *byAction[0].ActorUsername != "maria" ||
		byAction[0].TargetUsername == nil || *byAction[0].TargetUsername != "lucas" {
		t.Fatalf("by action: %+v", byAction)
	}
	byUser, _ := r.Search(ctx, audit.Filter{UserID: &u.ID, Limit: 100})
	for _, e := range byUser {
		if (e.TargetUserID == nil || *e.TargetUserID != u.ID) && (e.ActorUserID == nil || *e.ActorUserID != u.ID) {
			t.Fatalf("event %d does not involve the user", e.ID)
		}
	}
	from := f.clock.t.Add(-time.Minute)
	recent, _ := r.Search(ctx, audit.Filter{From: &from, Limit: 100})
	for _, e := range recent {
		if e.At.Before(from) {
			t.Fatalf("event %d before from", e.ID)
		}
	}
	if len(recent) == 0 || len(recent) >= len(all) {
		t.Fatalf("date filter: %d of %d", len(recent), len(all))
	}

	if n, err := r.Count(ctx, audit.Filter{}); err != nil || n != int64(len(all)) {
		t.Fatalf("Count(all) = %d, %v; want %d", n, err, len(all))
	}
	if n, _ := r.Count(ctx, audit.Filter{Action: string(audit.ActionPasswordReset), BeforeID: 1}); n != 1 {
		t.Fatalf("Count(by action) = %d, want 1 (before_id ignored)", n)
	}
	if n, _ := r.Count(ctx, audit.Filter{From: &from}); n != int64(len(recent)) {
		t.Fatalf("Count(from) = %d, want %d", n, len(recent))
	}

	page1, _ := r.Search(ctx, audit.Filter{Limit: 2})
	page2, _ := r.Search(ctx, audit.Filter{Limit: 2, BeforeID: page1[1].ID})
	if len(page1) != 2 || len(page2) == 0 || page2[0].ID >= page1[1].ID {
		t.Fatalf("pagination: %d then %d", len(page1), len(page2))
	}
}

func TestConcurrentAdminsCannotRemoveEachOther(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a, _, _ := f.enrolledUser(t, "anna", RoleAdmin)
	b, _, _ := f.enrolledUser(t, "bert", RoleAdmin)

	for round := range 5 {
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = f.svc.SetDisabled(ctx, a.ID, b.ID, true, testMeta) })
		wg.Go(func() { _, _ = f.svc.SetDisabled(ctx, b.ID, a.ID, true, testMeta) })
		wg.Wait()
		active := 0
		for _, id := range []uuid.UUID{a.ID, b.ID} {
			if f.user(t, id).DisabledAt == nil {
				active++
			}
		}
		if active != 1 {
			t.Fatalf("round %d: %d active MFA admins left, want 1", round, active)
		}
		// Re-enable both for the next round (CLI-like direct update).
		if _, err := f.pool.Exec(ctx, "UPDATE users SET disabled_at = NULL"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFailuresInsideSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "lucas", RoleUser)
	token, p := f.login(t, "lucas", temp, nil)

	// A success after mistakes resets the counter.
	for range 3 {
		_ = f.svc.ChangePassword(ctx, p, "wrong password!!", "a fine new password", testMeta)
	}
	if err := f.svc.ChangePassword(ctx, p, temp, "a fine new password", testMeta); err != nil {
		t.Fatal(err)
	}
	if n := f.user(t, u.ID).FailedLogins; n != 0 {
		t.Fatalf("failed_logins = %d after a successful change, want 0", n)
	}

	// Guessing until the account locks ends the session.
	for range 5 {
		_ = f.svc.ChangePassword(ctx, p, "wrong password!!", "another new password", testMeta)
	}
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session survived a lock from inside it: %v", err)
	}
}

func TestResetMFAWithoutMFAIsNoop(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	admin, _, _ := f.enrolledUser(t, "maria", RoleAdmin)
	u, temp := f.createUser(t, "lucas", RoleUser)
	token, _ := f.login(t, "lucas", temp, nil)
	before := len(f.auditFor(t, u.ID))
	if _, err := f.svc.ResetMFA(ctx, &admin.ID, u.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, token); err != nil {
		t.Fatalf("reset of absent MFA signed the user out: %v", err)
	}
	if after := len(f.auditFor(t, u.ID)); after != before {
		t.Fatalf("audit entries %d -> %d for a no-op reset", before, after)
	}
}

func TestCreateUserTrimsDisplayName(t *testing.T) {
	f := newFixture(t)
	u, _, err := f.svc.CreateUser(context.Background(), nil, NewUser{Username: "lucas", DisplayName: "  Lucas  ", Role: RoleUser}, "test", testMeta)
	if err != nil {
		t.Fatal(err)
	}
	if u.DisplayName != "Lucas" {
		t.Fatalf("display name = %q", u.DisplayName)
	}
}
