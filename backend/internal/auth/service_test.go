package auth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
)

// countingHasher wraps the real hasher and counts dummy verifications.
type countingHasher struct {
	*Hasher
	dummies atomic.Int32
}

func (c *countingHasher) DummyVerify(ctx context.Context, password string) {
	c.dummies.Add(1)
	c.Hasher.DummyVerify(ctx, password)
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

type fixture struct {
	svc    *Service
	pool   *pgxpool.Pool
	q      *sqlc.Queries
	clock  *fakeClock
	hasher *countingHasher
}

var testMeta = func() RequestMeta {
	ip := netip.MustParseAddr("192.0.2.10")
	return RequestMeta{RequestID: "req-1", ClientIP: &ip}
}()

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	h := &countingHasher{Hasher: newTestHasher(t)}
	clock := &fakeClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	svc := NewService(pool, h, Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 12 * time.Hour},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.now = clock.now
	svc.failureFloor = 0 // TestFailureFloor covers it
	return &fixture{svc: svc, pool: pool, q: sqlc.New(pool), clock: clock, hasher: h}
}

// createUser creates an account and returns it with its temporary password.
func (f *fixture) createUser(t *testing.T, username string, role Role) (sqlc.User, string) {
	t.Helper()
	u, temp, err := f.svc.CreateUser(context.Background(), nil, NewUser{Username: username, Role: role}, "test", testMeta)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return u, temp
}

func (f *fixture) user(t *testing.T, id uuid.UUID) sqlc.User {
	t.Helper()
	u, err := f.q.GetUserByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *fixture) auditFor(t *testing.T, id uuid.UUID) []sqlc.AuditLog {
	t.Helper()
	rows, err := f.q.ListAuditEventsForTarget(context.Background(), &id)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func lastAction(rows []sqlc.AuditLog) sqlc.AuditLog {
	if len(rows) == 0 {
		return sqlc.AuditLog{}
	}
	return rows[len(rows)-1]
}

func TestLoginSuccessCreatesSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "lucas", RoleUser)

	token, p, err := f.svc.Login(ctx, "  Lucas ", temp, nil, testMeta)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if token == "" || p.CSRFToken == "" || p.UserID != u.ID || p.Username != "lucas" {
		t.Fatalf("unexpected principal %+v", p)
	}

	got, err := f.svc.Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got.UserID != u.ID || got.CSRFToken != p.CSRFToken {
		t.Errorf("Authenticate returned %+v", got)
	}

	// The token itself is never stored, only its hash.
	var stored int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE id_hash = $1", []byte(token)).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Error("session token stored in clear")
	}

	if fresh := f.user(t, u.ID); fresh.LastLoginAt == nil || !fresh.LastLoginAt.Equal(f.clock.t) {
		t.Errorf("last_login_at = %v", fresh.LastLoginAt)
	}
	last := lastAction(f.auditFor(t, u.ID))
	if last.Action != string(audit.ActionLogin) || last.Outcome != "success" || last.ClientIp == nil ||
		last.ClientIp.String() != "192.0.2.10" || last.RequestID == nil || *last.RequestID != "req-1" {
		t.Errorf("unexpected audit entry %+v", last)
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	disabled, disabledPw := f.createUser(t, "pedro", RoleUser)
	if err := f.q.DisableUser(ctx, sqlc.DisableUserParams{Now: f.clock.t, ID: disabled.ID}); err != nil {
		t.Fatal(err)
	}
	active, _ := f.createUser(t, "ana", RoleUser)

	cases := []struct {
		name, user, pw string
		dummy          bool
		target         *uuid.UUID
		reason         string
	}{
		{"unknown user", "ghost-account", "whatever password", true, nil, audit.ReasonUnknownUser},
		{"wrong password", "ana", "wrong password!!", false, &active.ID, audit.ReasonBadPassword},
		{"disabled", "pedro", disabledPw, true, &disabled.ID, audit.ReasonDisabled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := f.hasher.dummies.Load()
			_, _, err := f.svc.Login(ctx, c.user, c.pw, nil, testMeta)
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("Login = %v, want ErrInvalidCredentials", err)
			}
			if used := f.hasher.dummies.Load() > before; used != c.dummy {
				t.Errorf("dummy verify used = %v, want %v", used, c.dummy)
			}
			rows, err := f.q.ListAuditEvents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			last := lastAction(rows)
			if last.Outcome != "failure" || last.Reason == nil || *last.Reason != c.reason {
				t.Errorf("audit = %+v, want failure %s", last, c.reason)
			}
			if (c.target == nil) != (last.TargetUserID == nil) ||
				(c.target != nil && *last.TargetUserID != *c.target) {
				t.Errorf("audit target = %v, want %v", last.TargetUserID, c.target)
			}
			if strings.Contains(string(last.Details), c.user) || strings.Contains(string(last.Details), c.pw) {
				t.Errorf("audit details leak input: %s", last.Details)
			}
		})
	}
}

func TestLockoutSchedule(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "maria", RoleUser)
	fail := func() {
		t.Helper()
		if _, _, err := f.svc.Login(ctx, "maria", "not the password", nil, testMeta); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Login = %v", err)
		}
	}

	for range 4 {
		fail()
	}
	if fresh := f.user(t, u.ID); fresh.LockedUntil != nil || fresh.FailedLogins != 4 {
		t.Fatalf("after 4 failures: locked=%v failed=%d", fresh.LockedUntil, fresh.FailedLogins)
	}

	// 5th failure locks for 1 minute; each further failure after the lock
	// expires doubles it, up to 60 minutes.
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		fail()
		fresh := f.user(t, u.ID)
		if fresh.LockedUntil == nil || !fresh.LockedUntil.Equal(f.clock.t.Add(want*time.Minute)) {
			t.Fatalf("failure %d: locked_until = %v, want +%dm", i+5, fresh.LockedUntil, want)
		}
		if last := lastAction(f.auditFor(t, u.ID)); last.Action != string(audit.ActionAccountLocked) {
			t.Fatalf("failure %d: last audit action = %s, want account_locked", i+5, last.Action)
		}

		// While locked, even the right password is rejected and not counted.
		before := fresh.FailedLogins
		if _, _, err := f.svc.Login(ctx, "maria", temp, nil, testMeta); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("login while locked = %v", err)
		}
		if again := f.user(t, u.ID); again.FailedLogins != before {
			t.Fatalf("attempt during lock was counted: %d -> %d", before, again.FailedLogins)
		}
		f.clock.advance(want * time.Minute)
	}

	if _, _, err := f.svc.Login(ctx, "maria", temp, nil, testMeta); err != nil {
		t.Fatalf("login after lock expired: %v", err)
	}
	if fresh := f.user(t, u.ID); fresh.FailedLogins != 0 || fresh.LockedUntil != nil {
		t.Errorf("success did not reset: failed=%d locked=%v", fresh.FailedLogins, fresh.LockedUntil)
	}
}

func TestSessionIdleTimeout(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, temp := f.createUser(t, "laura", RoleUser)
	token, _, err := f.svc.Login(ctx, "laura", temp, nil, testMeta)
	if err != nil {
		t.Fatal(err)
	}

	f.clock.advance(29 * time.Minute)
	if _, err := f.svc.Authenticate(ctx, token); err != nil {
		t.Fatalf("after 29m: %v", err)
	}
	f.clock.advance(29 * time.Minute) // activity above refreshed last_seen_at
	if _, err := f.svc.Authenticate(ctx, token); err != nil {
		t.Fatalf("after 58m with activity: %v", err)
	}
	f.clock.advance(30 * time.Minute)
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after 30m idle: %v, want ErrNoSession", err)
	}
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 0 {
		t.Errorf("expired session not deleted: %d (%v)", n, err)
	}
}

func TestSessionAbsoluteTimeout(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, temp := f.createUser(t, "lucas", RoleUser)
	token, _, err := f.svc.Login(ctx, "lucas", temp, nil, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	for elapsed := time.Duration(0); elapsed < 12*time.Hour-20*time.Minute; elapsed += 20 * time.Minute {
		f.clock.advance(20 * time.Minute)
		if _, err := f.svc.Authenticate(ctx, token); err != nil {
			t.Fatalf("active session rejected after %v: %v", elapsed+20*time.Minute, err)
		}
	}
	f.clock.advance(20 * time.Minute)
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after 12h: %v, want ErrNoSession", err)
	}
}

func TestLogoutDeletesSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "ana", RoleUser)
	token, p, err := f.svc.Login(ctx, "ana", temp, nil, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Logout(ctx, p, testMeta); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after logout: %v", err)
	}
	if last := lastAction(f.auditFor(t, u.ID)); last.Action != string(audit.ActionLogout) || last.Outcome != "success" {
		t.Errorf("audit = %+v", last)
	}
}

func TestDisabledUserSessionRejected(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "pedro", RoleUser)
	token, _, err := f.svc.Login(ctx, "pedro", temp, nil, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.q.DisableUser(ctx, sqlc.DisableUserParams{Now: f.clock.t, ID: u.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("disabled user's session: %v, want ErrNoSession", err)
	}
}

func TestRestrictions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	if created, err := f.svc.Bootstrap(ctx, "root-admin", "a long bootstrap password"); err != nil || !created {
		t.Fatalf("Bootstrap = %v, %v", created, err)
	}
	_, userPw := f.createUser(t, "lucas", RoleUser)
	_, adminPw := f.createUser(t, "maria", RoleAdmin)

	cases := []struct {
		user, pw string
		want     []Restriction
	}{
		{"root-admin", "a long bootstrap password", []Restriction{RestrictionMFAEnrollment}},
		{"lucas", userPw, []Restriction{RestrictionPasswordChange}},
		{"maria", adminPw, []Restriction{RestrictionPasswordChange, RestrictionMFAEnrollment}},
	}
	for _, c := range cases {
		_, p, err := f.svc.Login(ctx, c.user, c.pw, nil, testMeta)
		if err != nil {
			t.Fatalf("%s: Login: %v", c.user, err)
		}
		if len(p.Restrictions) != len(c.want) {
			t.Fatalf("%s: restrictions = %v, want %v", c.user, p.Restrictions, c.want)
		}
		for i := range c.want {
			if p.Restrictions[i] != c.want[i] {
				t.Errorf("%s: restrictions = %v, want %v", c.user, p.Restrictions, c.want)
			}
		}
	}
}

func TestMFAEnabledAccountFailsClosed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "ana", RoleUser)
	if _, err := f.pool.Exec(ctx, "UPDATE users SET mfa_enabled = true WHERE id = $1", u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.Login(ctx, "ana", temp, nil, testMeta); !errors.Is(err, ErrMFARequired) {
		t.Fatalf("without code: %v, want ErrMFARequired", err)
	}
	code := "123456"
	if _, _, err := f.svc.Login(ctx, "ana", temp, &code, testMeta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("with code before TOTP support: %v, want ErrInvalidCredentials", err)
	}
}

func TestBootstrap(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	if _, err := f.svc.Bootstrap(ctx, "admin", "short"); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("weak password: %v", err)
	}
	if _, err := f.svc.Bootstrap(ctx, "Bad Name", "a long bootstrap password"); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("invalid username: %v", err)
	}
	if has, _ := f.svc.HasUsers(ctx); has {
		t.Fatal("a rejected bootstrap created a user")
	}

	created, err := f.svc.Bootstrap(ctx, "admin", "a long bootstrap password")
	if err != nil || !created {
		t.Fatalf("Bootstrap = %v, %v", created, err)
	}
	created, err = f.svc.Bootstrap(ctx, "other-admin", "another long password")
	if err != nil || created {
		t.Fatalf("second Bootstrap = %v, %v; want false, nil", created, err)
	}

	u, err := f.q.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if u.GlobalRole != "admin" || u.PasswordMustChange || u.MfaEnabled {
		t.Errorf("bootstrap admin = %+v", u)
	}
	if last := lastAction(f.auditFor(t, u.ID)); last.Action != string(audit.ActionBootstrapAdminCreated) {
		t.Errorf("audit action = %s", last.Action)
	}
}

func TestCreateUserValidation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.createUser(t, "lucas", RoleUser)

	cases := map[string]struct {
		nu   NewUser
		want error
	}{
		"duplicate": {NewUser{Username: "lucas", Role: RoleUser}, ErrUsernameTaken},
		"username":  {NewUser{Username: "Lucas!", Role: RoleUser}, ErrInvalidUsername},
		"role":      {NewUser{Username: "newuser", Role: "root"}, ErrInvalidRole},
	}
	for name, c := range cases {
		if _, _, err := f.svc.CreateUser(ctx, nil, c.nu, "test", testMeta); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	long := NewUser{Username: "longname", Role: RoleUser, DisplayName: strings.Repeat("x", 129)}
	if _, _, err := f.svc.CreateUser(ctx, nil, long, "test", testMeta); err == nil {
		t.Error("display name over 128 characters accepted")
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.createUser(t, "lucas", RoleUser)
	if _, err := f.pool.Exec(ctx, "UPDATE audit_log SET action = 'tampered'"); err == nil {
		t.Error("UPDATE on audit_log succeeded")
	}
	if _, err := f.pool.Exec(ctx, "DELETE FROM audit_log"); err == nil {
		t.Error("DELETE on audit_log succeeded")
	}
}

func TestAuditNeverContainsSecrets(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, temp := f.createUser(t, "lucas", RoleUser)
	_, _, _ = f.svc.Login(ctx, "lucas", "wrong password value", nil, testMeta)
	token, p, err := f.svc.Login(ctx, "lucas", temp, nil, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.svc.Logout(ctx, p, testMeta)

	rows, err := f.q.ListAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		blob := string(r.Details) + r.Action
		if r.Reason != nil {
			blob += *r.Reason
		}
		for _, secret := range []string{temp, "wrong password value", token, p.CSRFToken} {
			if strings.Contains(blob, secret) {
				t.Errorf("audit row %d contains a secret: %s", r.ID, blob)
			}
		}
	}
}

func TestPurgeExpiredSessions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, temp := f.createUser(t, "lucas", RoleUser)
	if _, _, err := f.svc.Login(ctx, "lucas", temp, nil, testMeta); err != nil {
		t.Fatal(err)
	}
	if n, err := PurgeExpiredSessions(ctx, f.q, f.clock.t.Add(10*time.Minute), 30*time.Minute); err != nil || n != 0 {
		t.Fatalf("purge of a live session = %d, %v", n, err)
	}
	if n, err := PurgeExpiredSessions(ctx, f.q, f.clock.t.Add(31*time.Minute), 30*time.Minute); err != nil || n != 1 {
		t.Fatalf("purge of an idle session = %d, %v; want 1", n, err)
	}
}

func TestConcurrentFailuresCannotBypassLockout(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, temp := f.createUser(t, "maria", RoleUser)

	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			_, _, _ = f.svc.Login(ctx, "maria", "not the password", nil, testMeta)
		})
	}
	wg.Wait()

	fresh := f.user(t, u.ID)
	if fresh.FailedLogins != 5 || fresh.LockedUntil == nil {
		t.Fatalf("after 12 concurrent failures: failed=%d locked=%v; want exactly 5 counted and a lock",
			fresh.FailedLogins, fresh.LockedUntil)
	}
	if _, _, err := f.svc.Login(ctx, "maria", temp, nil, testMeta); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("correct password while locked: %v", err)
	}
}

func TestFailureFloor(t *testing.T) {
	f := newFixture(t)
	f.svc.failureFloor = 300 * time.Millisecond
	start := time.Now()
	_, _, err := f.svc.Login(context.Background(), "nobody-here", "some password", nil, testMeta)
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("failed login returned after %v, want >= 300ms", elapsed)
	}
}

func TestBootstrapIgnoresLeftoverInvalidValues(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.createUser(t, "lucas", RoleUser)
	created, err := f.svc.Bootstrap(ctx, "Not Valid", "short")
	if err != nil || created {
		t.Fatalf("Bootstrap with users present = %v, %v; want false, nil", created, err)
	}
}
