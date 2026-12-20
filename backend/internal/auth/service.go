package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/secrets"
)

// PasswordHasher is implemented by *Hasher; tests substitute a counting one.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, encoded, password string) (bool, error)
	DummyVerify(ctx context.Context, password string)
}

// Config holds the session timeouts (SEC-23).
type Config struct {
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
}

// touchInterval limits last_seen_at writes to one per minute per session.
const touchInterval = time.Minute

// MaxDisplayNameLength matches the database constraint.
const MaxDisplayNameLength = 128

// minFailureDuration is the minimum time a failed sign-in takes. It hides the
// small differences in database work between failure causes (SEC-22).
const minFailureDuration = 250 * time.Millisecond

// Service implements sign-in, sessions and account creation.
type Service struct {
	pool   *pgxpool.Pool
	hasher PasswordHasher
	box    *secrets.Box
	cfg    Config
	now    func() time.Time
	logger *slog.Logger
	// failureFloor is minFailureDuration; tests lower it.
	failureFloor time.Duration
}

// NewService returns an auth service backed by pool. box encrypts TOTP
// seeds at rest (SEC-40).
func NewService(pool *pgxpool.Pool, hasher PasswordHasher, box *secrets.Box, cfg Config, logger *slog.Logger) *Service {
	return &Service{pool: pool, hasher: hasher, box: box, cfg: cfg, now: time.Now, logger: logger, failureFloor: minFailureDuration}
}

// SessionMaxAge is the cookie lifetime: the absolute session timeout.
func (s *Service) SessionMaxAge() time.Duration { return s.cfg.AbsoluteTimeout }

func (s *Service) inTx(ctx context.Context, fn func(q *sqlc.Queries) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return fn(sqlc.New(tx))
	})
}

// Login verifies the credentials and, on success, creates a session. It
// returns the session token (for the cookie) and the principal.
//
// Every failure returns ErrInvalidCredentials, and the unknown-user, locked
// and disabled paths spend the same password-hashing time as a wrong
// password, so neither the message nor the timing reveals the cause (SEC-22).
func (s *Service) Login(ctx context.Context, username, password string, code *string, meta RequestMeta) (string, Principal, error) {
	start := time.Now()
	token, p, err := s.login(ctx, username, password, code, meta)
	if errors.Is(err, ErrInvalidCredentials) {
		waitUntil(ctx, start.Add(s.failureFloor))
	}
	return token, p, err
}

func waitUntil(ctx context.Context, deadline time.Time) {
	d := time.Until(deadline)
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (s *Service) login(ctx context.Context, username, password string, code *string, meta RequestMeta) (string, Principal, error) {
	now := s.now()
	username = strings.ToLower(strings.TrimSpace(username))

	u, err := sqlc.New(s.pool).GetUserByUsername(ctx, username)
	if errors.Is(err, pgx.ErrNoRows) {
		s.hasher.DummyVerify(ctx, password)
		// The typed username is not recorded: it may be a mistyped password.
		return "", Principal{}, s.failure(ctx, now, nil, audit.ReasonUnknownUser, meta)
	}
	if err != nil {
		return "", Principal{}, fmt.Errorf("load user: %w", err)
	}

	switch {
	case u.DisabledAt != nil:
		s.hasher.DummyVerify(ctx, password)
		return "", Principal{}, s.failure(ctx, now, &u.ID, audit.ReasonDisabled, meta)
	case u.LockedUntil != nil && now.Before(*u.LockedUntil):
		// Attempts during a lock are rejected and not counted.
		s.hasher.DummyVerify(ctx, password)
		return "", Principal{}, s.failure(ctx, now, &u.ID, audit.ReasonLocked, meta)
	}

	ok, err := s.hasher.Verify(ctx, u.PasswordHash, password)
	if err != nil {
		return "", Principal{}, fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		return "", Principal{}, s.countFailure(ctx, now, u.ID, audit.ActionLogin, audit.ReasonBadPassword, meta)
	}

	var mfaStep int64
	if u.MfaEnabled {
		if code == nil {
			return "", Principal{}, ErrMFARequired
		}
		step, ok, err := s.checkTOTP(u, *code, now)
		if err != nil {
			return "", Principal{}, err
		}
		if !ok {
			return "", Principal{}, s.countFailure(ctx, now, u.ID, audit.ActionLogin, audit.ReasonBadCode, meta)
		}
		mfaStep = step
	}

	token, csrf := newToken(), newToken()
	lockedMeanwhile, replayed, mfaTurnedOn := false, false, false
	err = s.inTx(ctx, func(q *sqlc.Queries) error {
		// Re-check under a row lock: a concurrent attempt may have locked or
		// disabled the account while this password was being verified.
		cur, err := q.GetUserForUpdate(ctx, u.ID)
		if err != nil {
			return err
		}
		if cur.DisabledAt != nil || (cur.LockedUntil != nil && now.Before(*cur.LockedUntil)) {
			lockedMeanwhile = true
			return nil
		}
		if cur.MfaEnabled && !u.MfaEnabled {
			// MFA was confirmed while this password was being verified.
			mfaTurnedOn = true
			return nil
		}
		u = cur
		if u.MfaEnabled {
			// A code is accepted once (SEC-21); a replayed one is a failure.
			n, err := q.ConsumeMFAStep(ctx, sqlc.ConsumeMFAStepParams{Step: &mfaStep, ID: u.ID})
			if err != nil {
				return err
			}
			if n == 0 {
				replayed = true
				return nil
			}
		}
		if err := q.RecordSuccessfulLogin(ctx, sqlc.RecordSuccessfulLoginParams{Now: now, ID: u.ID}); err != nil {
			return err
		}
		if err := q.CreateSession(ctx, sqlc.CreateSessionParams{
			IDHash:    hashToken(token),
			UserID:    u.ID,
			CsrfToken: csrf,
			Now:       now,
			ExpiresAt: now.Add(s.cfg.AbsoluteTimeout),
		}); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &u.ID, Action: audit.ActionLogin, Target: &u.ID, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
	if err != nil {
		return "", Principal{}, fmt.Errorf("create session: %w", err)
	}
	switch {
	case mfaTurnedOn:
		return "", Principal{}, ErrMFARequired
	case lockedMeanwhile:
		return "", Principal{}, s.failure(ctx, now, &u.ID, audit.ReasonLocked, meta)
	case replayed:
		return "", Principal{}, s.countFailure(ctx, now, u.ID, audit.ActionLogin, audit.ReasonBadCode, meta)
	}
	return token, principalFor(u, csrf, hashToken(token)), nil
}

// totpAAD binds an encrypted seed to its user row.
func totpAAD(userID uuid.UUID) []byte { return []byte("totp:" + userID.String()) }

// checkTOTP decrypts the user's seed and verifies code, returning the step.
func (s *Service) checkTOTP(u sqlc.User, code string, now time.Time) (int64, bool, error) {
	if u.MfaSecret == nil {
		return 0, false, errors.New("mfa enabled without a secret")
	}
	seed, err := s.box.Open(u.MfaSecret, totpAAD(u.ID))
	if err != nil {
		return 0, false, fmt.Errorf("decrypt totp seed: %w", err)
	}
	step, ok := verifyTOTP(string(seed), code, now)
	return step, ok, nil
}

// failure audits a rejected sign-in that does not count towards lockout.
func (s *Service) failure(ctx context.Context, now time.Time, target *uuid.UUID, reason string, meta RequestMeta) error {
	err := audit.Record(ctx, sqlc.New(s.pool), now, audit.Event{
		Action: audit.ActionLogin, Target: target, Reason: reason,
		RequestID: meta.RequestID, ClientIP: meta.ClientIP,
	})
	if err != nil {
		return err
	}
	return ErrInvalidCredentials
}

// countFailure records a failed credential check (sign-in, or the password
// or code confirming a sensitive change), locks the account from the 5th
// consecutive failure, and audits both under action.
func (s *Service) countFailure(ctx context.Context, now time.Time, userID uuid.UUID, action audit.Action, reason string, meta RequestMeta) error {
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		// Under a row lock, attempts that were verified concurrently are
		// serialised: once one of them locks the account, the others are
		// recorded as locked and not counted.
		cur, err := q.GetUserForUpdate(ctx, userID)
		if err != nil {
			return err
		}
		if cur.LockedUntil != nil && now.Before(*cur.LockedUntil) {
			return audit.Record(ctx, q, now, audit.Event{
				Actor: actorFor(action, userID), Action: action, Target: &userID, Reason: audit.ReasonLocked,
				RequestID: meta.RequestID, ClientIP: meta.ClientIP,
			})
		}
		row, err := q.RecordFailedLogin(ctx, sqlc.RecordFailedLoginParams{Now: now, ID: userID})
		if err != nil {
			return err
		}
		if err := audit.Record(ctx, q, now, audit.Event{
			Actor: actorFor(action, userID), Action: action, Target: &userID, Reason: reason,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		}); err != nil {
			return err
		}
		if row.LockedUntil != nil && row.LockedUntil.After(now) {
			if action != audit.ActionLogin {
				// Guessing from inside a session: end it, or a stolen
				// session could keep trying after each lock expires.
				if err := q.DeleteUserSessions(ctx, userID); err != nil {
					return err
				}
			}
			return audit.Record(ctx, q, now, audit.Event{
				Action: audit.ActionAccountLocked, Target: &userID, Success: true,
				RequestID: meta.RequestID, ClientIP: meta.ClientIP,
				Details: map[string]any{
					"failed_logins": row.FailedLogins,
					"locked_until":  row.LockedUntil.UTC().Format(time.RFC3339),
				},
			})
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("record failed login: %w", err)
	}
	return ErrInvalidCredentials
}

// actorFor: a failed sign-in has no authenticated actor; a failed check
// inside a session (password change, MFA disable) is by the user themselves.
func actorFor(action audit.Action, userID uuid.UUID) *uuid.UUID {
	if action == audit.ActionLogin {
		return nil
	}
	return &userID
}

// Authenticate resolves a session token. Expired sessions and sessions of
// disabled users are deleted and rejected.
func (s *Service) Authenticate(ctx context.Context, token string) (Principal, error) {
	if token == "" {
		return Principal{}, ErrNoSession
	}
	now := s.now()
	h := hashToken(token)
	q := sqlc.New(s.pool)

	row, err := q.GetSessionWithUser(ctx, h)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrNoSession
	}
	if err != nil {
		return Principal{}, fmt.Errorf("load session: %w", err)
	}

	sess, u := row.Session, row.User
	idle := now.Sub(sess.LastSeenAt)
	if !now.Before(sess.ExpiresAt) || idle >= s.cfg.IdleTimeout || u.DisabledAt != nil {
		if err := q.DeleteSession(ctx, h); err != nil {
			s.logger.WarnContext(ctx, "delete expired session", "error", err)
		}
		return Principal{}, ErrNoSession
	}
	if idle >= touchInterval {
		if err := q.TouchSession(ctx, sqlc.TouchSessionParams{Now: now, IDHash: h}); err != nil {
			return Principal{}, fmt.Errorf("touch session: %w", err)
		}
	}
	return principalFor(u, sess.CsrfToken, h), nil
}

// Logout deletes the principal's session.
func (s *Service) Logout(ctx context.Context, p Principal, meta RequestMeta) error {
	now := s.now()
	return s.inTx(ctx, func(q *sqlc.Queries) error {
		if err := q.DeleteSession(ctx, p.sessionHash); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &p.UserID, Action: audit.ActionLogout, Target: &p.UserID, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
}

// NewUser describes an account to create.
type NewUser struct {
	Username    string
	DisplayName string
	Role        Role
}

// CreateUser creates an account with a temporary password that must be
// changed at first sign-in, and returns that password (shown once).
// actor is nil for the CLI; via is recorded in the audit details.
func (s *Service) CreateUser(ctx context.Context, actor *uuid.UUID, nu NewUser, via string, meta RequestMeta) (sqlc.User, string, error) {
	nu.DisplayName = strings.TrimSpace(nu.DisplayName)
	if err := validateNewUser(nu); err != nil {
		return sqlc.User{}, "", err
	}
	temp, err := GenerateTemporaryPassword()
	if err != nil {
		return sqlc.User{}, "", err
	}
	hash, err := s.hasher.Hash(ctx, temp)
	if err != nil {
		return sqlc.User{}, "", err
	}
	now := s.now()
	var u sqlc.User
	err = s.inTx(ctx, func(q *sqlc.Queries) error {
		var err error
		u, err = q.CreateUser(ctx, sqlc.CreateUserParams{
			Username: nu.Username, DisplayName: nu.DisplayName, GlobalRole: string(nu.Role),
			PasswordHash: hash, PasswordMustChange: true,
		})
		if err != nil {
			return err
		}
		details := map[string]any{"role": string(nu.Role)}
		if via != "" {
			details["via"] = via
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: actor, Action: audit.ActionUserCreated, Target: &u.ID, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP, Details: details,
		})
	})
	if isUniqueViolation(err) {
		return sqlc.User{}, "", ErrUsernameTaken
	}
	if err != nil {
		return sqlc.User{}, "", fmt.Errorf("create user: %w", err)
	}
	return u, temp, nil
}

// Bootstrap creates the first admin from the operator-provided credentials
// if no user exists yet (SEC-25). Once users exist the values are ignored
// without validation, so leftover variables never block start-up.
func (s *Service) Bootstrap(ctx context.Context, username, password string) (bool, error) {
	username = strings.TrimSpace(username)
	now := s.now()
	created := false
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		if err := q.LockBootstrap(ctx); err != nil {
			return err
		}
		n, err := q.CountUsers(ctx)
		if err != nil || n > 0 {
			return err
		}
		if err := ValidateUsername(username); err != nil {
			return fmt.Errorf("BOOTSTRAP_ADMIN_USERNAME: %w", err)
		}
		if err := ValidatePassword(username, password); err != nil {
			return fmt.Errorf("BOOTSTRAP_ADMIN_PASSWORD: %w", err)
		}
		hash, err := s.hasher.Hash(ctx, password)
		if err != nil {
			return err
		}
		u, err := q.CreateUser(ctx, sqlc.CreateUserParams{
			Username: username, GlobalRole: string(RoleAdmin), PasswordHash: hash,
		})
		if err != nil {
			return err
		}
		created = true
		return audit.Record(ctx, q, now, audit.Event{
			Action: audit.ActionBootstrapAdminCreated, Target: &u.ID, Success: true,
			Details: map[string]any{"via": "env"},
		})
	})
	if err != nil {
		return false, fmt.Errorf("bootstrap admin: %w", err)
	}
	return created, nil
}

// HasUsers reports whether at least one account exists.
func (s *Service) HasUsers(ctx context.Context) (bool, error) {
	n, err := sqlc.New(s.pool).CountUsers(ctx)
	return n > 0, err
}

// PurgeExpiredSessions deletes sessions past their absolute or idle timeout.
func PurgeExpiredSessions(ctx context.Context, q *sqlc.Queries, now time.Time, idle time.Duration) (int64, error) {
	return q.DeleteExpiredSessions(ctx, sqlc.DeleteExpiredSessionsParams{Now: now, IdleCutoff: now.Add(-idle)})
}

func validateNewUser(nu NewUser) error {
	if err := ValidateUsername(nu.Username); err != nil {
		return err
	}
	if !nu.Role.Valid() {
		return ErrInvalidRole
	}
	if utf8.RuneCountInString(nu.DisplayName) > MaxDisplayNameLength {
		return fmt.Errorf("display name must have at most %d characters", MaxDisplayNameLength)
	}
	return nil
}

func principalFor(u sqlc.User, csrf string, sessionHash []byte) Principal {
	role := Role(u.GlobalRole)
	return Principal{
		UserID:       u.ID,
		Username:     u.Username,
		DisplayName:  u.DisplayName,
		Role:         role,
		MFAEnabled:   u.MfaEnabled,
		Restrictions: restrictionsFor(role, u.MfaEnabled, u.PasswordMustChange),
		CSRFToken:    csrf,
		sessionHash:  sessionHash,
	}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
