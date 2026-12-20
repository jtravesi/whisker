package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// mfaSetupTTL is how long a pending TOTP secret can be confirmed.
const mfaSetupTTL = 10 * time.Minute

var (
	// ErrMFAAlreadyEnabled: setup or confirm while MFA is already on.
	ErrMFAAlreadyEnabled = errors.New("mfa already enabled")
	// ErrInvalidCode: the enrollment code is wrong or the setup expired.
	ErrInvalidCode = errors.New("invalid code")
	// ErrAdminMFARequired: admins cannot turn MFA off (SEC-21).
	ErrAdminMFARequired = errors.New("admins must keep mfa enabled")
	// ErrMFANotEnabled: disabling MFA that is not on.
	ErrMFANotEnabled = errors.New("mfa not enabled")
	// ErrSamePassword: the new password equals the current one.
	ErrSamePassword = errors.New("new password must differ from the current one")
)

// MFASetup is a pending enrollment: shown once, then only stored encrypted.
type MFASetup struct {
	Secret     string
	OtpauthURI string
}

// SetupMFA creates (or replaces) a pending TOTP secret for the user.
func (s *Service) SetupMFA(ctx context.Context, p Principal) (MFASetup, error) {
	now := s.now()
	secret := newTOTPSecret()
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		u, err := q.GetUserForUpdate(ctx, p.UserID)
		if err != nil {
			return err
		}
		if u.MfaEnabled {
			return ErrMFAAlreadyEnabled
		}
		return q.SetPendingMFA(ctx, sqlc.SetPendingMFAParams{
			Secret: s.box.Seal([]byte(secret), totpAAD(u.ID)), Now: now, ID: u.ID,
		})
	})
	if err != nil {
		return MFASetup{}, err
	}
	return MFASetup{Secret: secret, OtpauthURI: otpauthURI(p.Username, secret)}, nil
}

// ConfirmMFA turns MFA on once the user proves the pending secret works.
// The confirmed step counts as used, so the same code cannot sign in.
func (s *Service) ConfirmMFA(ctx context.Context, p Principal, code string, meta RequestMeta) error {
	now := s.now()
	return s.inTx(ctx, func(q *sqlc.Queries) error {
		u, err := q.GetUserForUpdate(ctx, p.UserID)
		if err != nil {
			return err
		}
		if u.MfaEnabled {
			return ErrMFAAlreadyEnabled
		}
		if u.MfaPendingSecret == nil || u.MfaPendingAt == nil || now.Sub(*u.MfaPendingAt) > mfaSetupTTL {
			return ErrInvalidCode
		}
		seed, err := s.box.Open(u.MfaPendingSecret, totpAAD(u.ID))
		if err != nil {
			return fmt.Errorf("decrypt pending totp seed: %w", err)
		}
		step, ok := verifyTOTP(string(seed), code, now)
		if !ok {
			return ErrInvalidCode
		}
		if err := q.EnableMFA(ctx, sqlc.EnableMFAParams{Step: &step, Now: now, ID: u.ID}); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &u.ID, Action: audit.ActionMFAEnrolled, Target: &u.ID, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
}

// DisableMFA turns off the user's own MFA after checking their password and
// a current code. Admins cannot. Wrong credentials count towards lockout.
func (s *Service) DisableMFA(ctx context.Context, p Principal, password, code string, meta RequestMeta) error {
	if p.IsAdmin() {
		return ErrAdminMFARequired
	}
	now := s.now()
	u, err := sqlc.New(s.pool).GetUserByID(ctx, p.UserID)
	if err != nil {
		return err
	}
	if !u.MfaEnabled {
		return ErrMFANotEnabled
	}
	ok, err := s.hasher.Verify(ctx, u.PasswordHash, password)
	if err != nil {
		return err
	}
	if !ok {
		return s.countFailure(ctx, now, u.ID, audit.ActionMFADisabled, audit.ReasonBadPassword, meta)
	}
	step, ok, err := s.checkTOTP(u, code, now)
	if err != nil {
		return err
	}
	if !ok {
		return s.countFailure(ctx, now, u.ID, audit.ActionMFADisabled, audit.ReasonBadCode, meta)
	}
	replayed := false
	err = s.inTx(ctx, func(q *sqlc.Queries) error {
		n, err := q.ConsumeMFAStep(ctx, sqlc.ConsumeMFAStepParams{Step: &step, ID: u.ID})
		if err != nil {
			return err
		}
		if n == 0 {
			replayed = true
			return nil
		}
		if err := q.ResetFailedLogins(ctx, sqlc.ResetFailedLoginsParams{Now: now, ID: u.ID}); err != nil {
			return err
		}
		if err := q.ClearMFA(ctx, sqlc.ClearMFAParams{Now: now, ID: u.ID}); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &u.ID, Action: audit.ActionMFADisabled, Target: &u.ID, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
	if err != nil {
		return err
	}
	if replayed {
		return s.countFailure(ctx, now, u.ID, audit.ActionMFADisabled, audit.ReasonBadCode, meta)
	}
	return nil
}

// ChangePassword replaces the user's password after checking the current
// one. It clears the must-change flag and signs out the user's other
// sessions. A wrong current password counts towards lockout.
func (s *Service) ChangePassword(ctx context.Context, p Principal, current, next string, meta RequestMeta) error {
	now := s.now()
	u, err := sqlc.New(s.pool).GetUserByID(ctx, p.UserID)
	if err != nil {
		return err
	}
	ok, err := s.hasher.Verify(ctx, u.PasswordHash, current)
	if err != nil {
		return err
	}
	if !ok {
		return s.countFailure(ctx, now, u.ID, audit.ActionPasswordChanged, audit.ReasonBadPassword, meta)
	}
	if err := ValidatePassword(u.Username, next); err != nil {
		return err
	}
	if next == current {
		return ErrSamePassword
	}
	hash, err := s.hasher.Hash(ctx, next)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(q *sqlc.Queries) error {
		// The current password was right: earlier mistakes are forgiven,
		// as after a successful sign-in.
		if err := q.ResetFailedLogins(ctx, sqlc.ResetFailedLoginsParams{Now: now, ID: u.ID}); err != nil {
			return err
		}
		if err := q.UpdatePassword(ctx, sqlc.UpdatePasswordParams{
			PasswordHash: hash, MustChange: false, Now: now, ID: u.ID,
		}); err != nil {
			return err
		}
		if err := q.DeleteOtherUserSessions(ctx, sqlc.DeleteOtherUserSessionsParams{
			UserID: u.ID, KeepIDHash: p.sessionHash,
		}); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &u.ID, Action: audit.ActionPasswordChanged, Target: &u.ID, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
}

// notFound maps a missing row to ErrUserNotFound.
func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUserNotFound
	}
	return err
}
