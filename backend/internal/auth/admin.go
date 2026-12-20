package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

var (
	// ErrUserNotFound: no account with that id or username.
	ErrUserNotFound = errors.New("user not found")
	// ErrSelfLockout: an admin may not disable themselves or drop their own
	// admin role (F-001).
	ErrSelfLockout = errors.New("this change would lock you out")
	// ErrLastMFAAdmin: the change would leave no active admin with MFA.
	ErrLastMFAAdmin = errors.New("at least one active admin with mfa must remain")
)

// Status is the account state shown in the Users list.
type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
	StatusLocked   Status = "locked"
)

// StatusOf derives the account state at now.
func StatusOf(u sqlc.User, now time.Time) Status {
	switch {
	case u.DisabledAt != nil:
		return StatusDisabled
	case u.LockedUntil != nil && now.Before(*u.LockedUntil):
		return StatusLocked
	}
	return StatusActive
}

// isActiveMFAAdmin reports whether u counts towards the invariant.
func isActiveMFAAdmin(u sqlc.User) bool {
	return u.GlobalRole == string(RoleAdmin) && u.MfaEnabled && u.DisabledAt == nil
}

// keepsAnMFAAdmin fails with ErrLastMFAAdmin when u is the only active
// admin with MFA and the change would remove it from that set.
func keepsAnMFAAdmin(ctx context.Context, q *sqlc.Queries, u sqlc.User) error {
	if !isActiveMFAAdmin(u) {
		return nil
	}
	// The row lock on u alone is not enough: two admins changing each other
	// lock different rows. A transaction-wide lock serialises the count.
	if err := q.LockAdminInvariant(ctx); err != nil {
		return err
	}
	others, err := q.CountOtherActiveMFAAdmins(ctx, u.ID)
	if err != nil {
		return err
	}
	if others == 0 {
		return ErrLastMFAAdmin
	}
	return nil
}

// ListUsers returns every account, sorted by username.
func (s *Service) ListUsers(ctx context.Context) ([]sqlc.User, error) {
	return sqlc.New(s.pool).ListUsers(ctx)
}

// UserUpdate holds the fields an admin may change; nil means unchanged.
type UserUpdate struct {
	DisplayName *string
	Role        *Role
}

// UpdateUser changes display name and/or global role. A role change signs
// the user out everywhere, so it takes effect at their next sign-in.
func (s *Service) UpdateUser(ctx context.Context, actor uuid.UUID, id uuid.UUID, upd UserUpdate, meta RequestMeta) (sqlc.User, error) {
	if upd.Role != nil && !upd.Role.Valid() {
		return sqlc.User{}, ErrInvalidRole
	}
	if upd.DisplayName != nil {
		name := strings.TrimSpace(*upd.DisplayName)
		if utf8.RuneCountInString(name) > MaxDisplayNameLength {
			return sqlc.User{}, fmt.Errorf("display name must have at most %d characters", MaxDisplayNameLength)
		}
		upd.DisplayName = &name
	}
	now := s.now()
	var out sqlc.User
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		u, err := q.GetUserForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		name, role := u.DisplayName, u.GlobalRole
		if upd.DisplayName != nil {
			name = *upd.DisplayName
		}
		if upd.Role != nil {
			role = string(*upd.Role)
		}
		roleChanged := role != u.GlobalRole
		if roleChanged {
			if id == actor {
				return ErrSelfLockout
			}
			if err := keepsAnMFAAdmin(ctx, q, u); err != nil {
				return err
			}
		}
		out, err = q.UpdateUserProfile(ctx, sqlc.UpdateUserProfileParams{
			DisplayName: name, GlobalRole: role, Now: now, ID: id,
		})
		if err != nil {
			return err
		}
		if name != u.DisplayName {
			if err := audit.Record(ctx, q, now, audit.Event{
				Actor: &actor, Action: audit.ActionUserUpdated, Target: &id, Success: true,
				RequestID: meta.RequestID, ClientIP: meta.ClientIP,
				Details: map[string]any{"fields": []string{"display_name"}},
			}); err != nil {
				return err
			}
		}
		if roleChanged {
			if err := q.DeleteUserSessions(ctx, id); err != nil {
				return err
			}
			return audit.Record(ctx, q, now, audit.Event{
				Actor: &actor, Action: audit.ActionRoleChanged, Target: &id, Success: true,
				RequestID: meta.RequestID, ClientIP: meta.ClientIP,
				Details: map[string]any{"from": u.GlobalRole, "to": role},
			})
		}
		return nil
	})
	return out, err
}

// SetDisabled disables (signing the user out everywhere) or enables an
// account. Repeating the current state changes nothing.
func (s *Service) SetDisabled(ctx context.Context, actor uuid.UUID, id uuid.UUID, disabled bool, meta RequestMeta) (sqlc.User, error) {
	now := s.now()
	var out sqlc.User
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		u, err := q.GetUserForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		out = u
		if disabled == (u.DisabledAt != nil) {
			return nil
		}
		action := audit.ActionUserEnabled
		if disabled {
			if id == actor {
				return ErrSelfLockout
			}
			if err := keepsAnMFAAdmin(ctx, q, u); err != nil {
				return err
			}
			if err := q.DisableUser(ctx, sqlc.DisableUserParams{Now: now, ID: id}); err != nil {
				return err
			}
			if err := q.DeleteUserSessions(ctx, id); err != nil {
				return err
			}
			action = audit.ActionUserDisabled
			if out, err = q.GetUserByID(ctx, id); err != nil {
				return err
			}
		} else if out, err = q.EnableUser(ctx, sqlc.EnableUserParams{Now: now, ID: id}); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &actor, Action: action, Target: &id, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
	return out, err
}

// Unlock clears a sign-in lockout and the failure counter.
func (s *Service) Unlock(ctx context.Context, actor uuid.UUID, id uuid.UUID, meta RequestMeta) (sqlc.User, error) {
	now := s.now()
	var out sqlc.User
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		if _, err := q.GetUserForUpdate(ctx, id); err != nil {
			return notFound(err)
		}
		var err error
		if out, err = q.UnlockUser(ctx, sqlc.UnlockUserParams{Now: now, ID: id}); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &actor, Action: audit.ActionAccountUnlocked, Target: &id, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
	return out, err
}

// ResetPassword sets a temporary password that must be changed at the next
// sign-in, signs the user out everywhere, and returns it (shown once).
func (s *Service) ResetPassword(ctx context.Context, actor uuid.UUID, id uuid.UUID, meta RequestMeta) (string, error) {
	temp, err := GenerateTemporaryPassword()
	if err != nil {
		return "", err
	}
	hash, err := s.hasher.Hash(ctx, temp)
	if err != nil {
		return "", err
	}
	now := s.now()
	err = s.inTx(ctx, func(q *sqlc.Queries) error {
		if _, err := q.GetUserForUpdate(ctx, id); err != nil {
			return notFound(err)
		}
		if err := q.UpdatePassword(ctx, sqlc.UpdatePasswordParams{
			PasswordHash: hash, MustChange: true, Now: now, ID: id,
		}); err != nil {
			return err
		}
		if err := q.DeleteUserSessions(ctx, id); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: &actor, Action: audit.ActionPasswordReset, Target: &id, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP,
		})
	})
	if err != nil {
		return "", err
	}
	return temp, nil
}

// ResetMFA removes the user's authenticator and signs them out everywhere;
// they enroll again at the next sign-in. actor is nil for the CLI, which may
// also reset the last admin with MFA (recovery of a locked-out instance).
func (s *Service) ResetMFA(ctx context.Context, actor *uuid.UUID, id uuid.UUID, meta RequestMeta) (sqlc.User, error) {
	now := s.now()
	var out sqlc.User
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		u, err := q.GetUserForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		out = u
		if !u.MfaEnabled && u.MfaPendingSecret == nil {
			return nil // nothing to reset: no sign-out, no audit entry
		}
		details := map[string]any{}
		if actor != nil {
			if err := keepsAnMFAAdmin(ctx, q, u); err != nil {
				return err
			}
		} else {
			details["via"] = "cli"
		}
		if err := q.ClearMFA(ctx, sqlc.ClearMFAParams{Now: now, ID: id}); err != nil {
			return err
		}
		if err := q.DeleteUserSessions(ctx, id); err != nil {
			return err
		}
		if out, err = q.GetUserByID(ctx, id); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, audit.Event{
			Actor: actor, Action: audit.ActionMFAReset, Target: &id, Success: true,
			RequestID: meta.RequestID, ClientIP: meta.ClientIP, Details: details,
		})
	})
	return out, err
}

// UserByUsername looks an account up for the CLI.
func (s *Service) UserByUsername(ctx context.Context, username string) (sqlc.User, error) {
	u, err := sqlc.New(s.pool).GetUserByUsername(ctx, strings.ToLower(strings.TrimSpace(username)))
	return u, notFound(err)
}
