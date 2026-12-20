-- name: CountUsers :one
SELECT count(*) FROM users;

-- name: CreateUser :one
INSERT INTO users (username, display_name, global_role, password_hash, password_must_change)
VALUES (@username, @display_name, @global_role, @password_hash, @password_must_change)
RETURNING *;

-- name: GetUserByUsername :one
SELECT * FROM users WHERE username = @username;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = @id;

-- Counts a failed sign-in and locks the account from the 5th consecutive
-- failure: 1 minute, doubling with each further failure, at most 60 minutes.
-- name: RecordFailedLogin :one
UPDATE users
SET failed_logins = failed_logins + 1,
    locked_until = CASE
        WHEN failed_logins + 1 >= 5 THEN
            sqlc.arg(now)::timestamptz + make_interval(mins => LEAST(60, power(2, LEAST(failed_logins + 1 - 5, 6))::int))
        ELSE locked_until
    END,
    updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id
RETURNING failed_logins, locked_until;

-- name: RecordSuccessfulLogin :exec
UPDATE users
SET failed_logins = 0, locked_until = NULL, last_login_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- name: DisableUser :exec
UPDATE users SET disabled_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz WHERE id = @id;

-- Serialises the first-admin bootstrap across api replicas.
-- name: LockBootstrap :exec
SELECT pg_advisory_xact_lock(7300112001);

-- Locks the user row for the rest of the transaction, so concurrent sign-in
-- attempts see each other's lockout updates.
-- name: GetUserForUpdate :one
SELECT * FROM users WHERE id = @id FOR UPDATE;

-- name: ListUsers :many
SELECT * FROM users ORDER BY username;

-- name: SetPendingMFA :exec
UPDATE users
SET mfa_pending_secret = @secret, mfa_pending_at = sqlc.arg(now)::timestamptz, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- name: EnableMFA :exec
UPDATE users
SET mfa_enabled = true, mfa_secret = mfa_pending_secret, mfa_last_step = @step,
    mfa_pending_secret = NULL, mfa_pending_at = NULL, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND mfa_pending_secret IS NOT NULL;

-- name: ClearMFA :exec
UPDATE users
SET mfa_enabled = false, mfa_secret = NULL, mfa_last_step = NULL,
    mfa_pending_secret = NULL, mfa_pending_at = NULL, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- Accepts a TOTP time step at most once (replay protection, SEC-21).
-- name: ConsumeMFAStep :execrows
UPDATE users SET mfa_last_step = @step
WHERE id = @id AND (mfa_last_step IS NULL OR mfa_last_step < @step);

-- name: UpdatePassword :exec
UPDATE users
SET password_hash = @password_hash, password_must_change = @must_change, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- name: UpdateUserProfile :one
UPDATE users
SET display_name = @display_name, global_role = @global_role, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id
RETURNING *;

-- name: EnableUser :one
UPDATE users SET disabled_at = NULL, updated_at = sqlc.arg(now)::timestamptz WHERE id = @id RETURNING *;

-- name: UnlockUser :one
UPDATE users SET failed_logins = 0, locked_until = NULL, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id RETURNING *;

-- Active admins with MFA other than the given user (invariant: at least one).
-- name: CountOtherActiveMFAAdmins :one
SELECT count(*) FROM users
WHERE global_role = 'admin' AND mfa_enabled AND disabled_at IS NULL AND id <> @id;

-- Serialises admin changes that check the "one active admin with MFA" rule.
-- name: LockAdminInvariant :exec
SELECT pg_advisory_xact_lock(7300112002);

-- name: ResetFailedLogins :exec
UPDATE users SET failed_logins = 0, updated_at = sqlc.arg(now)::timestamptz WHERE id = @id;
