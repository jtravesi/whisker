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
