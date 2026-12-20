-- name: CreateSession :exec
INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen_at, expires_at)
VALUES (@id_hash, @user_id, @csrf_token, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz, @expires_at);

-- A session with its user; expiry and disabled checks happen in Go.
-- name: GetSessionWithUser :one
SELECT sqlc.embed(sessions), sqlc.embed(users)
FROM sessions
JOIN users ON users.id = sessions.user_id
WHERE sessions.id_hash = @id_hash;

-- name: TouchSession :exec
UPDATE sessions SET last_seen_at = sqlc.arg(now)::timestamptz WHERE id_hash = @id_hash;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE id_hash = @id_hash;

-- name: DeleteUserSessions :exec
DELETE FROM sessions WHERE user_id = @user_id;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions
WHERE expires_at <= sqlc.arg(now)::timestamptz OR last_seen_at <= sqlc.arg(idle_cutoff)::timestamptz;

-- name: DeleteOtherUserSessions :exec
DELETE FROM sessions WHERE user_id = @user_id AND id_hash <> @keep_id_hash;
