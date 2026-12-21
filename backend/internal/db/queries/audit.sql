-- name: InsertAuditEvent :exec
INSERT INTO audit_log (at, actor_user_id, action, target_user_id, project_id, outcome, reason, request_id, client_ip, details)
VALUES (@at, @actor_user_id, @action, @target_user_id, @project_id, @outcome, @reason, @request_id, @client_ip, @details);

-- name: ListAuditEventsForTarget :many
SELECT * FROM audit_log WHERE target_user_id = @target_user_id ORDER BY id;

-- name: ListAuditEvents :many
SELECT * FROM audit_log ORDER BY id;

-- Newest first, filtered; nullable arguments mean "no filter".
-- name: SearchAuditEvents :many
SELECT a.id, a.at, a.actor_user_id, actor.username AS actor_username, a.action,
       a.target_user_id, target.username AS target_username, a.outcome, a.reason,
       a.client_ip, a.details, a.project_id, p.name AS project_name
FROM audit_log a
LEFT JOIN users actor ON actor.id = a.actor_user_id
LEFT JOIN users target ON target.id = a.target_user_id
LEFT JOIN projects p ON p.id = a.project_id
WHERE (sqlc.narg(action)::text IS NULL OR a.action = sqlc.narg(action)::text)
  AND (sqlc.narg(user_id)::uuid IS NULL OR a.actor_user_id = sqlc.narg(user_id)::uuid
       OR a.target_user_id = sqlc.narg(user_id)::uuid)
  AND (sqlc.narg(from_at)::timestamptz IS NULL OR a.at >= sqlc.narg(from_at)::timestamptz)
  AND (sqlc.narg(to_at)::timestamptz IS NULL OR a.at <= sqlc.narg(to_at)::timestamptz)
  AND (sqlc.narg(before_id)::bigint IS NULL OR a.id < sqlc.narg(before_id)::bigint)
ORDER BY a.id DESC
LIMIT sqlc.arg(max_rows);

-- Events matching the same filters as SearchAuditEvents, across all pages.
-- name: CountAuditEvents :one
SELECT count(*)
FROM audit_log a
LEFT JOIN users actor ON actor.id = a.actor_user_id
LEFT JOIN users target ON target.id = a.target_user_id
WHERE (sqlc.narg(action)::text IS NULL OR a.action = sqlc.narg(action)::text)
  AND (sqlc.narg(user_id)::uuid IS NULL OR a.actor_user_id = sqlc.narg(user_id)::uuid
       OR a.target_user_id = sqlc.narg(user_id)::uuid)
  AND (sqlc.narg(from_at)::timestamptz IS NULL OR a.at >= sqlc.narg(from_at)::timestamptz)
  AND (sqlc.narg(to_at)::timestamptz IS NULL OR a.at <= sqlc.narg(to_at)::timestamptz);
