-- F-012: what people decide about a vulnerability. The caller has checked
-- the user's role in the project.

-- name: LockVulnerabilityStatus :one
SELECT status FROM vulnerabilities WHERE project_id = @project_id AND id = @id FOR UPDATE;

-- name: SetVulnerabilityStatus :exec
UPDATE vulnerabilities SET status = @status, updated_at = sqlc.arg(now)::timestamptz
WHERE project_id = @project_id AND id = @id;

-- A status change has both statuses, a comment alone has neither.
-- name: InsertUserVulnerabilityEvent :exec
INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, from_status, to_status, comment, created_at)
VALUES (@vulnerability_id, @kind, sqlc.arg(user_id)::uuid, sqlc.narg(from_status), sqlc.narg(to_status), sqlc.narg(comment), sqlc.arg(now)::timestamptz);

-- The newest entries of a vulnerability's history.
-- name: ListVulnerabilityEvents :many
SELECT e.id, e.kind, e.from_status, e.to_status, e.comment, e.created_at,
    e.user_id, u.username, u.display_name, e.scan_id, s.number AS scan_number
FROM vulnerability_events e
LEFT JOIN users u ON u.id = e.user_id
LEFT JOIN scans s ON s.id = e.scan_id
WHERE e.vulnerability_id = @vulnerability_id
ORDER BY e.seq DESC
LIMIT sqlc.arg(lim)::int;

-- name: CountVulnerabilityEvents :one
SELECT count(*) FROM vulnerability_events WHERE vulnerability_id = @vulnerability_id;

-- The latest comment written since the vulnerability has its status.
-- name: GetStatusComment :one
SELECT e.comment, e.created_at, u.id AS user_id, u.username, u.display_name
FROM vulnerability_events e
JOIN users u ON u.id = e.user_id
WHERE e.vulnerability_id = @vulnerability_id AND e.comment IS NOT NULL
  AND e.seq >= COALESCE((SELECT max(c.seq) FROM vulnerability_events c
                         WHERE c.vulnerability_id = @vulnerability_id AND c.kind = 'status'), 0)
ORDER BY e.seq DESC
LIMIT 1;
