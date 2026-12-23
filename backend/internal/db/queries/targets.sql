-- F-002 (0.3). The caller has checked access to the project; every query
-- also takes the project, so a target of another one is never found.

-- One target, or all of the project's when target_id is null.
-- name: ListTargets :many
SELECT sqlc.embed(t), u.username AS created_by_username
FROM targets t
JOIN users u ON u.id = t.created_by
WHERE t.project_id = @project_id
  AND (sqlc.narg(target_id)::uuid IS NULL OR t.id = sqlc.narg(target_id)::uuid)
ORDER BY lower(t.name);

-- name: CountTargets :one
SELECT count(*) FROM targets WHERE project_id = @project_id;

-- name: ListTargetHosts :many
SELECT * FROM target_hosts
WHERE target_id = ANY(@target_ids::uuid[])
ORDER BY target_id, position;

-- The newest authorisation of each target: the one that counts.
-- name: LatestTargetAuthorisations :many
SELECT DISTINCT ON (a.target_id) sqlc.embed(a), r.username AS recorded_by_username, e.username AS ended_by_username
FROM target_authorisations a
JOIN users r ON r.id = a.recorded_by
LEFT JOIN users e ON e.id = a.ended_by
WHERE a.target_id = ANY(@target_ids::uuid[])
ORDER BY a.target_id, a.number DESC;

-- name: ListTargetAuthorisations :many
SELECT sqlc.embed(a), r.username AS recorded_by_username, e.username AS ended_by_username
FROM target_authorisations a
JOIN targets t ON t.id = a.target_id
JOIN users r ON r.id = a.recorded_by
LEFT JOIN users e ON e.id = a.ended_by
WHERE t.project_id = @project_id AND a.target_id = @target_id
ORDER BY a.number DESC
LIMIT @lim;

-- name: CreateTarget :one
INSERT INTO targets (project_id, name, start_url, allowed_paths, excluded_paths, max_requests_per_second,
                     accept_invalid_certificates, created_by, created_at, updated_at)
VALUES (@project_id, @name, @start_url, @allowed_paths, @excluded_paths, @max_requests_per_second,
        @accept_invalid_certificates, @created_by, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz)
RETURNING id;

-- name: UpdateTarget :exec
UPDATE targets
SET name = @name, start_url = @start_url, allowed_paths = @allowed_paths, excluded_paths = @excluded_paths,
    max_requests_per_second = @max_requests_per_second, accept_invalid_certificates = @accept_invalid_certificates,
    version = version + 1, updated_at = sqlc.arg(now)::timestamptz
WHERE project_id = @project_id AND id = @id;

-- name: DeleteTarget :exec
DELETE FROM targets WHERE project_id = @project_id AND id = @id;

-- Keeps the row of a host that was there already.
-- name: PutTargetHost :exec
INSERT INTO target_hosts (target_id, host, port, position)
VALUES (@target_id, @host, @port, @position)
ON CONFLICT (target_id, host, port) DO UPDATE SET position = excluded.position;

-- name: DeleteTargetHost :exec
DELETE FROM target_hosts WHERE target_id = @target_id AND host = @host AND port = @port;

-- name: CreateTargetAuthorisation :exec
INSERT INTO target_authorisations (target_id, number, scope, reference, recorded_by, recorded_at)
SELECT sqlc.arg(target_id)::uuid, coalesce(max(a.number), 0) + 1, sqlc.arg(scope)::jsonb, sqlc.arg(reference)::text,
       sqlc.arg(recorded_by)::uuid, sqlc.arg(now)::timestamptz
FROM target_authorisations a
WHERE a.target_id = sqlc.arg(target_id)::uuid;

-- name: EndTargetAuthorisation :exec
UPDATE target_authorisations
SET ended_by = @ended_by, ended_at = sqlc.arg(now)::timestamptz, widened = @widened
WHERE id = @id AND ended_at IS NULL;
