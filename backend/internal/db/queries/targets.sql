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
ORDER BY target_id, sign_in, position;

-- The newest authorisation of each target: the one that counts.
-- name: LatestTargetAuthorisations :many
SELECT DISTINCT ON (a.target_id) sqlc.embed(a), r.username AS recorded_by_username, e.username AS ended_by_username
FROM target_authorisations a
JOIN users r ON r.id = a.recorded_by
LEFT JOIN users e ON e.id = a.ended_by
WHERE a.target_id = ANY(@target_ids::uuid[])
ORDER BY a.target_id, a.number DESC;

-- The newest scan of each target that has any.
-- name: LatestTargetScans :many
SELECT t.id::uuid AS target_id, s.id, s.number, s.created_at
FROM unnest(@target_ids::uuid[]) AS t (id)
CROSS JOIN LATERAL (
    SELECT l.id, l.number, l.created_at FROM scans l
    WHERE l.target_id = t.id ORDER BY l.number DESC LIMIT 1
) s;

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

-- Keeps the row of a host that was there already, with its addresses.
-- name: PutTargetHost :exec
INSERT INTO target_hosts (target_id, host, port, sign_in, position, checked_at, resolved)
VALUES (@target_id, @host, @port, @sign_in, @position, sqlc.arg(now)::timestamptz, @resolved)
ON CONFLICT (target_id, host, port) DO UPDATE
SET sign_in = excluded.sign_in, position = excluded.position, checked_at = excluded.checked_at, resolved = excluded.resolved;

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

-- Marks which of a host's private addresses the last check found.
-- name: MarkTargetAddresses :exec
UPDATE target_addresses SET current = (address = ANY(sqlc.arg(addresses)::inet[]))
WHERE target_id = @target_id AND host = @host AND port = @port;

-- A request for an address the host no longer has asks for nothing.
-- name: DropStaleAddressRequests :exec
DELETE FROM target_addresses
WHERE target_id = @target_id AND host = @host AND port = @port AND status = 'pending' AND NOT current;

-- Asks for the addresses that have no row yet, and returns those.
-- name: RequestNewAddresses :many
INSERT INTO target_addresses (target_id, host, port, address, requested_by, requested_at)
SELECT sqlc.arg(target_id)::uuid, sqlc.arg(host)::text, sqlc.arg(port)::int, a, sqlc.arg(requested_by)::uuid, sqlc.arg(now)::timestamptz
FROM unnest(sqlc.arg(addresses)::inet[]) AS a
ON CONFLICT (target_id, host, port, address) DO NOTHING
RETURNING address;

-- Asks again for what was refused or revoked.
-- name: RequestAddressesAgain :many
UPDATE target_addresses
SET status = 'pending', requested_by = @requested_by, requested_at = sqlc.arg(now)::timestamptz,
    decided_by = NULL, decided_at = NULL, reason = ''
WHERE target_id = @target_id AND current AND status IN ('refused', 'revoked')
RETURNING host, port, address;

-- The private addresses the hosts of these targets have now.
-- name: ListCurrentTargetAddresses :many
SELECT target_id, host, port, address, status, reason FROM target_addresses
WHERE target_id = ANY(@target_ids::uuid[]) AND current
ORDER BY target_id, host, port, address;

-- The two lists of the admins' screen, newest first. Requests of archived
-- projects are left out: nothing can be decided about them.
-- Of one target, or of all of them when target_id is null.
-- name: ListPrivateAddresses :many
SELECT sqlc.embed(a), h.sign_in, t.name AS target_name, p.id AS project_id, p.name AS project_name,
       r.username AS requested_by_username, d.username AS decided_by_username
FROM target_addresses a
JOIN target_hosts h ON h.target_id = a.target_id AND h.host = a.host AND h.port = a.port
JOIN targets t ON t.id = a.target_id
JOIN projects p ON p.id = t.project_id
JOIN users r ON r.id = a.requested_by
LEFT JOIN users d ON d.id = a.decided_by
WHERE a.status = @status AND (a.status <> 'pending' OR p.archived_at IS NULL)
  AND (sqlc.narg(target_id)::uuid IS NULL OR a.target_id = sqlc.narg(target_id)::uuid)
ORDER BY coalesce(a.decided_at, a.requested_at) DESC, a.id
LIMIT @lim OFFSET @off;

-- name: CountPrivateAddresses :one
SELECT count(*) FILTER (WHERE a.status = 'pending' AND p.archived_at IS NULL) AS pending,
       count(*) FILTER (WHERE a.status = 'approved') AS approved
FROM target_addresses a
JOIN targets t ON t.id = a.target_id
JOIN projects p ON p.id = t.project_id
WHERE a.status IN ('pending', 'approved')
  AND (sqlc.narg(target_id)::uuid IS NULL OR a.target_id = sqlc.narg(target_id)::uuid);

-- name: GetPrivateAddress :one
SELECT sqlc.embed(a), h.sign_in, t.name AS target_name, p.id AS project_id, p.name AS project_name,
       r.username AS requested_by_username, d.username AS decided_by_username
FROM target_addresses a
JOIN target_hosts h ON h.target_id = a.target_id AND h.host = a.host AND h.port = a.port
JOIN targets t ON t.id = a.target_id
JOIN projects p ON p.id = t.project_id
JOIN users r ON r.id = a.requested_by
LEFT JOIN users d ON d.id = a.decided_by
WHERE a.id = @id;

-- The decision is about what the host is for now.
-- name: DecidePrivateAddress :exec
UPDATE target_addresses a
SET status = @status, reason = @reason, decided_by = @decided_by, decided_at = sqlc.arg(now)::timestamptz, sign_in_only = h.sign_in
FROM target_hosts h
WHERE a.id = @id AND h.target_id = a.target_id AND h.host = a.host AND h.port = a.port;

-- Whether a scan of the target is queued or running. Runs under the project
-- lock, which launching a scan also takes.
-- name: TargetInUse :one
SELECT EXISTS (SELECT 1 FROM scans WHERE target_id = sqlc.arg(target_id)::uuid AND status IN ('queued', 'running'))::bool;

-- Cancels those scans, in the order that locks them like the rest. With
-- only_host, those that attack it or use it to sign in: a scan keeps the scope
-- it started with, so a host that is now only for signing in may still be in it.
-- name: CancelTargetScans :many
UPDATE scans SET status = 'cancelled', cancelled_by = @cancelled_by, finished_at = sqlc.arg(now)::timestamptz
WHERE id IN (
    SELECT s.id FROM scans s
    WHERE s.target_id = sqlc.arg(target_id)::uuid AND s.status IN ('queued', 'running')
      AND (sqlc.narg(only_host)::text IS NULL OR
           (s.target->'scope'->'hosts') || COALESCE(s.target->'scope'->'sign_in_hosts', '[]') @>
           jsonb_build_array(jsonb_build_object('host', sqlc.narg(only_host)::text, 'port', sqlc.narg(only_port)::int)))
    ORDER BY s.number
    FOR UPDATE)
RETURNING id, number;

-- The project of a scan that found a new address, locked like for any change
-- to its targets.
-- name: LockProject :one
SELECT name FROM projects WHERE id = @id FOR UPDATE;

-- RequestNewAddresses for an address that a scan found. The host may not be
-- in the target any more.
-- name: RequestScanAddresses :many
INSERT INTO target_addresses (target_id, host, port, address, requested_by, requested_at)
SELECT h.target_id, h.host, h.port, a, sqlc.arg(requested_by)::uuid, sqlc.arg(now)::timestamptz
FROM target_hosts h, unnest(sqlc.arg(addresses)::inet[]) AS a
WHERE h.target_id = sqlc.arg(target_id)::uuid AND h.host = sqlc.arg(host)::text AND h.port = sqlc.arg(port)::int
ON CONFLICT (target_id, host, port, address) DO NOTHING
RETURNING address;

-- The host has them now, whatever the last check found. If it found none, what
-- the host had before is no longer known to be true.
-- name: MarkScanAddresses :exec
UPDATE target_addresses a SET current = (a.address = ANY(sqlc.arg(addresses)::inet[]))
FROM target_hosts h
WHERE h.target_id = @target_id AND h.host = @host AND h.port = @port
  AND a.target_id = h.target_id AND a.host = h.host AND a.port = h.port
  AND (a.address = ANY(sqlc.arg(addresses)::inet[]) OR NOT h.resolved);

-- After MarkScanAddresses.
-- name: MarkScanHostResolved :exec
UPDATE target_hosts SET resolved = true, checked_at = sqlc.arg(now)::timestamptz
WHERE target_id = @target_id AND host = @host AND port = @port;
