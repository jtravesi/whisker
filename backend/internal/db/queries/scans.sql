-- F-004, F-011 partial. Callers have already checked the caller's role in
-- the project (SEC-30, SEC-31); api queries are scoped by project_id.
--
-- Lock order, to keep transactions free of deadlocks: project, then upload,
-- then scan, then its jobs. The claim locks a job and its scan together
-- with SKIP LOCKED, so it never waits.

-- Marks the upload as used by a scan. No row: the upload is not in the
-- project, was rejected, its code was deleted, or a scan already uses it.
-- name: MarkUploadScanned :one
UPDATE code_uploads SET scan_launched_at = sqlc.arg(now)::timestamptz
WHERE project_id = @project_id AND id = @id
  AND scan_launched_at IS NULL AND status <> 'rejected' AND files_deleted_at IS NULL
RETURNING file_name;

-- Why MarkUploadScanned found nothing.
-- name: GetUploadScanState :one
SELECT status, (files_deleted_at IS NOT NULL)::bool AS files_deleted, (scan_launched_at IS NOT NULL)::bool AS scanned
FROM code_uploads WHERE project_id = @project_id AND id = @id;

-- Runs under the project lock, so numbers are unique and gapless.
-- name: NextScanNumber :one
SELECT (COALESCE(max(number), 0) + 1)::int FROM scans WHERE project_id = @project_id;

-- name: CreateScan :one
INSERT INTO scans (id, project_id, number, mode, upload_id, target_id, target, intensity,
                   test_user_id, test_user_name, test_user_method, tools, launched_by, created_at)
VALUES (@id, @project_id, @number, @mode, sqlc.narg(upload_id), sqlc.narg(target_id), sqlc.narg(target), sqlc.narg(intensity),
        sqlc.narg(test_user_id), sqlc.narg(test_user_name), sqlc.narg(test_user_method),
        @tools::text[], @launched_by, sqlc.arg(now)::timestamptz)
RETURNING *;

-- name: CreateScanJob :exec
INSERT INTO scan_jobs (scan_id, tool, created_at) VALUES (@scan_id, @tool, sqlc.arg(now)::timestamptz);

-- name: GetScan :one
SELECT sqlc.embed(s), lu.username AS launched_by_username, cu.username AS cancelled_by_username,
    c.file_name AS upload_file_name, c.files_deleted_at AS upload_files_deleted_at
FROM scans s
JOIN users lu ON lu.id = s.launched_by
LEFT JOIN users cu ON cu.id = s.cancelled_by
LEFT JOIN code_uploads c ON c.id = s.upload_id
WHERE s.project_id = @project_id AND s.id = @id;

-- The scans that match the filters, of one project or of all those not
-- archived, newest first. Only projects the caller may see count for
-- anything, as in SearchVulnerabilities (SEC-30, SEC-31). A filter that is
-- null does not apply. CountScans and ListScanLaunchers cover the same.
-- name: ListScans :many
WITH visible AS (
    SELECT p.id, p.name FROM projects p
    WHERE (sqlc.arg(is_admin)::bool OR EXISTS (
          SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = @user_id))
      AND (p.id = sqlc.narg(project_id)::uuid OR (sqlc.narg(project_id)::uuid IS NULL AND p.archived_at IS NULL))
)
SELECT sqlc.embed(s), p.name AS project_name, lu.username AS launched_by_username, cu.username AS cancelled_by_username,
    c.file_name AS upload_file_name, c.files_deleted_at AS upload_files_deleted_at
FROM visible p
JOIN scans s ON s.project_id = p.id
JOIN users lu ON lu.id = s.launched_by
LEFT JOIN users cu ON cu.id = s.cancelled_by
LEFT JOIN code_uploads c ON c.id = s.upload_id
WHERE (sqlc.narg(statuses)::text[] IS NULL OR s.status = ANY(sqlc.narg(statuses)::text[]))
  AND (sqlc.narg(modes)::text[] IS NULL OR s.mode = ANY(sqlc.narg(modes)::text[]))
  AND (sqlc.narg(launched_by)::uuid IS NULL OR s.launched_by = sqlc.narg(launched_by)::uuid)
  AND (sqlc.narg(target_id)::uuid IS NULL OR s.target_id = sqlc.narg(target_id)::uuid)
ORDER BY CASE WHEN sqlc.narg(project_id)::uuid IS NOT NULL THEN s.number END DESC, s.created_at DESC, s.number DESC, s.id
LIMIT sqlc.arg(lim)::int OFFSET sqlc.arg(off)::int;

-- name: CountScans :one
WITH visible AS (
    SELECT p.id, p.name FROM projects p
    WHERE (sqlc.arg(is_admin)::bool OR EXISTS (
          SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = @user_id))
      AND (p.id = sqlc.narg(project_id)::uuid OR (sqlc.narg(project_id)::uuid IS NULL AND p.archived_at IS NULL))
)
SELECT count(*) AS total, count(DISTINCT s.project_id) AS projects
FROM visible p
JOIN scans s ON s.project_id = p.id
WHERE (sqlc.narg(statuses)::text[] IS NULL OR s.status = ANY(sqlc.narg(statuses)::text[]))
  AND (sqlc.narg(modes)::text[] IS NULL OR s.mode = ANY(sqlc.narg(modes)::text[]))
  AND (sqlc.narg(launched_by)::uuid IS NULL OR s.launched_by = sqlc.narg(launched_by)::uuid)
  AND (sqlc.narg(target_id)::uuid IS NULL OR s.target_id = sqlc.narg(target_id)::uuid);

-- Who launched the scans of those projects, without the other filters.
-- name: ListScanLaunchers :many
WITH visible AS (
    SELECT p.id, p.name FROM projects p
    WHERE (sqlc.arg(is_admin)::bool OR EXISTS (
          SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = @user_id))
      AND (p.id = sqlc.narg(project_id)::uuid OR (sqlc.narg(project_id)::uuid IS NULL AND p.archived_at IS NULL))
)
SELECT u.id, u.username FROM users u
WHERE u.id IN (SELECT s.launched_by FROM visible p JOIN scans s ON s.project_id = p.id)
ORDER BY u.username;

-- The jobs of these scans, in the order their tools were chosen.
-- name: ListScanJobs :many
SELECT j.* FROM scan_jobs j
JOIN scans s ON s.id = j.scan_id
WHERE j.scan_id = ANY(@scan_ids::uuid[])
ORDER BY j.scan_id, array_position(s.tools, j.tool);

-- Locks a scan for a change of status.
-- name: LockScan :one
SELECT status FROM scans WHERE project_id = @project_id AND id = @id FOR UPDATE;

-- Locks a scan from the worker, which has no project in hand.
-- name: LockScanByID :one
SELECT status FROM scans WHERE id = @id FOR UPDATE;

-- name: CancelScan :execrows
UPDATE scans SET status = 'cancelled', cancelled_by = @cancelled_by, finished_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND status IN ('queued', 'running');

-- Stops the scan's unfinished jobs. Clearing started_at voids the running
-- job's claim: its worker notices, kills the job and records nothing.
-- The worker of one that runs may take a few seconds to stop it (see
-- ReleaseScanJob).
-- name: CancelScanJobs :exec
UPDATE scan_jobs SET status = 'cancelled', started_at = NULL, finished_at = sqlc.arg(now)::timestamptz
WHERE scan_id = @scan_id AND status IN ('queued', 'running');

-- The scan waiting for an upload that extraction rejected fails (F-004).
-- name: FailScanForUpload :many
UPDATE scans SET status = 'failed', fail_reason = 'upload_rejected', finished_at = sqlc.arg(now)::timestamptz
WHERE upload_id = @upload_id AND status IN ('queued', 'running')
RETURNING id;

-- Finds the oldest job the worker can run: a queued one whose back-off has
-- passed, or a running one whose lease expired (its worker stopped), of a
-- scan still in progress whose code is extracted and present. The job and
-- its scan are locked together; rows locked by others are skipped.
-- A project's scans take turns per tool: a job waits while an older scan has
-- one of the same tool to finish, so results arrive in scan order (F-011).
-- name: FindScanJob :one
SELECT j.id, j.scan_id, j.tool, s.project_id, s.upload_id, c.root_dir
FROM scan_jobs j
JOIN scans s ON s.id = j.scan_id
JOIN code_uploads c ON c.id = s.upload_id
WHERE j.tool = ANY(@tools::text[])
  AND s.status IN ('queued', 'running')
  AND c.status = 'ready' AND c.files_deleted_at IS NULL
  AND ((j.status = 'queued' AND (j.run_after IS NULL OR j.run_after <= sqlc.arg(now)::timestamptz))
    OR (j.status = 'running' AND j.started_at < sqlc.arg(lease_expired_before)::timestamptz))
  AND NOT EXISTS (
    SELECT 1 FROM scans os
    JOIN scan_jobs oj ON oj.scan_id = os.id
    JOIN code_uploads oc ON oc.id = os.upload_id
    WHERE os.project_id = s.project_id AND os.number < s.number AND os.status IN ('queued', 'running')
      AND oj.tool = j.tool AND oj.status IN ('queued', 'running') AND oc.files_deleted_at IS NULL
  )
ORDER BY j.created_at, j.id
LIMIT 1
FOR UPDATE OF j, s SKIP LOCKED;

-- FindScanJob for the scans of targets. A job counts as abandoned when its
-- worker has not said for a while that it goes on, and the scans of a target
-- take turns. In a white box scan it waits for the tools of the code named in
-- after, whose results it uses (F-009).
-- name: FindTargetScanJob :one
SELECT j.id, j.scan_id, j.tool, s.project_id, s.target_id::uuid AS target_id, s.target, s.intensity::text AS intensity,
    s.test_user_id, s.launched_by
FROM scan_jobs j
JOIN scans s ON s.id = j.scan_id
WHERE j.tool = ANY(@tools::text[])
  AND s.target_id IS NOT NULL AND s.status IN ('queued', 'running')
  AND ((j.status = 'queued' AND (j.run_after IS NULL OR j.run_after <= sqlc.arg(now)::timestamptz))
    OR (j.status = 'running' AND COALESCE(j.seen_at, j.started_at) < sqlc.arg(unseen_since)::timestamptz))
  -- What this worker is running, even if it could not say so for a while.
  AND NOT j.id = ANY(sqlc.arg(own)::uuid[])
  AND NOT EXISTS (
    SELECT 1 FROM scan_jobs w
    WHERE w.scan_id = j.scan_id AND w.tool = ANY(sqlc.arg(after)::text[]) AND w.status IN ('queued', 'running'))
  AND NOT EXISTS (
    SELECT 1 FROM scans os
    JOIN scan_jobs oj ON oj.scan_id = os.id
    WHERE os.target_id = s.target_id AND oj.tool = j.tool
      AND ((os.number < s.number AND os.status IN ('queued', 'running') AND oj.status IN ('queued', 'running'))
        -- Cancelled, but its worker has not stopped it yet.
        OR (oj.status = 'cancelled' AND oj.seen_at >= sqlc.arg(unseen_since)::timestamptz))
  )
ORDER BY j.created_at, j.id
LIMIT 1
FOR UPDATE OF j, s SKIP LOCKED;

-- The worker of a cancelled job has stopped it.
-- name: ReleaseScanJob :exec
UPDATE scan_jobs SET seen_at = NULL WHERE id = @id AND status = 'cancelled';

-- A job that starts again starts from nothing.
-- name: StartScanJob :exec
UPDATE scan_jobs SET status = 'running', started_at = sqlc.arg(now)::timestamptz, seen_at = sqlc.arg(now)::timestamptz,
    phase = NULL, urls = NULL, requests_sent = NULL, requests_blocked = NULL, session = NULL
WHERE id = @id;

-- name: StartScan :exec
UPDATE scans SET status = 'running', started_at = COALESCE(started_at, sqlc.arg(now)::timestamptz)
WHERE id = @id AND status IN ('queued', 'running');

-- Whether the claim (id and its start time) still holds.
-- name: ScanJobClaimed :one
SELECT EXISTS (
    SELECT 1 FROM scan_jobs WHERE id = @id AND status = 'running' AND started_at = sqlc.arg(started_at)::timestamptz
)::bool;

-- Says that a job of a target goes on, while its claim still holds.
-- name: KeepScanJob :execrows
UPDATE scan_jobs SET seen_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND status = 'running' AND started_at = sqlc.arg(started_at)::timestamptz;

-- How a running job of a target goes. What is null stays as it was.
-- name: SetScanJobProgress :exec
UPDATE scan_jobs SET phase = COALESCE(sqlc.narg(phase), phase), urls = COALESCE(sqlc.narg(urls), urls),
    requests_sent = COALESCE(sqlc.narg(requests_sent), requests_sent),
    requests_blocked = COALESCE(sqlc.narg(requests_blocked), requests_blocked),
    session = COALESCE(sqlc.narg(session), session)
WHERE id = @id AND status = 'running' AND started_at = sqlc.arg(started_at)::timestamptz;

-- The last figures of a job of a target, when it ended or was cancelled.
-- name: SetScanJobFigures :execrows
UPDATE scan_jobs SET requests_sent = sqlc.arg(requests_sent)::bigint, requests_blocked = sqlc.arg(requests_blocked)::bigint,
    start_error = sqlc.narg(start_error)
WHERE id = @id AND status IN ('done', 'failed', 'cancelled');

-- name: InsertBlockedRequests :copyfrom
INSERT INTO scan_blocked_requests (scan_id, position, method, url, reason, count)
VALUES (@scan_id, @position, @method, @url, @reason, @count);

-- name: ListBlockedRequests :many
SELECT method, url, reason, count FROM scan_blocked_requests
WHERE scan_id = @scan_id AND (sqlc.narg(reasons)::text[] IS NULL OR reason = ANY(sqlc.narg(reasons)::text[]))
ORDER BY position
LIMIT sqlc.arg(lim)::int OFFSET sqlc.arg(off)::int;

-- How many groups there are of each reason.
-- name: CountBlockedRequests :many
SELECT reason, count(*) AS groups FROM scan_blocked_requests
WHERE scan_id = @scan_id
GROUP BY reason
ORDER BY reason;

-- The private addresses that a scan of the target may reach now. It may not
-- test those approved only to sign in.
-- name: ListApprovedAddresses :many
SELECT host, port, address, sign_in_only FROM target_addresses WHERE target_id = @target_id AND status = 'approved'
ORDER BY host, port, address;

-- Records a job's outcome while the claim still holds.
-- name: FinishScanJob :execrows
UPDATE scan_jobs SET status = @status, fail_reason = sqlc.narg(fail_reason), findings = sqlc.narg(findings),
    files_scanned = sqlc.narg(files_scanned), files_skipped = sqlc.narg(files_skipped),
    files_errored = sqlc.narg(files_errored), flows_incomplete = @flows_incomplete,
    routes_total = sqlc.narg(routes_total), routes_resolved = sqlc.narg(routes_resolved), routes_partial = @routes_partial,
    manifests = sqlc.narg(manifests), database_updated_at = sqlc.narg(database_updated_at),
    partial = @partial, urls = COALESCE(sqlc.narg(urls), urls),
    session = COALESCE(sqlc.narg(session), session), sign_in = sqlc.narg(sign_in),
    started_at = NULL, finished_at = sqlc.arg(now)::timestamptz
WHERE id = @id AND status = 'running' AND started_at = sqlc.arg(started_at)::timestamptz;

-- Puts a claimed job back in the queue (Docker outage, shutdown). It starts
-- again, so what it had done so far no longer counts.
-- name: RequeueScanJob :execrows
UPDATE scan_jobs SET status = 'queued', started_at = NULL, seen_at = NULL, run_after = sqlc.arg(after)::timestamptz,
    phase = NULL, urls = NULL, requests_sent = NULL, requests_blocked = NULL, session = NULL
WHERE id = @id AND status = 'running' AND started_at = sqlc.arg(started_at)::timestamptz;

-- Ends a running scan once none of its jobs is queued or running: failed
-- if any job failed, done otherwise. Runs after LockScanByID.
-- name: SettleScan :execrows
UPDATE scans s SET
    status = CASE WHEN f.failed THEN 'failed' ELSE 'done' END,
    fail_reason = CASE WHEN f.failed THEN 'tool_failed' END,
    finished_at = sqlc.arg(now)::timestamptz
FROM (
    SELECT EXISTS (SELECT 1 FROM scan_jobs WHERE scan_id = @id AND status = 'failed') AS failed
) f
WHERE s.id = @id AND s.status = 'running'
  AND NOT EXISTS (SELECT 1 FROM scan_jobs WHERE scan_id = @id AND status IN ('queued', 'running'));

-- The vulnerability database dependency scans can use (F-005).
-- name: SetVulnerabilityDB :exec
INSERT INTO vulnerability_db (updated_at) VALUES (@updated_at)
ON CONFLICT (singleton) DO UPDATE SET updated_at = EXCLUDED.updated_at;

-- name: ClearVulnerabilityDB :exec
DELETE FROM vulnerability_db;

-- name: GetVulnerabilityDB :one
SELECT updated_at FROM vulnerability_db;
