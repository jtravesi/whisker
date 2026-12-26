-- F-003. Callers have already checked the caller's role in the project
-- (SEC-30, SEC-31); every query is scoped by project_id.

-- name: CreateCodeUpload :one
INSERT INTO code_uploads (id, project_id, file_name, size_bytes, sha256, format, uploaded_by, created_at)
VALUES (@id, @project_id, @file_name, @size_bytes, @sha256, @format, @uploaded_by, sqlc.arg(now)::timestamptz)
RETURNING *;

-- name: GetCodeUpload :one
SELECT sqlc.embed(c), u.username AS uploaded_by_username
FROM code_uploads c
JOIN users u ON u.id = c.uploaded_by
WHERE c.project_id = @project_id AND c.id = @id;

-- Newest first.
-- name: ListCodeUploads :many
SELECT sqlc.embed(c), u.username AS uploaded_by_username
FROM code_uploads c
JOIN users u ON u.id = c.uploaded_by
WHERE c.project_id = @project_id
ORDER BY c.created_at DESC, c.id
LIMIT @lim OFFSET @off;

-- Uploads whose files are still stored, and their total archive size.
-- name: StoredCodeSummary :one
SELECT count(*)::bigint AS archives, coalesce(sum(size_bytes), 0)::bigint AS bytes
FROM code_uploads
WHERE project_id = @project_id AND files_deleted_at IS NULL;

-- name: CountCodeUploads :one
SELECT count(*) FROM code_uploads WHERE project_id = @project_id;

-- Marks the project's code as deleted; the rows stay (F-003). Code that a
-- queued or running scan uses is kept. Runs under the project lock, which
-- launching a scan also takes. The routes of the code go with it.
-- name: DeleteProjectCode :one
WITH deleted AS (
    UPDATE code_uploads c SET files_deleted_at = sqlc.arg(now)::timestamptz
    WHERE c.project_id = @project_id AND c.files_deleted_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.upload_id = c.id AND s.status IN ('queued', 'running'))
    RETURNING c.id
), routes AS (
    DELETE FROM scan_routes r USING scans s, deleted d WHERE r.scan_id = s.id AND s.upload_id = d.id
)
SELECT count(*) FROM deleted;

-- Uploads whose code DeleteProjectCode keeps because a scan uses it.
-- name: CountCodeInUse :one
SELECT count(*) FROM code_uploads c
JOIN scans s ON s.upload_id = c.id
WHERE c.project_id = @project_id AND c.files_deleted_at IS NULL AND s.status IN ('queued', 'running');

-- Marks the code of uploads created before the cut-off, which no scan
-- used (F-003), as deleted. Counted per project for the audit log.
-- name: DeleteUnusedCode :many
WITH deleted AS (
    UPDATE code_uploads SET files_deleted_at = sqlc.arg(now)::timestamptz
    WHERE created_at < sqlc.arg(before)::timestamptz AND files_deleted_at IS NULL
      AND scan_launched_at IS NULL
    RETURNING project_id
)
SELECT d.project_id, p.name AS project_name, count(*) AS uploads
FROM deleted d
JOIN projects p ON p.id = d.project_id
GROUP BY d.project_id, p.name;

-- Marks the code of uploads whose scan finished before the cut-off as
-- deleted (F-003 retention, SEC-43), with the routes of that code. Counted
-- per project for the audit log.
-- name: DeleteExpiredCode :many
WITH deleted AS (
    UPDATE code_uploads c SET files_deleted_at = sqlc.arg(now)::timestamptz
    FROM scans s
    WHERE s.upload_id = c.id AND s.finished_at < sqlc.arg(before)::timestamptz
      AND c.files_deleted_at IS NULL
    RETURNING c.project_id, c.id
), routes AS (
    DELETE FROM scan_routes r USING scans s, deleted d WHERE r.scan_id = s.id AND s.upload_id = d.id
)
SELECT d.project_id, p.name AS project_name, count(*) AS uploads
FROM deleted d
JOIN projects p ON p.id = d.project_id
GROUP BY d.project_id, p.name;

-- The rows these ids still have, and whether their code was deleted
-- (storage sweep).
-- name: CodeUploadFileStates :many
SELECT id, (files_deleted_at IS NOT NULL)::bool AS files_deleted
FROM code_uploads WHERE id = ANY(@ids::uuid[]);

-- Claims the oldest upload waiting for extraction (F-003): an uploaded one
-- whose back-off has passed, or one whose extraction lease expired (its
-- worker stopped mid-job). Rows whose code was deleted are skipped.
-- name: ClaimExtraction :one
UPDATE code_uploads SET status = 'extracting', extract_started_at = sqlc.arg(now)::timestamptz
WHERE id = (
    SELECT c.id FROM code_uploads c
    WHERE c.files_deleted_at IS NULL
      AND ((c.status = 'uploaded' AND (c.extract_after IS NULL OR c.extract_after <= sqlc.arg(now)::timestamptz))
        OR (c.status = 'extracting' AND c.extract_started_at < sqlc.arg(lease_expired_before)::timestamptz))
    ORDER BY c.created_at
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
RETURNING id, project_id, file_name, extract_attempts, extract_started_at;

-- The claim (id and its start time) must still hold, so a worker whose
-- lease was taken over cannot overwrite the new outcome.
-- name: MarkExtractionReady :execrows
UPDATE code_uploads SET status = 'ready', extract_started_at = NULL,
    extracted_at = sqlc.arg(now)::timestamptz,
    extracted_files = @extracted_files, extracted_bytes = @extracted_bytes,
    skipped_symlinks = @skipped_symlinks, skipped_hardlinks = @skipped_hardlinks,
    skipped_special = @skipped_special, root_dir = sqlc.narg(root_dir)
WHERE id = @id AND status = 'extracting' AND extract_started_at = sqlc.arg(started_at)::timestamptz;

-- A rejected upload's files are deleted (F-003): the storage sweep removes
-- the archive and the extracted volume.
-- name: MarkExtractionRejected :one
UPDATE code_uploads c SET status = 'rejected', reject_reason = @reject_reason, extract_started_at = NULL,
    files_deleted_at = COALESCE(c.files_deleted_at, sqlc.arg(now)::timestamptz)
FROM projects p
WHERE c.id = @id AND p.id = c.project_id AND c.status = 'extracting'
  AND c.extract_started_at = sqlc.arg(started_at)::timestamptz
RETURNING p.name AS project_name;

-- Puts a claimed upload back in the queue after a failure.
-- name: RetryExtraction :execrows
UPDATE code_uploads SET status = 'uploaded', extract_started_at = NULL,
    extract_after = sqlc.arg(after)::timestamptz,
    extract_attempts = extract_attempts + sqlc.arg(add_attempts)::int
WHERE id = @id AND status = 'extracting' AND extract_started_at = sqlc.arg(started_at)::timestamptz;
