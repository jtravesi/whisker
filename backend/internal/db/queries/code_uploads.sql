-- F-003. Callers have already checked the caller's role in the project
-- (SEC-30, SEC-31); every query is scoped by project_id.

-- name: CreateCodeUpload :one
INSERT INTO code_uploads (id, project_id, file_name, size_bytes, sha256, format, uploaded_by, created_at)
VALUES (@id, @project_id, @file_name, @size_bytes, @sha256, @format, @uploaded_by, sqlc.arg(now)::timestamptz)
RETURNING *;

-- name: GetCodeUpload :one
SELECT c.*, u.username AS uploaded_by_username
FROM code_uploads c
JOIN users u ON u.id = c.uploaded_by
WHERE c.project_id = @project_id AND c.id = @id;

-- Newest first.
-- name: ListCodeUploads :many
SELECT c.*, u.username AS uploaded_by_username
FROM code_uploads c
JOIN users u ON u.id = c.uploaded_by
WHERE c.project_id = @project_id
ORDER BY c.created_at DESC, c.id
LIMIT @lim OFFSET @off;

-- name: CountCodeUploads :one
SELECT count(*) FROM code_uploads WHERE project_id = @project_id;

-- Marks the project's code as deleted; the rows stay (F-003).
-- name: DeleteProjectCode :execrows
UPDATE code_uploads SET files_deleted_at = sqlc.arg(now)::timestamptz
WHERE project_id = @project_id AND files_deleted_at IS NULL;

-- Marks the code of uploads created before the cut-off, which no scan
-- used (F-003), as deleted. Counted per project for the audit log. Scans
-- do not exist yet: once they do, this also excludes uploads a scan used.
-- name: DeleteUnusedCode :many
WITH deleted AS (
    UPDATE code_uploads SET files_deleted_at = sqlc.arg(now)::timestamptz
    WHERE created_at < sqlc.arg(before)::timestamptz AND files_deleted_at IS NULL
    RETURNING project_id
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
