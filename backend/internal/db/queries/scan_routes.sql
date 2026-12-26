-- F-004: the routes of the code of a scan. Callers have already checked the
-- caller's role in the project (SEC-30, SEC-31).

-- name: InsertScanRoutes :copyfrom
INSERT INTO scan_routes (scan_id, position, method, path, file_path, line, reason, code, texts, params)
VALUES (@scan_id, @position, @method, @path, @file_path, @line, @reason, @code, @texts, @params);

-- Hides the paths written in a line where the scan found a secret, and the
-- parameters whose names come from them (SEC-42).
-- The order in which the jobs finish does not matter: it runs after each one.
-- name: HideSecretRoutes :execrows
WITH secrets AS (
    SELECT s.file_path, range_agg(int8range(s.start_line, s.end_line, '[]')) AS lines
    FROM findings s
    WHERE s.scan_id = @scan_id AND s.category = 'secrets'
    GROUP BY s.file_path
), hits AS (
    -- Joined once: for each route again, it would take minutes.
    SELECT DISTINCT o.position
    FROM scan_routes o
    CROSS JOIN LATERAL jsonb_to_recordset(o.texts) AS t ("file" text, "from" bigint, "to" bigint)
    JOIN secrets ON secrets.file_path = t."file"
    WHERE o.scan_id = @scan_id AND NOT o.hidden AND secrets.lines && int8range(t."from", t."to", '[]')
)
UPDATE scan_routes r
SET path = '', hidden = true,
    params = (SELECT coalesce(jsonb_agg(p.v ORDER BY p.n), '[]')
              FROM jsonb_array_elements(r.params) WITH ORDINALITY AS p (v, n)
              WHERE p.v->>'place' <> 'path')
FROM hits
WHERE r.scan_id = @scan_id AND r.position = hits.position;

-- name: ListScanRoutes :many
SELECT * FROM scan_routes
WHERE scan_id = @scan_id AND (sqlc.narg(resolved)::bool IS NULL OR (reason IS NULL) = sqlc.narg(resolved)::bool)
ORDER BY position
LIMIT sqlc.arg(lim)::int OFFSET sqlc.arg(off)::int;

-- How many are kept, whether their code was deleted, and whether a secret of
-- the scan may still appear.
-- name: ScanRoutesSummary :one
SELECT
    (SELECT count(*) FROM scan_routes r
     WHERE r.scan_id = @scan_id AND (sqlc.narg(resolved)::bool IS NULL OR (r.reason IS NULL) = sqlc.narg(resolved)::bool)) AS kept,
    EXISTS (SELECT 1 FROM scan_jobs j
            WHERE j.scan_id = @scan_id AND j.tool = 'trivy-secrets' AND j.status IN ('queued', 'running'))::bool AS waiting,
    (u.files_deleted_at IS NOT NULL)::bool AS deleted
FROM scans s
LEFT JOIN code_uploads u ON u.id = s.upload_id
WHERE s.project_id = @project_id AND s.id = @scan_id;
