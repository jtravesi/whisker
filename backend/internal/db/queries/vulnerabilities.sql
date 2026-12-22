-- F-011: grouping a finished job's findings into the project's
-- vulnerabilities, in its outcome's transaction. A tool's jobs in one
-- project run in scan order (FindScanJob), so a job is always newer than
-- what its tool's vulnerabilities already hold.

-- Whether the tool already finished in a newer scan of the project.
-- name: NewerScanDone :one
SELECT EXISTS (
    SELECT 1 FROM scans n
    JOIN scan_jobs j ON j.scan_id = n.id
    WHERE n.project_id = @project_id AND j.tool = @tool AND j.status = 'done'
      AND n.number > (SELECT s.number FROM scans s WHERE s.id = @scan_id)
)::bool;

-- Fixed vulnerabilities the job found again are open again.
-- name: ReopenVulnerabilities :execrows
WITH reopened AS (
    UPDATE vulnerabilities v SET status = 'open', updated_at = sqlc.arg(now)::timestamptz
    WHERE v.project_id = @project_id AND v.status = 'fixed'
      AND v.fingerprint IN (SELECT f.fingerprint FROM findings f WHERE f.scan_job_id = @scan_job_id)
    RETURNING v.id
)
INSERT INTO vulnerability_events (vulnerability_id, scan_id, from_status, to_status, created_at)
SELECT id, @scan_id, 'fixed', 'open', sqlc.arg(now)::timestamptz FROM reopened;

-- Creates the vulnerabilities the job found first, and moves the others to
-- its scan if it is the newest. root_dir is the archive's top-level folder,
-- or empty.
-- name: UpsertVulnerabilities :execrows
INSERT INTO vulnerabilities (
    project_id, fingerprint, fingerprint_version, category, tool, file_path, status, first_scan_id, last_scan_id,
    cvss31_score, cvss31_finding_id, cvss40_score, cvss40_finding_id, created_at, updated_at
)
SELECT f.project_id, f.fingerprint, @fingerprint_version::smallint, min(f.category), min(f.tool),
    min(CASE WHEN sqlc.arg(root_dir)::text <> '' AND starts_with(f.file_path, sqlc.arg(root_dir)::text || '/')
        THEN substr(f.file_path, char_length(sqlc.arg(root_dir)::text) + 2) ELSE f.file_path END),
    'open', f.scan_id, f.scan_id,
    max(f.cvss31_score), (array_agg(f.id ORDER BY f.cvss31_score DESC, f.rule_id, f.id))[1],
    max(f.cvss40_score), (array_agg(f.id ORDER BY f.cvss40_score DESC, f.rule_id, f.id))[1],
    sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz
FROM findings f
WHERE f.scan_job_id = @scan_job_id
GROUP BY f.project_id, f.scan_id, f.fingerprint
ON CONFLICT (project_id, fingerprint) DO UPDATE SET
    last_scan_id = EXCLUDED.last_scan_id,
    cvss31_score = EXCLUDED.cvss31_score, cvss31_finding_id = EXCLUDED.cvss31_finding_id,
    cvss40_score = EXCLUDED.cvss40_score, cvss40_finding_id = EXCLUDED.cvss40_finding_id,
    updated_at = EXCLUDED.updated_at
WHERE sqlc.arg(newest)::bool;

-- Open vulnerabilities of the tool that the scan did not find. Runs after
-- UpsertVulnerabilities.
-- name: ListMissingVulnerabilities :many
SELECT id, file_path FROM vulnerabilities
WHERE project_id = @project_id AND tool = @tool AND status = 'open' AND last_scan_id <> @scan_id;

-- name: FixVulnerabilities :execrows
WITH fixed AS (
    UPDATE vulnerabilities v SET status = 'fixed', updated_at = sqlc.arg(now)::timestamptz
    WHERE v.project_id = @project_id AND v.status = 'open' AND v.id = ANY(@ids::uuid[])
    RETURNING v.id
)
INSERT INTO vulnerability_events (vulnerability_id, scan_id, from_status, to_status, created_at)
SELECT id, @scan_id, 'open', 'fixed', sqlc.arg(now)::timestamptz FROM fixed;
