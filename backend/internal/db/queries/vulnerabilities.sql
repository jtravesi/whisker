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

-- Reads for the API (F-011). Each vulnerability comes with its lead: the
-- finding of its last scan with the highest score in the displayed CVSS
-- version.

-- The scan whose new vulnerabilities are marked: the newest finished one,
-- unless no tool had finished in an older one.
-- name: NewestComparableScan :one
SELECT s.id FROM scans s
WHERE s.project_id = @project_id AND s.status IN ('done', 'failed', 'cancelled')
  AND s.number = (SELECT max(n.number) FROM scans n
                  WHERE n.project_id = @project_id AND n.status IN ('done', 'failed', 'cancelled'))
  AND EXISTS (SELECT 1 FROM scans o JOIN scan_jobs j ON j.scan_id = o.id
              WHERE o.project_id = @project_id AND o.number < s.number AND j.status = 'done');

-- A page of the open vulnerabilities or, with scan_id, of those the scan
-- found, most severe first in the displayed CVSS version, then by location.
-- name: ListVulnerabilities :many
SELECT v.id, v.status, v.first_scan_id, a.number AS first_scan_number, v.last_scan_id, b.number AS last_scan_number,
    sqlc.embed(f)
FROM vulnerabilities v
JOIN findings f ON f.id = CASE WHEN sqlc.arg(by_cvss31)::bool THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END
JOIN scans a ON a.id = v.first_scan_id
JOIN scans b ON b.id = v.last_scan_id
WHERE v.project_id = @project_id
  AND CASE WHEN sqlc.narg(scan_id)::uuid IS NULL THEN v.status = 'open'
      ELSE v.fingerprint IN (SELECT x.fingerprint FROM findings x WHERE x.project_id = @project_id AND x.scan_id = sqlc.narg(scan_id)::uuid) END
ORDER BY CASE WHEN sqlc.arg(by_cvss31)::bool THEN v.cvss31_score ELSE v.cvss40_score END DESC,
    f.file_path, f.start_line, f.start_col, f.package, f.rule_id, v.id
LIMIT sqlc.arg(lim)::int OFFSET sqlc.arg(off)::int;

-- name: CountVulnerabilities :one
SELECT count(*) FROM vulnerabilities v
WHERE v.project_id = @project_id
  AND CASE WHEN sqlc.narg(scan_id)::uuid IS NULL THEN v.status = 'open'
      ELSE v.fingerprint IN (SELECT x.fingerprint FROM findings x WHERE x.project_id = @project_id AND x.scan_id = sqlc.narg(scan_id)::uuid) END;

-- name: GetVulnerability :one
SELECT v.id, v.status, v.first_scan_id, a.number AS first_scan_number, v.last_scan_id, b.number AS last_scan_number,
    v.fingerprint, sqlc.embed(f)
FROM vulnerabilities v
JOIN findings f ON f.id = CASE WHEN sqlc.arg(by_cvss31)::bool THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END
JOIN scans a ON a.id = v.first_scan_id
JOIN scans b ON b.id = v.last_scan_id
WHERE v.project_id = @project_id AND v.id = @id;

-- The findings of these vulnerabilities in their last scan, highest score
-- first: what their CWE IDs and advisories come from.
-- name: ListLastFindings :many
SELECT v.id AS vulnerability_id, f.rule_id, f.cwe, f.fixed_version,
    f.cvss31_vector, f.cvss31_score, f.cvss31_estimated, f.cvss40_vector, f.cvss40_score, f.cvss40_estimated
FROM vulnerabilities v
JOIN findings f ON f.project_id = v.project_id AND f.fingerprint = v.fingerprint AND f.scan_id = v.last_scan_id
WHERE v.project_id = @project_id AND v.id = ANY(@ids::uuid[])
ORDER BY CASE WHEN sqlc.arg(by_cvss31)::bool THEN f.cvss31_score ELSE f.cvss40_score END DESC, f.rule_id, f.id;

-- The scans that found a vulnerability, newest first, with one finding of
-- each: the findings of one scan share their location.
-- name: ListOccurrences :many
SELECT s.number AS scan_number, sqlc.embed(f)
FROM (
    SELECT DISTINCT ON (x.scan_id) x.id FROM findings x
    WHERE x.project_id = @project_id AND x.fingerprint = @fingerprint
    ORDER BY x.scan_id, x.rule_id, x.id
) o
JOIN findings f ON f.id = o.id
JOIN scans s ON s.id = f.scan_id
ORDER BY s.number DESC
LIMIT sqlc.arg(lim)::int;

-- name: CountOccurrences :one
SELECT count(DISTINCT scan_id) FROM findings WHERE project_id = @project_id AND fingerprint = @fingerprint;
