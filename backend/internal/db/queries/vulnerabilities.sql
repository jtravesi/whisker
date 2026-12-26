-- F-011: grouping a finished job's findings into the project's
-- vulnerabilities, in its outcome's transaction. A tool's jobs in one
-- project run in scan order (FindScanJob), so a job is always newer than
-- what its tool's vulnerabilities already hold. For the tools of targets, all
-- that is said about the project is about the target: target_id is null for
-- those of the code, also in a white box scan.

-- Whether the tool already gave results in a newer scan of the project.
-- name: NewerScanDone :one
SELECT EXISTS (
    SELECT 1 FROM scans n
    JOIN scan_jobs j ON j.scan_id = n.id
    WHERE n.project_id = @project_id AND (sqlc.narg(target_id)::uuid IS NULL OR n.target_id = sqlc.narg(target_id)::uuid)
      AND j.tool = @tool AND (j.status = 'done' OR j.partial)
      AND n.number > (SELECT s.number FROM scans s WHERE s.id = @scan_id)
)::bool;

-- Holds the tool's vulnerabilities until the end of the transaction, so that
-- triage (F-012) waits and the next statements see what it saved.
-- name: LockToolVulnerabilities :exec
SELECT id FROM vulnerabilities
WHERE project_id = @project_id AND tool = @tool AND target_id IS NOT DISTINCT FROM sqlc.narg(target_id)::uuid
ORDER BY id FOR UPDATE;

-- Vulnerabilities the job found that a scan changes back:
-- - fixed ones get the status they had before a scan fixed them, or open if a
--   person did;
-- - dependencies marked as false positive or accepted risk are open again
--   when they have a CVE or advisory that no other scan found.
-- Runs before UpsertVulnerabilities.
-- name: ReopenVulnerabilities :execrows
WITH found AS (
    SELECT v.id, v.status, CASE WHEN v.status = 'fixed' THEN COALESCE((
            SELECT CASE WHEN e.scan_id IS NULL THEN 'open' ELSE e.from_status END
            FROM vulnerability_events e
            WHERE e.vulnerability_id = v.id AND e.kind = 'status'
            ORDER BY e.seq DESC LIMIT 1), 'open') ELSE 'open' END AS next
    FROM vulnerabilities v
    WHERE v.project_id = @project_id
      AND v.fingerprint IN (SELECT f.fingerprint FROM findings f WHERE f.scan_job_id = @scan_job_id)
      AND (v.status = 'fixed'
           OR (v.status IN ('false-positive', 'accepted-risk') AND v.category = 'sca' AND EXISTS (
               SELECT 1 FROM findings f
               WHERE f.scan_job_id = @scan_job_id AND f.fingerprint = v.fingerprint
                 AND NOT EXISTS (SELECT 1 FROM findings x
                                 WHERE x.project_id = v.project_id AND x.fingerprint = v.fingerprint
                                   AND x.scan_id <> sqlc.arg(scan_id)::uuid AND x.rule_id = f.rule_id))))
), reopened AS (
    UPDATE vulnerabilities v SET status = found.next, updated_at = sqlc.arg(now)::timestamptz
    FROM found WHERE v.id = found.id
    RETURNING v.id, found.status AS from_status, found.next
)
INSERT INTO vulnerability_events (vulnerability_id, kind, scan_id, from_status, to_status, created_at)
SELECT id, 'status', sqlc.arg(scan_id)::uuid, from_status, next, sqlc.arg(now)::timestamptz FROM reopened;

-- Creates the vulnerabilities the job found first, and moves the others to
-- its scan if it is the newest. root_dir is the archive's top-level folder,
-- or empty.
-- name: UpsertVulnerabilities :execrows
INSERT INTO vulnerabilities (
    project_id, fingerprint, fingerprint_version, category, tool, target_id, modes, file_path, status, first_scan_id, last_scan_id,
    cvss31_score, cvss31_finding_id, cvss40_score, cvss40_finding_id, created_at, updated_at
)
SELECT f.project_id, f.fingerprint, @fingerprint_version::smallint, min(f.category), min(f.tool), sqlc.narg(target_id)::uuid,
    ARRAY(SELECT s.mode FROM scans s WHERE s.id = f.scan_id),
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

-- Adds the mode of the scan to those of the vulnerabilities that the job found,
-- also when it is not the newest. Runs after UpsertVulnerabilities.
-- name: AddVulnerabilityModes :exec
UPDATE vulnerabilities v SET modes = v.modes || s.mode
FROM scan_jobs j JOIN scans s ON s.id = j.scan_id
WHERE j.id = @scan_job_id AND v.project_id = s.project_id AND NOT s.mode = ANY(v.modes)
  AND v.fingerprint IN (SELECT f.fingerprint FROM findings f WHERE f.scan_job_id = @scan_job_id);

-- Who found the vulnerabilities of a target that the job found: the test user
-- of its scan, or nobody signed in if it is null (F-008). Runs after
-- UpsertVulnerabilities.
-- name: UpsertVulnerabilityAccess :exec
INSERT INTO vulnerability_access (vulnerability_id, test_user_id, first_scan_id, last_scan_id, finding_id, gone)
SELECT DISTINCT ON (v.id) v.id, sqlc.narg(test_user_id)::uuid, f.scan_id, f.scan_id, f.id, false
FROM findings f
JOIN vulnerabilities v ON v.project_id = f.project_id AND v.fingerprint = f.fingerprint
WHERE f.scan_job_id = @scan_job_id
ORDER BY v.id, f.cvss40_score DESC, f.rule_id, f.id
ON CONFLICT ON CONSTRAINT vulnerability_access_key DO UPDATE SET
    last_scan_id = EXCLUDED.last_scan_id, finding_id = EXCLUDED.finding_id, gone = false
WHERE sqlc.arg(newest)::bool;

-- Ends the adjusted scores (F-013) of the dependencies in which the job found
-- a CVE or advisory that no other scan found, whatever their status: an old
-- decision never hides a new one. Runs after UpsertVulnerabilities, so that
-- the history has the original scores that apply now.
-- name: EndScoreAdjustments :execrows
WITH ended AS (
    DELETE FROM vulnerability_scores s USING vulnerabilities v
    WHERE v.id = s.vulnerability_id AND v.project_id = @project_id AND v.category = 'sca' AND EXISTS (
        SELECT 1 FROM findings f
        WHERE f.scan_job_id = @scan_job_id AND f.fingerprint = v.fingerprint
          AND NOT EXISTS (SELECT 1 FROM findings x
                          WHERE x.project_id = v.project_id AND x.fingerprint = v.fingerprint
                            AND x.scan_id <> sqlc.arg(scan_id)::uuid AND x.rule_id = f.rule_id))
    RETURNING s.vulnerability_id, s.version, s.vector, s.score,
        CASE WHEN s.version = '3.1' THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END AS lead_id
)
INSERT INTO vulnerability_events (vulnerability_id, kind, scan_id, cvss_version, from_vector, from_score, to_vector, to_score, created_at)
SELECT e.vulnerability_id, 'score_ended', sqlc.arg(scan_id)::uuid, e.version, e.vector, e.score,
    CASE WHEN e.version = '3.1' THEN f.cvss31_vector ELSE f.cvss40_vector END,
    CASE WHEN e.version = '3.1' THEN f.cvss31_score ELSE f.cvss40_score END, sqlc.arg(now)::timestamptz
FROM ended e
JOIN findings f ON f.id = e.lead_id
ORDER BY e.vulnerability_id, e.version;

-- Open and confirmed vulnerabilities of the tool that the scan did not find.
-- Runs after UpsertVulnerabilities.
-- name: ListMissingVulnerabilities :many
SELECT id, file_path::text AS file_path FROM vulnerabilities
WHERE project_id = @project_id AND tool = @tool AND target_id IS NULL AND status IN ('open', 'confirmed') AND last_scan_id <> @scan_id;

-- The same for the target of a scan: those that earlier scans with its access
-- found and it did not, with the rule and the affected URLs of the last time.
-- Whatever their status, because it may change later. One that is open although
-- the access no longer found it was opened by a person: it counts again.
-- name: ListMissingTargetVulnerabilities :many
SELECT v.id, f.rule_id, e.urls
FROM vulnerabilities v
JOIN vulnerability_access a ON a.vulnerability_id = v.id AND a.test_user_id IS NOT DISTINCT FROM sqlc.narg(test_user_id)::uuid
JOIN findings f ON f.id = a.finding_id
JOIN finding_evidence e ON e.finding_id = f.id
WHERE v.project_id = @project_id AND v.tool = @tool AND v.target_id = sqlc.arg(target_id)::uuid
  AND a.last_scan_id <> @scan_id AND (NOT a.gone OR v.status IN ('open', 'confirmed'))
ORDER BY v.status IN ('open', 'confirmed') DESC, v.id;

-- These vulnerabilities are no longer found with this access.
-- name: LoseVulnerabilityAccess :exec
UPDATE vulnerability_access SET gone = true
WHERE vulnerability_id = ANY(@ids::uuid[]) AND test_user_id IS NOT DISTINCT FROM sqlc.narg(test_user_id)::uuid;

-- Those of a target stay open while any access still finds them.

-- name: FixVulnerabilities :execrows
WITH missing AS (
    SELECT v.id, v.status FROM vulnerabilities v
    WHERE v.project_id = @project_id AND v.status IN ('open', 'confirmed') AND v.id = ANY(@ids::uuid[])
      AND NOT EXISTS (SELECT 1 FROM vulnerability_access a WHERE a.vulnerability_id = v.id AND NOT a.gone)
), fixed AS (
    UPDATE vulnerabilities v SET status = 'fixed', updated_at = sqlc.arg(now)::timestamptz
    FROM missing WHERE v.id = missing.id
    RETURNING v.id, missing.status AS from_status
)
INSERT INTO vulnerability_events (vulnerability_id, kind, scan_id, from_status, to_status, created_at)
SELECT id, 'status', sqlc.arg(scan_id)::uuid, from_status, 'fixed', sqlc.arg(now)::timestamptz FROM fixed;

-- Reads for the API (F-011). Each vulnerability comes with its lead: the
-- finding of its last scan with the highest original score in the displayed
-- CVSS version.

-- The scans whose new vulnerabilities are marked: the newest finished one of
-- the code of each project (of_code), and of each of its targets with each
-- access (without signing in, or as a test user), unless no tool had given
-- results in an older one of the same. A white box scan is one of both, and may
-- be the newest of only one. Scans as a test user that was deleted do not count
-- for the target: no other would ever take their place. Without project_ids, of
-- every project: SearchVulnerabilities then keeps those the caller may see.
-- ZAP is the only tool that scans targets.
-- name: NewestComparableScans :many
SELECT s.id, s.of_code::bool AS of_code FROM (
    SELECT DISTINCT ON (n.project_id, k.of_code, k.target_id, k.test_user_id) n.id, n.project_id, n.number, k.*
    FROM scans n
    CROSS JOIN LATERAL (
        SELECT true AS of_code, NULL::uuid AS target_id, NULL::uuid AS test_user_id WHERE n.upload_id IS NOT NULL
        UNION ALL
        SELECT false, n.target_id, n.test_user_id WHERE n.target_id IS NOT NULL
            AND (n.test_user_id IS NULL OR EXISTS (SELECT 1 FROM target_test_users u WHERE u.id = n.test_user_id))
    ) k
    WHERE n.status IN ('done', 'failed', 'cancelled')
      AND (sqlc.narg(project_ids)::uuid[] IS NULL OR n.project_id = ANY(sqlc.narg(project_ids)::uuid[]))
    ORDER BY n.project_id, k.of_code, k.target_id, k.test_user_id, n.number DESC
) s
WHERE EXISTS (SELECT 1 FROM scans o JOIN scan_jobs j ON j.scan_id = o.id
              WHERE o.project_id = s.project_id AND o.number < s.number
                AND CASE WHEN s.of_code THEN o.upload_id IS NOT NULL
                    ELSE o.target_id = s.target_id AND o.test_user_id IS NOT DISTINCT FROM s.test_user_id END
                AND (j.tool <> 'zap') = s.of_code AND (j.status = 'done' OR j.partial));

-- The vulnerabilities that match the filters, of one project or of all those
-- not archived: a page of their IDs, most severe first, then by location, and
-- how many there are. Only projects the caller may see count for anything
-- (SEC-30, SEC-31). Each one is scored in the CVSS version of its project,
-- with its adjusted score if it has one (F-013).
-- A filter that is null does not apply; the others match any of their values.
-- severities applies to the page and the totals, not to the count of each
-- severity (thresholds of findings.Rating). scan_id needs project_id.
-- found_as has names of test users (test_user_names), or an empty one for what
-- was found without signing in.
-- name: SearchVulnerabilities :one
WITH visible AS (
    SELECT p.id, p.name, p.cvss_version FROM projects p
    WHERE (sqlc.arg(is_admin)::bool OR EXISTS (
          SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = @user_id))
      AND (p.id = sqlc.narg(project_id)::uuid OR (sqlc.narg(project_id)::uuid IS NULL AND p.archived_at IS NULL))
), scored AS (
    SELECT v.*, p.name AS project_name, p.cvss_version,
        COALESCE(a.score, CASE WHEN p.cvss_version = '3.1' THEN v.cvss31_score ELSE v.cvss40_score END) AS score,
        CASE WHEN p.cvss_version = '3.1' THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END AS lead_id
    FROM visible p
    JOIN vulnerabilities v ON v.project_id = p.id
    LEFT JOIN vulnerability_scores a ON a.vulnerability_id = v.id AND a.version = p.cvss_version
), named AS MATERIALIZED (
    SELECT n.id FROM test_user_names n WHERE n.name = ANY(sqlc.narg(found_as)::text[])
), matched AS MATERIALIZED (
    SELECT v.id, v.project_id, v.project_name, v.cvss_version, v.score,
        CASE WHEN v.score >= 9.0 THEN 'critical' WHEN v.score >= 7.0 THEN 'high' WHEN v.score >= 4.0 THEN 'medium'
            WHEN v.score > 0 THEN 'low' ELSE 'none' END AS severity,
        COALESCE(f.file_path, f.url) AS place, f.start_line, f.start_col, f.package, f.rule_id
    FROM scored v
    JOIN findings f ON f.id = v.lead_id
    WHERE (sqlc.narg(statuses)::text[] IS NULL OR v.status = ANY(sqlc.narg(statuses)::text[]))
      AND (sqlc.narg(scan_id)::uuid IS NULL OR v.fingerprint IN (
          SELECT x.fingerprint FROM findings x WHERE x.project_id = sqlc.narg(project_id)::uuid AND x.scan_id = sqlc.narg(scan_id)::uuid))
      AND (NOT sqlc.arg(only_new)::bool
          OR (v.category <> 'dast' AND v.first_scan_id = ANY(sqlc.arg(newest_of_code)::uuid[]))
          OR EXISTS (
              SELECT 1 FROM vulnerability_access a
              WHERE a.vulnerability_id = v.id AND a.first_scan_id = ANY(sqlc.arg(newest_of_targets)::uuid[])))
      AND (sqlc.narg(modes)::text[] IS NULL OR v.modes && sqlc.narg(modes)::text[])
      AND (sqlc.narg(found_as)::text[] IS NULL OR EXISTS (
          SELECT 1 FROM vulnerability_access a
          WHERE a.vulnerability_id = v.id
            AND CASE WHEN a.test_user_id IS NULL THEN '' = ANY(sqlc.narg(found_as)::text[]) ELSE a.test_user_id IN (SELECT id FROM named) END))
      AND (sqlc.narg(categories)::text[] IS NULL OR v.category = ANY(sqlc.narg(categories)::text[]))
      AND (sqlc.narg(tools)::text[] IS NULL OR v.tool = ANY(sqlc.narg(tools)::text[]))
      AND (sqlc.narg(owasp)::text[] IS NULL OR f.owasp = ANY(sqlc.narg(owasp)::text[]))
      AND v.score BETWEEN sqlc.arg(min_score)::float8 AND sqlc.arg(max_score)::float8
      AND (sqlc.narg(cwes)::int[] IS NULL OR EXISTS (
          SELECT 1 FROM findings x
          WHERE x.project_id = v.project_id AND x.fingerprint = v.fingerprint AND x.scan_id = v.last_scan_id
            AND x.cwe && sqlc.narg(cwes)::int[]))
      AND (sqlc.narg(pattern)::text IS NULL
          OR f.title ILIKE sqlc.narg(pattern)::text OR f.file_path ILIKE sqlc.narg(pattern)::text
          OR f.url ILIKE sqlc.narg(pattern)::text
          OR f.package ILIKE sqlc.narg(pattern)::text
          OR EXISTS (SELECT 1 FROM vulnerability_texts t WHERE t.vulnerability_id = v.id AND t.field = 'title' AND t.body ILIKE sqlc.narg(pattern)::text)
          OR EXISTS (
              SELECT 1 FROM findings x
              WHERE x.project_id = v.project_id AND x.fingerprint = v.fingerprint AND x.scan_id = v.last_scan_id
                AND x.rule_id ILIKE sqlc.narg(pattern)::text))
), chosen AS (
    SELECT * FROM matched WHERE sqlc.narg(severities)::text[] IS NULL OR severity = ANY(sqlc.narg(severities)::text[])
), page AS (
    SELECT id, row_number() OVER (ORDER BY score DESC, project_name, place, start_line, start_col, package, rule_id, id) AS n
    FROM chosen
    ORDER BY n
    LIMIT sqlc.arg(lim)::int OFFSET sqlc.arg(off)::int
)
SELECT ARRAY(SELECT id FROM page ORDER BY n)::uuid[] AS ids,
    ARRAY(SELECT DISTINCT cvss_version FROM chosen ORDER BY cvss_version)::text[] AS cvss_versions,
    (SELECT count(*) FROM chosen) AS total,
    (SELECT count(DISTINCT project_id) FROM chosen) AS projects,
    count(*) FILTER (WHERE severity = 'critical') AS critical,
    count(*) FILTER (WHERE severity = 'high') AS high,
    count(*) FILTER (WHERE severity = 'medium') AS medium,
    count(*) FILTER (WHERE severity = 'low') AS low,
    count(*) FILTER (WHERE severity = 'none') AS none
FROM matched;

-- The vulnerabilities of a page, in the order of ids, which come from
-- SearchVulnerabilities: it checks what the caller may see.
-- name: ListVulnerabilities :many
SELECT v.id, v.status, v.first_scan_id, a.number AS first_scan_number, v.last_scan_id, b.number AS last_scan_number,
    v.project_id, p.name AS project_name, p.cvss_version, t.body AS edited_title, d.body AS edited_description, sqlc.embed(f)
FROM vulnerabilities v
LEFT JOIN vulnerability_texts t ON t.vulnerability_id = v.id AND t.field = 'title'
LEFT JOIN vulnerability_texts d ON d.vulnerability_id = v.id AND d.field = 'description'
JOIN projects p ON p.id = v.project_id
JOIN findings f ON f.id = CASE WHEN p.cvss_version = '3.1' THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END
JOIN scans a ON a.id = v.first_scan_id
JOIN scans b ON b.id = v.last_scan_id
WHERE v.id = ANY(@ids::uuid[])
ORDER BY array_position(@ids::uuid[], v.id);

-- Who found these vulnerabilities, of targets, and the first scan of each: the
-- name of the test user, or an empty one without signing in, which goes first.
-- The caller may see them.
-- name: ListVulnerabilityAccess :many
SELECT a.vulnerability_id, a.first_scan_id, COALESCE(n.name, '')::text AS name
FROM vulnerability_access a
LEFT JOIN test_user_names n ON n.id = a.test_user_id
WHERE a.vulnerability_id = ANY(@ids::uuid[])
ORDER BY a.vulnerability_id, name;

-- Those names, for all the vulnerabilities of a project: what to offer in the
-- filter. The caller may see the project.
-- name: ListFoundAs :many
SELECT DISTINCT COALESCE(n.name, '')::text AS name
FROM vulnerabilities v
JOIN vulnerability_access a ON a.vulnerability_id = v.id
LEFT JOIN test_user_names n ON n.id = a.test_user_id
WHERE v.project_id = @project_id
ORDER BY name;

-- The CWE IDs to offer in the filter: those of all the vulnerabilities of
-- one project, or of all those not archived. Only of projects the caller may
-- see, as in SearchVulnerabilities.
-- name: ListVulnerabilityCWEs :many
SELECT DISTINCT unnest(f.cwe)::int AS cwe
FROM projects p
JOIN vulnerabilities v ON v.project_id = p.id
JOIN findings f ON f.project_id = v.project_id AND f.fingerprint = v.fingerprint AND f.scan_id = v.last_scan_id
WHERE (sqlc.arg(is_admin)::bool OR EXISTS (
      SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = @user_id))
  AND (p.id = sqlc.narg(project_id)::uuid OR (sqlc.narg(project_id)::uuid IS NULL AND p.archived_at IS NULL))
ORDER BY cwe;

-- The counts of the dashboard (F-011), of one project or of all those not
-- archived: how many vulnerabilities have each key of each block. Projects,
-- scores, severities and OWASP categories are those of SearchVulnerabilities,
-- so that a count is the total of the list with the same filter. One found by
-- scans of several modes counts in each.
-- name: DashboardCounts :many
WITH visible AS (
    SELECT p.id, p.name, p.cvss_version FROM projects p
    WHERE (sqlc.arg(is_admin)::bool OR EXISTS (
          SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = @user_id))
      AND (p.id = sqlc.narg(project_id)::uuid OR (sqlc.narg(project_id)::uuid IS NULL AND p.archived_at IS NULL))
), scored AS MATERIALIZED (
    SELECT v.status, v.tool, v.modes, f.owasp, v.status IN ('open', 'confirmed') AS is_open,
        COALESCE(a.score, CASE WHEN p.cvss_version = '3.1' THEN v.cvss31_score ELSE v.cvss40_score END) AS score
    FROM visible p
    JOIN vulnerabilities v ON v.project_id = p.id
    LEFT JOIN vulnerability_scores a ON a.vulnerability_id = v.id AND a.version = p.cvss_version
    JOIN findings f ON f.id = CASE WHEN p.cvss_version = '3.1' THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END
), keyed AS (
    SELECT 'status' AS block, status AS key FROM scored
    UNION ALL
    SELECT 'severity', CASE WHEN score >= 9.0 THEN 'critical' WHEN score >= 7.0 THEN 'high' WHEN score >= 4.0 THEN 'medium'
        WHEN score > 0 THEN 'low' ELSE 'none' END FROM scored WHERE is_open
    UNION ALL
    SELECT 'mode', unnest(modes) FROM scored WHERE is_open
    UNION ALL
    SELECT 'tool', tool FROM scored WHERE is_open
    UNION ALL
    SELECT 'owasp', owasp FROM scored WHERE is_open AND owasp IS NOT NULL
)
SELECT block::text AS block, key::text AS key, count(*) AS total
FROM keyed
GROUP BY block, key
ORDER BY block, total DESC, key;

-- How many projects the dashboard covers, and whether a scan of any finished.
-- name: DashboardScope :one
WITH visible AS (
    SELECT p.id, p.name FROM projects p
    WHERE (sqlc.arg(is_admin)::bool OR EXISTS (
          SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = @user_id))
      AND (p.id = sqlc.narg(project_id)::uuid OR (sqlc.narg(project_id)::uuid IS NULL AND p.archived_at IS NULL))
)
SELECT count(*) AS projects,
    COALESCE(bool_or(EXISTS (
        SELECT 1 FROM scans s WHERE s.project_id = p.id AND s.status IN ('done', 'failed', 'cancelled'))), false)::bool AS has_finished_scan
FROM visible p;

-- name: GetVulnerability :one
SELECT v.id, v.status, v.created_at, v.texts_version, v.first_scan_id, a.number AS first_scan_number, v.last_scan_id, b.number AS last_scan_number,
    (b.finished_at IS NOT NULL)::bool AS last_scan_finished, COALESCE(n.name, '')::text AS last_found_as,
    v.fingerprint, sqlc.embed(f)
FROM vulnerabilities v
JOIN findings f ON f.id = CASE WHEN sqlc.arg(by_cvss31)::bool THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END
JOIN scans a ON a.id = v.first_scan_id
JOIN scans b ON b.id = v.last_scan_id
LEFT JOIN test_user_names n ON n.id = b.test_user_id AND v.category = 'dast'
WHERE v.project_id = @project_id AND v.id = @id;

-- The findings of these vulnerabilities in their last scan, highest score
-- first: what their CWE IDs and advisories come from. The caller may see them.
-- name: ListLastFindings :many
SELECT v.id AS vulnerability_id, f.rule_id, f.cwe, f.fixed_version,
    f.cvss31_vector, f.cvss31_score, f.cvss31_estimated, f.cvss40_vector, f.cvss40_score, f.cvss40_estimated
FROM vulnerabilities v
JOIN projects p ON p.id = v.project_id
JOIN findings f ON f.project_id = v.project_id AND f.fingerprint = v.fingerprint AND f.scan_id = v.last_scan_id
WHERE v.id = ANY(@ids::uuid[])
ORDER BY CASE WHEN p.cvss_version = '3.1' THEN f.cvss31_score ELSE f.cvss40_score END DESC, f.rule_id, f.id;

-- The scans that found a vulnerability, newest first, with one finding of
-- each: the findings of one scan share their location. found_as is a name as in
-- ListVulnerabilityAccess.
-- name: ListOccurrences :many
SELECT s.number AS scan_number, COALESCE(n.name, '')::text AS found_as, sqlc.embed(f)
FROM (
    SELECT DISTINCT ON (x.scan_id) x.id FROM findings x
    WHERE x.project_id = @project_id AND x.fingerprint = @fingerprint
    ORDER BY x.scan_id, x.rule_id, x.id
) o
JOIN findings f ON f.id = o.id
JOIN scans s ON s.id = f.scan_id
LEFT JOIN test_user_names n ON n.id = s.test_user_id AND f.category = 'dast'
ORDER BY s.number DESC
LIMIT sqlc.arg(lim)::int;

-- name: CountOccurrences :one
SELECT count(DISTINCT scan_id) FROM findings WHERE project_id = @project_id AND fingerprint = @fingerprint;
