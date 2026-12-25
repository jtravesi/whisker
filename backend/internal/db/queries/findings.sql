-- Findings of scan tool jobs (F-004, F-013 partial). Every read is scoped
-- by project (SEC-31).

-- Stores a finished job's findings, in its outcome's transaction.
-- name: InsertFindings :copyfrom
INSERT INTO findings (
    id, project_id, scan_id, scan_job_id, tool, tool_version, category, rule_id, title, description, cwe, owasp,
    confidence, cvss31_vector, cvss31_score, cvss31_estimated, cvss40_vector, cvss40_score, cvss40_estimated,
    file_path, start_line, start_col, end_line, end_col, snippet,
    package, installed_version, fixed_version, ecosystem, secret_type,
    http_method, url, param, fingerprint, created_at, context_before, context_after
) VALUES (
    @id, @project_id, @scan_id, @scan_job_id, @tool, @tool_version, @category, @rule_id, @title, @description, @cwe, @owasp,
    @confidence, @cvss31_vector, @cvss31_score, @cvss31_estimated, @cvss40_vector, @cvss40_score, @cvss40_estimated,
    @file_path, @start_line, @start_col, @end_line, @end_col, @snippet,
    @package, @installed_version, @fixed_version, @ecosystem, @secret_type,
    @http_method, @url, @param, @fingerprint, @created_at, @context_before, @context_after
);

-- Empties the lines around the scan's code findings that have one of its
-- secrets (SEC-42). The tools of a scan end in any order, so it runs after
-- each. Ranges are merged by file, so the time does not depend on how many
-- secrets and findings share one.
-- name: HideSecretLines :execrows
WITH secrets AS (
    SELECT s.file_path, range_agg(int8range(s.start_line, s.end_line, '[]')) AS lines
    FROM findings s
    WHERE s.scan_id = @scan_id AND s.category = 'secrets'
    GROUP BY s.file_path
), hits AS (
    SELECT c.id, array_agg(n::int ORDER BY n) AS lines
    FROM findings c
    JOIN secrets ON secrets.file_path = c.file_path
    CROSS JOIN LATERAL generate_series(
        c.start_line::bigint - cardinality(c.context_before), c.end_line::bigint + cardinality(c.context_after)) AS n
    WHERE c.scan_id = @scan_id AND c.context_before IS NOT NULL
      AND n NOT BETWEEN c.start_line AND c.end_line AND secrets.lines @> n
    GROUP BY c.id
)
UPDATE findings f
SET context_before = ARRAY(
        SELECT CASE WHEN f.start_line - cardinality(f.context_before) - 1 + b.i = ANY (hits.lines) THEN '' ELSE b.line END
        FROM unnest(f.context_before) WITH ORDINALITY AS b (line, i) ORDER BY b.i),
    context_after = ARRAY(
        SELECT CASE WHEN f.end_line + a.i = ANY (hits.lines) THEN '' ELSE a.line END
        FROM unnest(f.context_after) WITH ORDINALITY AS a (line, i) ORDER BY a.i),
    context_hidden = hits.lines
FROM hits
WHERE f.id = hits.id;

-- What shows the findings of a target, with them.
-- name: InsertFindingEvidence :copyfrom
INSERT INTO finding_evidence (
    finding_id, evidence, request, request_cut, request_binary_type, request_binary_size,
    response, response_cut, response_binary_type, response_binary_size, urls, urls_total, session_lost
) VALUES (
    @finding_id, @evidence, @request, @request_cut, @request_binary_type, @request_binary_size,
    @response, @response_cut, @response_binary_type, @response_binary_size, @urls, @urls_total, @session_lost
);

-- The caller may see the finding.
-- name: GetFindingEvidence :one
SELECT * FROM finding_evidence WHERE finding_id = @finding_id;

-- The CVSS version the project displays (F-002 setting).
-- name: GetProjectCVSSVersion :one
SELECT cvss_version FROM projects WHERE id = @id;

-- name: ScanInProject :one
SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = @project_id AND id = @id)::bool;
