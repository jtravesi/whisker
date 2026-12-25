-- Findings of scan tool jobs (F-004, F-013 partial). Every read is scoped
-- by project (SEC-31).

-- Stores a finished job's findings, in its outcome's transaction.
-- name: InsertFindings :copyfrom
INSERT INTO findings (
    id, project_id, scan_id, scan_job_id, tool, tool_version, category, rule_id, title, description, cwe, owasp,
    confidence, cvss31_vector, cvss31_score, cvss31_estimated, cvss40_vector, cvss40_score, cvss40_estimated,
    file_path, start_line, start_col, end_line, end_col, snippet,
    package, installed_version, fixed_version, ecosystem, secret_type,
    http_method, url, param, fingerprint, created_at
) VALUES (
    @id, @project_id, @scan_id, @scan_job_id, @tool, @tool_version, @category, @rule_id, @title, @description, @cwe, @owasp,
    @confidence, @cvss31_vector, @cvss31_score, @cvss31_estimated, @cvss40_vector, @cvss40_score, @cvss40_estimated,
    @file_path, @start_line, @start_col, @end_line, @end_col, @snippet,
    @package, @installed_version, @fixed_version, @ecosystem, @secret_type,
    @http_method, @url, @param, @fingerprint, @created_at
);

-- What shows the findings of a target, with them.
-- name: InsertFindingEvidence :copyfrom
INSERT INTO finding_evidence (
    finding_id, evidence, request, request_cut, request_binary_type, request_binary_size,
    response, response_cut, response_binary_type, response_binary_size, urls, urls_total
) VALUES (
    @finding_id, @evidence, @request, @request_cut, @request_binary_type, @request_binary_size,
    @response, @response_cut, @response_binary_type, @response_binary_size, @urls, @urls_total
);

-- The caller may see the finding.
-- name: GetFindingEvidence :one
SELECT * FROM finding_evidence WHERE finding_id = @finding_id;

-- The CVSS version the project displays (F-002 setting).
-- name: GetProjectCVSSVersion :one
SELECT cvss_version FROM projects WHERE id = @id;

-- name: ScanInProject :one
SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = @project_id AND id = @id)::bool;
