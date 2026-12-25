-- F-007: scans of a target, which have no code, and what they find.

-- +goose Up
ALTER TABLE scans
    ALTER COLUMN upload_id DROP NOT NULL,
    DROP CONSTRAINT scans_mode_check,
    ADD CONSTRAINT scans_mode_check CHECK (mode IN ('sast', 'black_box')),
    -- Not a foreign key: a scan outlives its target, and its ID still tells
    -- which scans are of the same one.
    ADD COLUMN target_id uuid,
    -- The target and its authorisation as they were at launch (scans.Target).
    ADD COLUMN target    jsonb,
    ADD COLUMN intensity text CHECK (intensity IN ('passive', 'full')),
    ADD CONSTRAINT scans_input CHECK (CASE mode
        WHEN 'sast' THEN upload_id IS NOT NULL AND num_nonnulls(target_id, target, intensity) = 0
        ELSE upload_id IS NULL AND num_nulls(target_id, target, intensity) = 0
    END);
CREATE INDEX scans_target_id_number_idx ON scans (target_id, number DESC) WHERE target_id IS NOT NULL;

ALTER TABLE scan_jobs
    -- When its worker last said that the job goes on. Only for targets, whose
    -- jobs take hours: a worker that stopped is noticed by this, and not by
    -- the time the job has been running.
    ADD COLUMN seen_at          timestamptz,
    ADD COLUMN phase            text   CHECK (phase IN ('crawling', 'passive', 'active')),
    ADD COLUMN urls             int    CHECK (urls >= 0),
    ADD COLUMN requests_sent    bigint CHECK (requests_sent >= 0),
    ADD COLUMN requests_blocked bigint CHECK (requests_blocked >= 0),
    -- It ran out of time, and the findings it had are kept.
    ADD COLUMN partial          bool   NOT NULL DEFAULT false,
    DROP CONSTRAINT scan_jobs_fail_reason_check,
    ADD CONSTRAINT scan_jobs_fail_reason_check CHECK (fail_reason IN (
        'timeout', 'out_of_memory', 'tool_error', 'output_too_large',
        'target_unreachable', 'invalid_certificate', 'address_not_allowed')),
    ADD CONSTRAINT scan_jobs_partial CHECK (NOT partial OR (status = 'failed' AND fail_reason = 'timeout')),
    ADD CONSTRAINT scan_jobs_requests CHECK (num_nonnulls(requests_sent, requests_blocked) IN (0, 2)),
    DROP CONSTRAINT scan_jobs_check3,
    ADD CONSTRAINT scan_jobs_findings_kept CHECK (findings IS NULL OR status = 'done' OR partial);

-- Requests that the scope-gateway did not let through, in groups of equal
-- ones. scan_jobs.requests_blocked has the exact total.
CREATE TABLE scan_blocked_requests (
    scan_id  uuid   NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    position int    NOT NULL,
    method   text   NOT NULL CHECK (char_length(method) <= 32),
    -- Without credentials or query string.
    url      text   NOT NULL CHECK (octet_length(url) <= 2048),
    reason   text   NOT NULL CHECK (reason ~ '^[a-z_]{1,64}$'),
    count    bigint NOT NULL CHECK (count > 0),
    PRIMARY KEY (scan_id, position)
);

ALTER TABLE findings
    ALTER COLUMN file_path DROP NOT NULL,
    ADD COLUMN http_method text CHECK (http_method ~ '^[A-Z]{1,32}$'),
    ADD COLUMN url         text CHECK (char_length(url) BETWEEN 1 AND 2048),
    -- Parameter, header or cookie.
    ADD COLUMN param       text CHECK (char_length(param) BETWEEN 1 AND 256),
    DROP CONSTRAINT findings_category_check,
    ADD CONSTRAINT findings_category_check CHECK (category IN ('sast', 'sca', 'secrets', 'dast')),
    DROP CONSTRAINT findings_location,
    ADD CONSTRAINT findings_location CHECK (CASE category
        WHEN 'sast' THEN num_nulls(file_path, start_line, start_col, end_line, end_col, snippet) = 0
            AND num_nonnulls(package, installed_version, fixed_version, ecosystem, secret_type, http_method, url, param) = 0
        WHEN 'sca' THEN num_nulls(file_path, package, installed_version, ecosystem) = 0
            AND num_nonnulls(start_line, start_col, end_line, end_col, snippet, secret_type, http_method, url, param) = 0
        WHEN 'secrets' THEN num_nulls(file_path, start_line, end_line, secret_type) = 0
            AND num_nonnulls(start_col, end_col, snippet, package, installed_version, fixed_version, ecosystem, http_method, url, param) = 0
        ELSE num_nulls(http_method, url) = 0
            AND num_nonnulls(file_path, start_line, start_col, end_line, end_col, snippet,
                package, installed_version, fixed_version, ecosystem, secret_type) = 0
    END);

-- What shows a finding of a target. Apart, because it is long and lists do
-- not need it. All of it comes from the scanned application: plain text
-- (SEC-16), with its cookies and credentials masked.
CREATE TABLE finding_evidence (
    finding_id           uuid   PRIMARY KEY REFERENCES findings (id) ON DELETE CASCADE,
    evidence             text   NOT NULL CHECK (char_length(evidence) <= 1024),
    request              text   NOT NULL CHECK (octet_length(request) <= 16384),
    request_cut          bool   NOT NULL,
    request_binary_type  text   NOT NULL CHECK (char_length(request_binary_type) <= 128),
    request_binary_size  bigint NOT NULL CHECK (request_binary_size >= 0),
    response             text   NOT NULL CHECK (octet_length(response) <= 16384),
    response_cut         bool   NOT NULL,
    response_binary_type text   NOT NULL CHECK (char_length(response_binary_type) <= 128),
    response_binary_size bigint NOT NULL CHECK (response_binary_size >= 0),
    -- The URLs affected, and how many there were.
    urls                 text[] NOT NULL CHECK (cardinality(urls) BETWEEN 1 AND 500),
    urls_total           int    NOT NULL CHECK (urls_total >= cardinality(urls))
);

ALTER TABLE vulnerabilities
    ALTER COLUMN file_path DROP NOT NULL,
    -- As in scans: it outlives the target.
    ADD COLUMN target_id uuid,
    DROP CONSTRAINT vulnerabilities_category_check,
    ADD CONSTRAINT vulnerabilities_category_check CHECK (category IN ('sast', 'sca', 'secrets', 'dast')),
    ADD CONSTRAINT vulnerabilities_location CHECK (
        (category = 'dast') = (target_id IS NOT NULL) AND num_nonnulls(target_id, file_path) = 1);

-- +goose Down
-- Scans of targets do not fit the earlier version: they are lost, with what
-- they found.
DELETE FROM vulnerabilities WHERE category = 'dast';
DELETE FROM scans WHERE mode = 'black_box';
SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE vulnerabilities
    DROP CONSTRAINT vulnerabilities_location,
    DROP CONSTRAINT vulnerabilities_category_check,
    ADD CONSTRAINT vulnerabilities_category_check CHECK (category IN ('sast', 'sca', 'secrets')),
    DROP COLUMN target_id,
    ALTER COLUMN file_path SET NOT NULL;
DROP TABLE finding_evidence;
ALTER TABLE findings
    DROP CONSTRAINT findings_location,
    DROP CONSTRAINT findings_category_check,
    DROP COLUMN param,
    DROP COLUMN url,
    DROP COLUMN http_method,
    ALTER COLUMN file_path SET NOT NULL,
    ADD CONSTRAINT findings_category_check CHECK (category IN ('sast', 'sca', 'secrets')),
    ADD CONSTRAINT findings_location CHECK (CASE category
        WHEN 'sast' THEN num_nulls(start_line, start_col, end_line, end_col, snippet) = 0
            AND num_nonnulls(package, installed_version, fixed_version, ecosystem, secret_type) = 0
        WHEN 'sca' THEN num_nulls(package, installed_version, ecosystem) = 0
            AND num_nonnulls(start_line, start_col, end_line, end_col, snippet, secret_type) = 0
        ELSE num_nulls(start_line, end_line, secret_type) = 0
            AND num_nonnulls(start_col, end_col, snippet, package, installed_version, fixed_version, ecosystem) = 0
    END);
DROP TABLE scan_blocked_requests;
ALTER TABLE scan_jobs
    DROP CONSTRAINT scan_jobs_findings_kept,
    DROP CONSTRAINT scan_jobs_requests,
    DROP CONSTRAINT scan_jobs_partial,
    DROP CONSTRAINT scan_jobs_fail_reason_check,
    DROP COLUMN partial,
    DROP COLUMN requests_blocked,
    DROP COLUMN requests_sent,
    DROP COLUMN urls,
    DROP COLUMN phase,
    DROP COLUMN seen_at,
    ADD CONSTRAINT scan_jobs_fail_reason_check
        CHECK (fail_reason IN ('timeout', 'out_of_memory', 'tool_error', 'output_too_large')),
    ADD CONSTRAINT scan_jobs_check3 CHECK (findings IS NULL OR status = 'done');
DROP INDEX scans_target_id_number_idx;
ALTER TABLE scans
    DROP CONSTRAINT scans_input,
    DROP COLUMN intensity,
    DROP COLUMN target,
    DROP COLUMN target_id,
    DROP CONSTRAINT scans_mode_check,
    ADD CONSTRAINT scans_mode_check CHECK (mode IN ('sast')),
    ALTER COLUMN upload_id SET NOT NULL;
