-- F-004, F-013 partial: normalised findings of scan tool jobs, and the
-- file counts a job reports. Raw tool output is never stored.

-- +goose Up
ALTER TABLE scan_jobs
    ADD COLUMN files_scanned int CHECK (files_scanned >= 0),
    ADD COLUMN files_skipped int CHECK (files_skipped >= 0),
    ADD COLUMN files_errored int CHECK (files_errored >= 0),
    ADD CONSTRAINT scan_jobs_files_when_done
        CHECK ((files_scanned IS NULL AND files_skipped IS NULL AND files_errored IS NULL) OR status = 'done');

CREATE TABLE findings (
    id            uuid         PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    uuid         NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    scan_id       uuid         NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    scan_job_id   uuid         NOT NULL REFERENCES scan_jobs (id) ON DELETE CASCADE,
    tool          text         NOT NULL CHECK (tool ~ '^[a-z][a-z0-9-]{0,31}$'),
    tool_version  text         NOT NULL CHECK (char_length(tool_version) BETWEEN 1 AND 64),
    rule_id       text         NOT NULL CHECK (char_length(rule_id) BETWEEN 1 AND 128),
    title         text         NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    description   text         NOT NULL CHECK (char_length(description) <= 4000),
    cwe           int[]        NOT NULL CHECK (cardinality(cwe) BETWEEN 1 AND 16 AND 0 < ALL (cwe)),
    -- OWASP Top 10:2025 category, through CWE view 1450.
    owasp         text         CHECK (owasp ~ '^A(0[1-9]|10):2025$'),
    confidence    text         NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    cvss31_vector text         NOT NULL CHECK (cvss31_vector LIKE 'CVSS:3.1/%' AND char_length(cvss31_vector) <= 200),
    cvss31_score  numeric(3,1) NOT NULL CHECK (cvss31_score BETWEEN 0 AND 10),
    cvss40_vector text         NOT NULL CHECK (cvss40_vector LIKE 'CVSS:4.0/%' AND char_length(cvss40_vector) <= 300),
    cvss40_score  numeric(3,1) NOT NULL CHECK (cvss40_score BETWEEN 0 AND 10),
    -- Relative to the code root.
    file_path     text         NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    start_line    int          NOT NULL CHECK (start_line >= 1),
    start_col     int          NOT NULL CHECK (start_col >= 1),
    end_line      int          NOT NULL CHECK (end_line >= start_line),
    end_col       int          NOT NULL CHECK (end_col >= 1),
    -- Code from the scanned project: plain text, escaped when displayed (SEC-16).
    snippet       text         NOT NULL CHECK (octet_length(snippet) <= 4096),
    created_at    timestamptz  NOT NULL
);
CREATE INDEX findings_scan_id_idx ON findings (scan_id);
CREATE INDEX findings_scan_job_id_idx ON findings (scan_job_id);
CREATE INDEX findings_project_id_idx ON findings (project_id);

-- +goose Down
DROP TABLE findings;
ALTER TABLE scan_jobs
    DROP CONSTRAINT scan_jobs_files_when_done,
    DROP COLUMN files_errored,
    DROP COLUMN files_skipped,
    DROP COLUMN files_scanned;
