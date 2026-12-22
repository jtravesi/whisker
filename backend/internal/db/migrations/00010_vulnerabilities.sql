-- F-011: vulnerabilities, the issues users see and triage. Findings with
-- the same fingerprint in a project are occurrences of one vulnerability.
-- 00011 (Go, internal/db) groups the findings stored before this, and
-- 00012 then makes the fingerprint mandatory.

-- +goose Up
-- The only top-level folder of the archive, when everything is inside it.
-- Fingerprints leave it out of paths. NULL: none, or extracted before this.
ALTER TABLE code_uploads
    ADD COLUMN root_dir text CHECK (octet_length(root_dir) BETWEEN 1 AND 255);

ALTER TABLE findings
    ADD COLUMN fingerprint bytea CHECK (octet_length(fingerprint) = 32),
    -- New rows need one from now on. A 0.1 worker still running while this
    -- upgrade does cannot add findings nobody would group: its job fails to
    -- record and the new worker runs it again.
    ADD CONSTRAINT findings_fingerprint_set CHECK (fingerprint IS NOT NULL) NOT VALID;

CREATE TABLE vulnerabilities (
    id                  uuid         PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id          uuid         NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    fingerprint         bytea        NOT NULL CHECK (octet_length(fingerprint) = 32),
    -- The method that made the fingerprint (internal/vulns).
    fingerprint_version smallint     NOT NULL CHECK (fingerprint_version > 0),
    category            text         NOT NULL CHECK (category IN ('sast', 'sca', 'secrets')),
    tool                text         NOT NULL CHECK (tool ~ '^[a-z][a-z0-9-]{0,31}$'),
    -- As in the fingerprint: without the archive's top-level folder.
    file_path           text         NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    status              text         NOT NULL CHECK (status IN ('open', 'fixed')),
    first_scan_id       uuid         NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    last_scan_id        uuid         NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    -- In its last scan, the highest score in each CVSS version and the
    -- finding that has it. Deferred: they go together with the project.
    cvss31_score        numeric(3,1) NOT NULL CHECK (cvss31_score BETWEEN 0 AND 10),
    cvss31_finding_id   uuid         NOT NULL REFERENCES findings (id) DEFERRABLE INITIALLY DEFERRED,
    cvss40_score        numeric(3,1) NOT NULL CHECK (cvss40_score BETWEEN 0 AND 10),
    cvss40_finding_id   uuid         NOT NULL REFERENCES findings (id) DEFERRABLE INITIALLY DEFERRED,
    created_at          timestamptz  NOT NULL,
    updated_at          timestamptz  NOT NULL,
    UNIQUE (project_id, fingerprint)
);
CREATE INDEX vulnerabilities_project_id_status_idx ON vulnerabilities (project_id, status);
CREATE INDEX vulnerabilities_first_scan_id_idx ON vulnerabilities (first_scan_id);
CREATE INDEX vulnerabilities_last_scan_id_idx ON vulnerabilities (last_scan_id);
CREATE INDEX vulnerabilities_cvss31_finding_id_idx ON vulnerabilities (cvss31_finding_id);
CREATE INDEX vulnerabilities_cvss40_finding_id_idx ON vulnerabilities (cvss40_finding_id);

-- Status changes a scan caused. Changes made by users arrive with F-012.
CREATE TABLE vulnerability_events (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id uuid        NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    scan_id          uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    from_status      text        NOT NULL,
    to_status        text        NOT NULL,
    created_at       timestamptz NOT NULL,
    CHECK (from_status <> to_status)
);
CREATE INDEX vulnerability_events_vulnerability_id_idx ON vulnerability_events (vulnerability_id, created_at);
CREATE INDEX vulnerability_events_scan_id_idx ON vulnerability_events (scan_id);

-- +goose Down
DROP TABLE vulnerability_events;
DROP TABLE vulnerabilities;
ALTER TABLE findings DROP COLUMN fingerprint;
ALTER TABLE code_uploads DROP COLUMN root_dir;
