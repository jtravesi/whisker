-- F-005, F-006, F-013: findings of three categories, each with its own
-- location, and which CVSS scores are estimated.

-- +goose Up
ALTER TABLE findings
    ADD COLUMN category          text    NOT NULL DEFAULT 'sast' CHECK (category IN ('sast', 'sca', 'secrets')),
    ADD COLUMN cvss31_estimated  boolean NOT NULL DEFAULT false,
    ADD COLUMN cvss40_estimated  boolean NOT NULL DEFAULT false,
    -- Dependency findings: file_path is the lockfile or manifest.
    ADD COLUMN package           text    CHECK (char_length(package) BETWEEN 1 AND 256),
    ADD COLUMN installed_version text    CHECK (char_length(installed_version) BETWEEN 1 AND 128),
    ADD COLUMN fixed_version     text    CHECK (char_length(fixed_version) BETWEEN 1 AND 512),
    ADD COLUMN ecosystem         text    CHECK (char_length(ecosystem) BETWEEN 1 AND 32),
    -- Secret findings: the kind of secret. Its value is never stored.
    ADD COLUMN secret_type       text    CHECK (char_length(secret_type) BETWEEN 1 AND 128),
    ALTER COLUMN start_line DROP NOT NULL,
    ALTER COLUMN start_col  DROP NOT NULL,
    ALTER COLUMN end_line   DROP NOT NULL,
    ALTER COLUMN end_col    DROP NOT NULL,
    ALTER COLUMN snippet    DROP NOT NULL,
    -- Each category has its own location and nothing of the others. A
    -- secret has no snippet: the line may hold it, or another one (SEC-42).
    ADD CONSTRAINT findings_location CHECK (CASE category
        WHEN 'sast' THEN num_nulls(start_line, start_col, end_line, end_col, snippet) = 0
            AND num_nonnulls(package, installed_version, fixed_version, ecosystem, secret_type) = 0
        WHEN 'sca' THEN num_nulls(package, installed_version, ecosystem) = 0
            AND num_nonnulls(start_line, start_col, end_line, end_col, snippet, secret_type) = 0
        ELSE num_nulls(start_line, end_line, secret_type) = 0
            AND num_nonnulls(start_col, end_col, snippet, package, installed_version, fixed_version, ecosystem) = 0
    END);
ALTER TABLE findings ALTER COLUMN category DROP DEFAULT;

ALTER TABLE scan_jobs
    -- Lockfiles and manifests a dependency scan read.
    ADD COLUMN manifests           int CHECK (manifests >= 0),
    -- Publication date of the vulnerability database it used.
    ADD COLUMN database_updated_at timestamptz,
    ADD CONSTRAINT scan_jobs_sca_when_done
        CHECK ((manifests IS NULL AND database_updated_at IS NULL) OR status = 'done');

-- The vulnerability database scans can use now, as the worker sees it on
-- its volume (the api has no access to it). No row: none yet.
CREATE TABLE vulnerability_db (
    singleton  boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    updated_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE vulnerability_db;
ALTER TABLE scan_jobs
    DROP CONSTRAINT scan_jobs_sca_when_done,
    DROP COLUMN database_updated_at,
    DROP COLUMN manifests;
DELETE FROM findings WHERE category <> 'sast';
ALTER TABLE findings
    DROP CONSTRAINT findings_location,
    ALTER COLUMN snippet    SET NOT NULL,
    ALTER COLUMN end_col    SET NOT NULL,
    ALTER COLUMN end_line   SET NOT NULL,
    ALTER COLUMN start_col  SET NOT NULL,
    ALTER COLUMN start_line SET NOT NULL,
    DROP COLUMN secret_type,
    DROP COLUMN ecosystem,
    DROP COLUMN fixed_version,
    DROP COLUMN installed_version,
    DROP COLUMN package,
    DROP COLUMN cvss40_estimated,
    DROP COLUMN cvss31_estimated,
    DROP COLUMN category;
