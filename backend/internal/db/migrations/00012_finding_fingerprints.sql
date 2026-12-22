-- F-011: every finding belongs to a vulnerability of its project. Deferred:
-- a job's findings are stored first and grouped later in the transaction.

-- +goose Up
ALTER TABLE findings
    ALTER COLUMN fingerprint SET NOT NULL,
    DROP CONSTRAINT findings_fingerprint_set,
    ADD CONSTRAINT findings_vulnerability_fkey FOREIGN KEY (project_id, fingerprint)
        REFERENCES vulnerabilities (project_id, fingerprint) ON UPDATE CASCADE DEFERRABLE INITIALLY DEFERRED;
CREATE INDEX findings_project_id_fingerprint_idx ON findings (project_id, fingerprint);
DROP INDEX findings_project_id_idx;

-- +goose Down
CREATE INDEX findings_project_id_idx ON findings (project_id);
DROP INDEX findings_project_id_fingerprint_idx;
ALTER TABLE findings
    DROP CONSTRAINT findings_vulnerability_fkey,
    ADD CONSTRAINT findings_fingerprint_set CHECK (fingerprint IS NOT NULL) NOT VALID,
    ALTER COLUMN fingerprint DROP NOT NULL;
