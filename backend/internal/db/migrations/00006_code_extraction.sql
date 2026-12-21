-- F-003: extraction of uploaded archives in a sandboxed job. The worker
-- claims uploaded rows, extracts each into its own Docker volume and
-- records the outcome here.

-- +goose Up
ALTER TABLE code_uploads
    -- Sandbox-side failures so far (Docker outages do not count).
    ADD COLUMN extract_attempts   int         NOT NULL DEFAULT 0 CHECK (extract_attempts >= 0),
    -- Not claimed again before this time (retry back-off).
    ADD COLUMN extract_after      timestamptz,
    -- When the current claim started: a lease, and the claim's token.
    ADD COLUMN extract_started_at timestamptz,
    ADD COLUMN extracted_at       timestamptz,
    ADD COLUMN extracted_files    int         CHECK (extracted_files >= 0),
    ADD COLUMN extracted_bytes    bigint      CHECK (extracted_bytes >= 0),
    ADD COLUMN skipped_symlinks   int         CHECK (skipped_symlinks >= 0),
    ADD COLUMN skipped_hardlinks  int         CHECK (skipped_hardlinks >= 0),
    ADD COLUMN skipped_special    int         CHECK (skipped_special >= 0),
    ADD CONSTRAINT code_uploads_ready_extracted CHECK (
        (status = 'ready') = (extracted_at IS NOT NULL)
        AND (extracted_at IS NULL) = (extracted_files IS NULL)
        AND (extracted_at IS NULL) = (extracted_bytes IS NULL)
        AND (extracted_at IS NULL) = (skipped_symlinks IS NULL)
        AND (extracted_at IS NULL) = (skipped_hardlinks IS NULL)
        AND (extracted_at IS NULL) = (skipped_special IS NULL)
    ),
    ADD CONSTRAINT code_uploads_extracting_started CHECK (
        (status = 'extracting') = (extract_started_at IS NOT NULL)
    );
CREATE INDEX code_uploads_pending_extraction_idx ON code_uploads (created_at)
    WHERE status IN ('uploaded', 'extracting') AND files_deleted_at IS NULL;

-- +goose Down
DROP INDEX code_uploads_pending_extraction_idx;
ALTER TABLE code_uploads
    DROP CONSTRAINT code_uploads_extracting_started,
    DROP CONSTRAINT code_uploads_ready_extracted,
    DROP COLUMN skipped_special,
    DROP COLUMN skipped_hardlinks,
    DROP COLUMN skipped_symlinks,
    DROP COLUMN extracted_bytes,
    DROP COLUMN extracted_files,
    DROP COLUMN extracted_at,
    DROP COLUMN extract_started_at,
    DROP COLUMN extract_after,
    DROP COLUMN extract_attempts;
