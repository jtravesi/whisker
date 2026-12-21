-- F-003: uploaded source archives. The files live on the uploads volume,
-- named after the row's id. Deleting code marks files_deleted_at and keeps
-- the row; the worker removes the files of marked rows and of rows that
-- are gone (deleted with their project).

-- +goose Up
CREATE TABLE code_uploads (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Deleting a project deletes its uploads (F-003).
    project_id    uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- The name the user's file had: metadata only, never a storage path.
    file_name     text        NOT NULL CHECK (char_length(file_name) BETWEEN 1 AND 255),
    size_bytes    bigint      NOT NULL CHECK (size_bytes > 0),
    sha256        text        NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    format        text        NOT NULL CHECK (format IN ('zip', 'tar.gz')),
    status        text        NOT NULL DEFAULT 'uploaded'
                              CHECK (status IN ('uploaded', 'extracting', 'ready', 'rejected')),
    reject_reason text        CHECK (reject_reason IN ('too_large', 'too_many_files', 'unsupported', 'unsafe_paths')),
    uploaded_by   uuid        NOT NULL REFERENCES users (id),
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- Set when the code is deleted (by a Manager or by retention).
    files_deleted_at timestamptz,
    CHECK ((status = 'rejected') = (reject_reason IS NOT NULL))
);
CREATE INDEX code_uploads_project_id_created_at_idx ON code_uploads (project_id, created_at DESC);
CREATE INDEX code_uploads_live_created_at_idx ON code_uploads (created_at) WHERE files_deleted_at IS NULL;

-- +goose Down
DROP TABLE code_uploads;
