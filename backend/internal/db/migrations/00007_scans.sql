-- F-004 (F-011 partial): scans and their tool jobs. A scan uses one upload
-- and runs one sandboxed job per tool. Job rows are the worker's queue,
-- claimed like extractions: the claim's start time is a lease and a token.

-- +goose Up
-- Set when a scan is launched on the upload: one upload, one scan (F-003).
-- Launching sets it with a single UPDATE, so it is serialised with the
-- unused-code purge and with rejection on the row lock.
ALTER TABLE code_uploads ADD COLUMN scan_launched_at timestamptz;

CREATE TABLE scans (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id   uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- Sequential within the project, from 1.
    number       int         NOT NULL CHECK (number > 0),
    mode         text        NOT NULL CHECK (mode IN ('sast')),
    upload_id    uuid        NOT NULL UNIQUE REFERENCES code_uploads (id) ON DELETE CASCADE,
    tools        text[]      NOT NULL CHECK (cardinality(tools) > 0),
    status       text        NOT NULL DEFAULT 'queued'
                             CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    fail_reason  text        CHECK (fail_reason IN ('upload_rejected', 'tool_failed')),
    launched_by  uuid        NOT NULL REFERENCES users (id),
    cancelled_by uuid        REFERENCES users (id),
    created_at   timestamptz NOT NULL,
    started_at   timestamptz,
    finished_at  timestamptz,
    UNIQUE (project_id, number),
    CHECK ((status = 'failed') = (fail_reason IS NOT NULL)),
    CHECK ((status IN ('done', 'failed', 'cancelled')) = (finished_at IS NOT NULL)),
    CHECK ((status = 'cancelled') = (cancelled_by IS NOT NULL))
);
CREATE INDEX scans_project_id_number_idx ON scans (project_id, number DESC);

CREATE TABLE scan_jobs (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id     uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    tool        text        NOT NULL CHECK (tool ~ '^[a-z][a-z0-9-]{0,31}$'),
    status      text        NOT NULL DEFAULT 'queued'
                            CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    fail_reason text        CHECK (fail_reason IN ('timeout', 'out_of_memory', 'tool_error', 'output_too_large')),
    created_at  timestamptz NOT NULL,
    -- Not claimed again before this time (back-off after an outage).
    run_after   timestamptz,
    -- When the current claim started: a lease, and the claim's token.
    started_at  timestamptz,
    finished_at timestamptz,
    findings    int         CHECK (findings >= 0),
    UNIQUE (scan_id, tool),
    CHECK ((status = 'failed') = (fail_reason IS NOT NULL)),
    CHECK ((status = 'running') = (started_at IS NOT NULL)),
    CHECK ((status IN ('done', 'failed', 'cancelled')) = (finished_at IS NOT NULL)),
    CHECK (findings IS NULL OR status = 'done')
);
CREATE INDEX scan_jobs_pending_idx ON scan_jobs (created_at) WHERE status IN ('queued', 'running');

-- +goose Down
DROP TABLE scan_jobs;
DROP TABLE scans;
ALTER TABLE code_uploads DROP COLUMN scan_launched_at;
