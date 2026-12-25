-- F-008 (0.4): login tests, which sign in once as a test user.

-- +goose Up
-- The last one of each test user. Changing what it tried deletes it.
CREATE TABLE login_tests (
    test_user_id uuid        PRIMARY KEY REFERENCES target_test_users (id) ON DELETE CASCADE,
    id           uuid        NOT NULL UNIQUE,
    status       text        NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'passed', 'not_confirmed', 'failed')),
    started_by   uuid        NOT NULL REFERENCES users (id),
    created_at   timestamptz NOT NULL,
    started_at   timestamptz,
    finished_at  timestamptz,
    -- When its worker last said that it goes on.
    seen_at      timestamptz,
    -- The steps of its method and how each one goes.
    steps        jsonb       NOT NULL,
    -- How it ended, without any credential.
    result       jsonb,
    CHECK ((status = 'queued') = (started_at IS NULL)),
    CHECK ((status = 'running') = (seen_at IS NOT NULL)),
    CHECK ((status IN ('queued', 'running')) = (finished_at IS NULL)),
    CHECK ((finished_at IS NULL) = (result IS NULL))
);
-- One runs at a time in the instance.
CREATE UNIQUE INDEX login_tests_running_key ON login_tests ((true)) WHERE status = 'running';
CREATE INDEX login_tests_queued_idx ON login_tests (created_at) WHERE status = 'queued';

-- The last page of a test that did not pass, made again by the worker.
CREATE TABLE login_test_pictures (
    test_user_id uuid  PRIMARY KEY REFERENCES login_tests (test_user_id) ON DELETE CASCADE,
    png          bytea NOT NULL CHECK (octet_length(png) <= 8388608)
);

-- The number of the last one-time code used, which is never used again. It
-- outlives the login tests.
ALTER TABLE target_test_users ADD COLUMN last_code bigint NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE target_test_users DROP COLUMN last_code;
DROP TABLE login_test_pictures;
DROP TABLE login_tests;
