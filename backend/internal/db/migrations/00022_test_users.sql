-- F-008 (0.4): test users of a target, that scans sign in as.

-- +goose Up
CREATE TABLE target_test_users (
    id         uuid        PRIMARY KEY,
    target_id  uuid        NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    -- A target has two at most.
    slot       int         NOT NULL CHECK (slot IN (1, 2)),
    name       text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    method     text        NOT NULL CHECK (method IN ('login_page', 'login_request', 'oauth2', 'http_auth', 'token', 'client_certificate', 'recorded_script')),
    -- How it signs in (internal/signin), without any credential.
    settings   jsonb       NOT NULL,
    -- Grows with every edit: a change says which one the person saw.
    version    int         NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by uuid        NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT target_test_users_slot_key UNIQUE (target_id, slot)
);
CREATE UNIQUE INDEX target_test_users_name_key ON target_test_users (target_id, lower(name));

-- One row for each credential, to know who set it and when.
CREATE TABLE target_test_user_credentials (
    test_user_id uuid        NOT NULL REFERENCES target_test_users (id) ON DELETE CASCADE,
    kind         text        NOT NULL CHECK (char_length(kind) BETWEEN 1 AND 200),
    -- Encrypted, and bound to its test user and kind (SEC-40).
    value        bytea       NOT NULL,
    set_by       uuid        NOT NULL REFERENCES users (id),
    set_at       timestamptz NOT NULL,
    PRIMARY KEY (test_user_id, kind)
);

-- +goose Down
DROP TABLE target_test_user_credentials;
DROP TABLE target_test_users;
