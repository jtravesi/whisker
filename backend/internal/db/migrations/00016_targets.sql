-- F-002 (0.3): targets of dynamic scans, their scope and who authorised it.

-- +goose Up
CREATE TABLE targets (
    id                          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id                  uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                        text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    start_url                   text        NOT NULL CHECK (octet_length(start_url) <= 2048),
    -- For all the hosts. Without allowed paths, every path is allowed.
    allowed_paths               text[]      NOT NULL CHECK (cardinality(allowed_paths) <= 50),
    excluded_paths              text[]      NOT NULL CHECK (cardinality(excluded_paths) <= 50),
    max_requests_per_second     int         NOT NULL CHECK (max_requests_per_second BETWEEN 1 AND 50),
    accept_invalid_certificates bool        NOT NULL,
    -- Grows with every edit: a change says which one the person saw.
    version                     int         NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by                  uuid        NOT NULL REFERENCES users (id),
    created_at                  timestamptz NOT NULL,
    updated_at                  timestamptz NOT NULL
);
CREATE UNIQUE INDEX targets_project_id_name_key ON targets (project_id, lower(name));

CREATE TABLE target_hosts (
    target_id uuid NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    -- Lower case name or canonical address (internal/scope).
    host      text NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253),
    port      int  NOT NULL CHECK (port BETWEEN 1 AND 65535),
    position  int  NOT NULL,
    PRIMARY KEY (target_id, host, port)
);

-- What was authorised never changes: recording it again adds a row, and the
-- newest one counts. Only its end is added, when the scope is widened.
CREATE TABLE target_authorisations (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id   uuid        NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    -- Sequential within the target, from 1.
    number      int         NOT NULL CHECK (number > 0),
    scope       jsonb       NOT NULL,
    reference   text        NOT NULL CHECK (char_length(reference) <= 200),
    recorded_by uuid        NOT NULL REFERENCES users (id),
    recorded_at timestamptz NOT NULL,
    ended_by    uuid        REFERENCES users (id),
    ended_at    timestamptz,
    -- What widened the scope.
    widened     jsonb,
    UNIQUE (target_id, number),
    CHECK (num_nonnulls(ended_by, ended_at, widened) IN (0, 3))
);

-- +goose Down
DROP TABLE target_authorisations;
DROP TABLE target_hosts;
DROP TABLE targets;
