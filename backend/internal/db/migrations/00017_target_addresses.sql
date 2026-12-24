-- F-002 (0.3), SEC-02: what the hosts of a target resolve to, and the
-- private addresses that admins approve.

-- +goose Up
-- The last check of the host, when its target was saved. Hosts saved before
-- this migration were never checked: no scan may use them.
ALTER TABLE target_hosts
    ADD COLUMN checked_at timestamptz,
    ADD COLUMN resolved   bool NOT NULL DEFAULT false,
    ADD CONSTRAINT target_hosts_resolved CHECK (checked_at IS NOT NULL OR NOT resolved);

-- One row for each private address of a host. An approval is for that host,
-- port and address, in that target.
CREATE TABLE target_addresses (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id    uuid        NOT NULL,
    host         text        NOT NULL,
    port         int         NOT NULL,
    address      inet        NOT NULL,
    -- Whether the last check found it.
    current      bool        NOT NULL DEFAULT true,
    status       text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'refused', 'revoked')),
    requested_by uuid        NOT NULL REFERENCES users (id),
    requested_at timestamptz NOT NULL,
    decided_by   uuid        REFERENCES users (id),
    decided_at   timestamptz,
    -- Why it was refused, for the people of the project.
    reason       text        NOT NULL DEFAULT '' CHECK (char_length(reason) <= 200),
    UNIQUE (target_id, host, port, address),
    FOREIGN KEY (target_id, host, port) REFERENCES target_hosts (target_id, host, port) ON DELETE CASCADE,
    CHECK (num_nonnulls(decided_by, decided_at) = CASE WHEN status = 'pending' THEN 0 ELSE 2 END),
    CHECK (reason = '' OR status = 'refused')
);
CREATE INDEX target_addresses_status_idx ON target_addresses (status);

-- +goose Down
DROP TABLE target_addresses;
ALTER TABLE target_hosts DROP COLUMN checked_at, DROP COLUMN resolved;
