-- F-012: the statuses users set, and their changes and comments in the
-- history.

-- +goose Up
ALTER TABLE vulnerabilities
    DROP CONSTRAINT vulnerabilities_status_check,
    ADD CONSTRAINT vulnerabilities_status_check
        CHECK (status IN ('open', 'confirmed', 'false-positive', 'accepted-risk', 'fixed'));

ALTER TABLE vulnerability_events
    -- The order of the entries: the vulnerability is locked while one is added.
    ADD COLUMN seq     bigint,
    ADD COLUMN kind    text   NOT NULL DEFAULT 'status' CHECK (kind IN ('status', 'comment')),
    ADD COLUMN user_id uuid   REFERENCES users (id),
    ADD COLUMN comment text   CHECK (char_length(comment) BETWEEN 1 AND 2000),
    ALTER COLUMN scan_id     DROP NOT NULL,
    ALTER COLUMN from_status DROP NOT NULL,
    ALTER COLUMN to_status   DROP NOT NULL,
    -- A person or a scan caused it, and only people comment.
    ADD CONSTRAINT vulnerability_events_cause CHECK (num_nonnulls(user_id, scan_id) = 1),
    ADD CONSTRAINT vulnerability_events_comment_user CHECK (comment IS NULL OR user_id IS NOT NULL),
    ADD CONSTRAINT vulnerability_events_shape CHECK (
        CASE kind WHEN 'status' THEN num_nonnulls(from_status, to_status) = 2
                  ELSE num_nonnulls(from_status, to_status) = 0 AND comment IS NOT NULL END);
ALTER TABLE vulnerability_events ALTER COLUMN kind DROP DEFAULT;

-- Existing entries keep the order of their dates.
UPDATE vulnerability_events e SET seq = o.seq
FROM (SELECT id, row_number() OVER (ORDER BY created_at, id) AS seq FROM vulnerability_events) o
WHERE o.id = e.id;
ALTER TABLE vulnerability_events
    ALTER COLUMN seq SET NOT NULL,
    ALTER COLUMN seq ADD GENERATED ALWAYS AS IDENTITY;
SELECT setval(pg_get_serial_sequence('vulnerability_events', 'seq'), COALESCE(max(seq), 0) + 1, false)
FROM vulnerability_events;
DROP INDEX vulnerability_events_vulnerability_id_idx;
CREATE UNIQUE INDEX vulnerability_events_vulnerability_id_seq_idx ON vulnerability_events (vulnerability_id, seq);
CREATE INDEX vulnerability_events_user_id_idx ON vulnerability_events (user_id) WHERE user_id IS NOT NULL;

-- +goose Down
-- What people decided does not fit the earlier version: it is lost.
DELETE FROM vulnerability_events
WHERE user_id IS NOT NULL OR from_status NOT IN ('open', 'fixed') OR to_status NOT IN ('open', 'fixed');
UPDATE vulnerabilities SET status = 'open' WHERE status NOT IN ('open', 'fixed');
DROP INDEX vulnerability_events_user_id_idx;
DROP INDEX vulnerability_events_vulnerability_id_seq_idx;
ALTER TABLE vulnerability_events
    DROP CONSTRAINT vulnerability_events_shape,
    DROP CONSTRAINT vulnerability_events_comment_user,
    DROP CONSTRAINT vulnerability_events_cause,
    DROP COLUMN comment,
    DROP COLUMN user_id,
    DROP COLUMN kind,
    DROP COLUMN seq,
    ALTER COLUMN scan_id     SET NOT NULL,
    ALTER COLUMN from_status SET NOT NULL,
    ALTER COLUMN to_status   SET NOT NULL;
CREATE INDEX vulnerability_events_vulnerability_id_idx ON vulnerability_events (vulnerability_id, created_at);
ALTER TABLE vulnerabilities
    DROP CONSTRAINT vulnerabilities_status_check,
    ADD CONSTRAINT vulnerabilities_status_check CHECK (status IN ('open', 'fixed'));
