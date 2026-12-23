-- F-012: the texts people write for the reports, over those of the tool.

-- +goose Up
-- One row per edited text. The tool's own stays in its findings, and shows
-- again when the row is deleted.
CREATE TABLE vulnerability_texts (
    vulnerability_id uuid        NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    field            text        NOT NULL CHECK (field IN ('title', 'description', 'impact', 'remediation', 'reproduction')),
    body             text        NOT NULL,
    user_id          uuid        NOT NULL REFERENCES users (id),
    updated_at       timestamptz NOT NULL,
    PRIMARY KEY (vulnerability_id, field),
    CONSTRAINT vulnerability_texts_length CHECK (
        CASE field WHEN 'title' THEN char_length(body) BETWEEN 1 AND 200
                   ELSE char_length(body) <= 10000 END)
);

-- Changes with every edit, so that one based on older texts is refused.
ALTER TABLE vulnerabilities ADD COLUMN texts_version integer NOT NULL DEFAULT 0;

ALTER TABLE vulnerability_events
    ADD COLUMN text_field    text CHECK (text_field IN ('title', 'description', 'impact', 'remediation', 'reproduction')),
    -- What the text was before.
    ADD COLUMN text_replaced text,
    DROP CONSTRAINT vulnerability_events_kind_check,
    ADD CONSTRAINT vulnerability_events_kind_check CHECK (kind IN ('status', 'comment', 'edited', 'restored')),
    DROP CONSTRAINT vulnerability_events_shape,
    ADD CONSTRAINT vulnerability_events_shape CHECK (
        CASE WHEN kind = 'status' THEN num_nonnulls(from_status, to_status) = 2 AND num_nonnulls(text_field, text_replaced) = 0
             WHEN kind = 'comment' THEN num_nonnulls(from_status, to_status, text_field, text_replaced) = 0 AND comment IS NOT NULL
             ELSE num_nonnulls(from_status, to_status, comment) = 0 AND num_nonnulls(text_field, text_replaced, user_id) = 3 END);

-- +goose Down
-- The texts people wrote do not fit the earlier version: they are lost.
DELETE FROM vulnerability_events WHERE kind IN ('edited', 'restored');
ALTER TABLE vulnerability_events
    DROP CONSTRAINT vulnerability_events_shape,
    DROP CONSTRAINT vulnerability_events_kind_check,
    DROP COLUMN text_field,
    DROP COLUMN text_replaced,
    ADD CONSTRAINT vulnerability_events_kind_check CHECK (kind IN ('status', 'comment')),
    ADD CONSTRAINT vulnerability_events_shape CHECK (
        CASE kind WHEN 'status' THEN num_nonnulls(from_status, to_status) = 2
                  ELSE num_nonnulls(from_status, to_status) = 0 AND comment IS NOT NULL END);
ALTER TABLE vulnerabilities DROP COLUMN texts_version;
DROP TABLE vulnerability_texts;
