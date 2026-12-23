-- F-013: the CVSS vectors people adjust, over the original ones.

-- +goose Up
-- One row per adjusted version. The original stays in the findings, and
-- applies again when the row is deleted.
CREATE TABLE vulnerability_scores (
    vulnerability_id uuid         NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    version          text         NOT NULL CHECK (version IN ('3.1', '4.0')),
    vector           text         NOT NULL CHECK (char_length(vector) <= 300),
    score            numeric(3,1) NOT NULL CHECK (score BETWEEN 0 AND 10),
    user_id          uuid         NOT NULL REFERENCES users (id),
    updated_at       timestamptz  NOT NULL,
    PRIMARY KEY (vulnerability_id, version),
    CONSTRAINT vulnerability_scores_vector_version CHECK (starts_with(vector, 'CVSS:' || version || '/'))
);

ALTER TABLE vulnerability_events
    ADD COLUMN cvss_version  text CHECK (cvss_version IN ('3.1', '4.0')),
    ADD COLUMN from_vector   text CHECK (char_length(from_vector) <= 300),
    ADD COLUMN from_score    numeric(3,1),
    ADD COLUMN to_vector     text CHECK (char_length(to_vector) <= 300),
    ADD COLUMN to_score      numeric(3,1),
    -- Why a score was adjusted. Not a comment, which reports may include.
    ADD COLUMN justification text CHECK (char_length(justification) BETWEEN 1 AND 2000),
    DROP CONSTRAINT vulnerability_events_kind_check,
    ADD CONSTRAINT vulnerability_events_kind_check
        CHECK (kind IN ('status', 'comment', 'edited', 'restored', 'score_adjusted', 'score_restored', 'score_ended')),
    DROP CONSTRAINT vulnerability_events_shape,
    ADD CONSTRAINT vulnerability_events_shape CHECK (
        CASE WHEN kind = 'status' THEN num_nonnulls(from_status, to_status) = 2 AND num_nonnulls(text_field, text_replaced) = 0
             WHEN kind = 'comment' THEN num_nonnulls(from_status, to_status, text_field, text_replaced) = 0 AND comment IS NOT NULL
             WHEN kind IN ('edited', 'restored') THEN num_nonnulls(from_status, to_status, comment) = 0 AND num_nonnulls(text_field, text_replaced, user_id) = 3
             ELSE num_nonnulls(from_status, to_status, comment, text_field, text_replaced) = 0 END),
    -- People adjust and restore scores, and scans end adjustments.
    ADD CONSTRAINT vulnerability_events_score CHECK (
        CASE WHEN kind IN ('score_adjusted', 'score_restored', 'score_ended')
             THEN num_nonnulls(cvss_version, from_vector, from_score, to_vector, to_score) = 5
                  AND (justification IS NOT NULL) = (kind = 'score_adjusted')
                  AND (user_id IS NULL) = (kind = 'score_ended')
             ELSE num_nonnulls(cvss_version, from_vector, from_score, to_vector, to_score, justification) = 0 END);

-- +goose Down
-- Adjustments do not fit the earlier version: they are lost, and the
-- original scores apply.
DELETE FROM vulnerability_events WHERE kind IN ('score_adjusted', 'score_restored', 'score_ended');
ALTER TABLE vulnerability_events
    DROP CONSTRAINT vulnerability_events_score,
    DROP CONSTRAINT vulnerability_events_shape,
    DROP CONSTRAINT vulnerability_events_kind_check,
    DROP COLUMN cvss_version,
    DROP COLUMN from_vector,
    DROP COLUMN from_score,
    DROP COLUMN to_vector,
    DROP COLUMN to_score,
    DROP COLUMN justification,
    ADD CONSTRAINT vulnerability_events_kind_check CHECK (kind IN ('status', 'comment', 'edited', 'restored')),
    ADD CONSTRAINT vulnerability_events_shape CHECK (
        CASE WHEN kind = 'status' THEN num_nonnulls(from_status, to_status) = 2 AND num_nonnulls(text_field, text_replaced) = 0
             WHEN kind = 'comment' THEN num_nonnulls(from_status, to_status, text_field, text_replaced) = 0 AND comment IS NOT NULL
             ELSE num_nonnulls(from_status, to_status, comment) = 0 AND num_nonnulls(text_field, text_replaced, user_id) = 3 END);
DROP TABLE vulnerability_scores;
