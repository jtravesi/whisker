-- F-004: the lines of code around a finding.

-- +goose Up
ALTER TABLE findings
    -- Apart from snippet, which identifies the vulnerability (F-011). Null in
    -- findings of earlier versions and when they could not be read.
    ADD COLUMN context_before text[] CHECK (cardinality(context_before) <= 10),
    ADD COLUMN context_after  text[] CHECK (cardinality(context_after) <= 10),
    -- The numbers of the lines that were emptied because the scan found a
    -- secret in them (SEC-42).
    ADD COLUMN context_hidden int[] CHECK (cardinality(context_hidden) BETWEEN 1 AND 20),
    ADD CONSTRAINT findings_context CHECK (
        num_nulls(context_before, context_after) IN (0, 2)
        AND (context_before IS NOT NULL OR context_hidden IS NULL)
        AND (context_before IS NULL OR category = 'sast'));

-- +goose Down
ALTER TABLE findings
    DROP CONSTRAINT findings_context,
    DROP COLUMN context_hidden,
    DROP COLUMN context_after,
    DROP COLUMN context_before;
