-- F-008 (0.4): how a scan that signs in goes, and how it can fail.

-- +goose Up
ALTER TABLE scan_jobs
    -- How the session goes, or was the last time that it was known
    -- (engine.Session), and why it could not sign in (engine.Result).
    ADD COLUMN session jsonb,
    ADD COLUMN sign_in jsonb,
    DROP CONSTRAINT scan_jobs_phase_check,
    ADD CONSTRAINT scan_jobs_phase_check CHECK (phase IN ('signing_in', 'crawling', 'passive', 'active')),
    DROP CONSTRAINT scan_jobs_fail_reason_check,
    ADD CONSTRAINT scan_jobs_fail_reason_check CHECK (fail_reason IN (
        'timeout', 'out_of_memory', 'tool_error', 'output_too_large',
        'target_unreachable', 'invalid_certificate', 'address_not_allowed',
        'sign_in_failed', 'session_lost')),
    DROP CONSTRAINT scan_jobs_partial,
    ADD CONSTRAINT scan_jobs_partial CHECK (NOT partial OR (status = 'failed' AND fail_reason IN ('timeout', 'session_lost'))),
    ADD CONSTRAINT scan_jobs_sign_in CHECK (sign_in IS NULL OR fail_reason IS NOT DISTINCT FROM 'sign_in_failed');

-- Its request was sent while the session was lost.
ALTER TABLE finding_evidence ADD COLUMN session_lost bool NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE finding_evidence DROP COLUMN session_lost;
ALTER TABLE scan_jobs
    DROP CONSTRAINT scan_jobs_sign_in,
    DROP CONSTRAINT scan_jobs_partial,
    DROP CONSTRAINT scan_jobs_fail_reason_check,
    DROP CONSTRAINT scan_jobs_phase_check,
    DROP COLUMN sign_in,
    DROP COLUMN session;
-- The nearest that the earlier version has.
UPDATE scan_jobs SET phase = NULL WHERE phase = 'signing_in';
UPDATE scan_jobs SET fail_reason = 'tool_error' WHERE fail_reason = 'sign_in_failed';
UPDATE scan_jobs SET fail_reason = 'timeout' WHERE fail_reason = 'session_lost';
ALTER TABLE scan_jobs
    ADD CONSTRAINT scan_jobs_phase_check CHECK (phase IN ('crawling', 'passive', 'active')),
    ADD CONSTRAINT scan_jobs_fail_reason_check CHECK (fail_reason IN (
        'timeout', 'out_of_memory', 'tool_error', 'output_too_large',
        'target_unreachable', 'invalid_certificate', 'address_not_allowed')),
    ADD CONSTRAINT scan_jobs_partial CHECK (NOT partial OR (status = 'failed' AND fail_reason = 'timeout'));
