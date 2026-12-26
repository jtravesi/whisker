-- +goose Up
-- Opengrep runs again to follow values between files (F-004). It is an extra:
-- when that does not end, the job is done and says so.
ALTER TABLE scan_jobs ADD COLUMN flows_incomplete bool NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE scan_jobs DROP COLUMN flows_incomplete;
