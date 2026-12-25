-- F-007: when the start URL of a target only answered with errors.

-- +goose Up
ALTER TABLE scan_jobs ADD COLUMN start_error int CHECK (start_error BETWEEN 400 AND 999);

-- +goose Down
ALTER TABLE scan_jobs DROP COLUMN start_error;
