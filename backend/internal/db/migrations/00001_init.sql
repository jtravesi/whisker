-- Baseline migration. Domain tables are added by later migrations
-- (users, sessions and audit log arrive with F-001).

-- +goose Up
SELECT 1;

-- +goose Down
SELECT 1;
