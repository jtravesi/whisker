-- F-001: TOTP MFA. Secrets are encrypted by the application (SEC-40).

-- +goose Up
ALTER TABLE users
    ADD COLUMN mfa_secret         bytea,
    ADD COLUMN mfa_last_step      bigint,
    ADD COLUMN mfa_pending_secret bytea,
    ADD COLUMN mfa_pending_at     timestamptz,
    ADD CONSTRAINT users_mfa_secret_when_enabled CHECK (NOT mfa_enabled OR mfa_secret IS NOT NULL);

-- +goose Down
ALTER TABLE users
    DROP CONSTRAINT users_mfa_secret_when_enabled,
    DROP COLUMN mfa_pending_at,
    DROP COLUMN mfa_pending_secret,
    DROP COLUMN mfa_last_step,
    DROP COLUMN mfa_secret;
