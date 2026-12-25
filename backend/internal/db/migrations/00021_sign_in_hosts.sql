-- F-008 (0.4): hosts of a target that scans use only to sign in, such as a
-- company's single sign-on. A host is in one of the two lists, never in both.

-- +goose Up
ALTER TABLE target_hosts ADD COLUMN sign_in bool NOT NULL DEFAULT false;
-- What the admin approved the address for. A scan launched while the host was
-- an allowed one must not attack an address approved later only to sign in.
ALTER TABLE target_addresses ADD COLUMN sign_in_only bool NOT NULL DEFAULT false;

-- +goose Down
-- Without the column they would be hosts that scans may attack.
DELETE FROM target_hosts WHERE sign_in;
ALTER TABLE target_addresses DROP COLUMN sign_in_only;
ALTER TABLE target_hosts DROP COLUMN sign_in;
