-- F-002: projects and per-project roles.

-- +goose Up
CREATE TABLE projects (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Lowercase only, so the unique index is case-insensitive (F-002).
    name            text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9-]{3,64}$'),
    description     text        NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
    report_language text        NOT NULL DEFAULT 'en' CHECK (report_language IN ('en', 'es')),
    cvss_version    text        NOT NULL DEFAULT '4.0' CHECK (cvss_version IN ('4.0', '3.1')),
    created_by      uuid        NOT NULL REFERENCES users (id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    archived_at     timestamptz
);

CREATE TABLE project_members (
    project_id uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    uuid        NOT NULL REFERENCES users (id),
    role       text        NOT NULL CHECK (role IN ('manager', 'analyst', 'viewer')),
    added_at   timestamptz NOT NULL DEFAULT now(),
    added_by   uuid        REFERENCES users (id),
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX project_members_user_id_idx ON project_members (user_id);

-- No foreign key: entries about a deleted project must stay (F-002).
ALTER TABLE audit_log ADD COLUMN project_id uuid;
CREATE INDEX audit_log_project_id_idx ON audit_log (project_id) WHERE project_id IS NOT NULL;

-- +goose Down
DROP INDEX audit_log_project_id_idx;
ALTER TABLE audit_log DROP COLUMN project_id;
DROP TABLE project_members;
DROP TABLE projects;
