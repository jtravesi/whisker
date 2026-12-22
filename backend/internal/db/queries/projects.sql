-- F-002. Every query that reads a project for a caller filters by
-- membership unless the caller is an admin (SEC-30, SEC-31).

-- name: CreateProject :one
INSERT INTO projects (name, description, report_language, cvss_version, created_by, created_at, updated_at)
VALUES (@name, @description, @report_language, @cvss_version, @created_by, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz)
RETURNING *;

-- The project and the caller's role in it, or no row when the project does
-- not exist or the caller may not see it.
-- name: GetProjectAccess :one
SELECT p.id, p.name, p.archived_at, m.role AS member_role
FROM projects p
LEFT JOIN project_members m ON m.project_id = p.id AND m.user_id = @user_id
WHERE p.id = @project_id
  AND (sqlc.arg(is_admin)::bool OR m.user_id IS NOT NULL);

-- Same as GetProjectAccess, locking the project row for the rest of the
-- transaction: changes to one project are serialised.
-- name: GetProjectAccessForUpdate :one
SELECT p.id, p.name, p.archived_at, m.role AS member_role
FROM projects p
LEFT JOIN project_members m ON m.project_id = p.id AND m.user_id = @user_id
WHERE p.id = @project_id
  AND (sqlc.arg(is_admin)::bool OR m.user_id IS NOT NULL)
FOR UPDATE OF p;

-- Projects visible to the caller, sorted by name. status is 'active',
-- 'archived' or 'all'; nullable arguments mean "no filter".
-- name: ListProjects :many
SELECT p.id, p.name, p.description, p.report_language, p.cvss_version,
       p.created_by, creator.username AS created_by_username, p.created_at, p.archived_at,
       m.role AS member_role,
       (SELECT count(*) FROM project_members pm WHERE pm.project_id = p.id) AS member_count
FROM projects p
JOIN users creator ON creator.id = p.created_by
LEFT JOIN project_members m ON m.project_id = p.id AND m.user_id = @user_id
WHERE (sqlc.arg(is_admin)::bool OR m.user_id IS NOT NULL)
  AND (sqlc.arg(status)::text = 'all'
       OR (sqlc.arg(status)::text = 'active' AND p.archived_at IS NULL)
       OR (sqlc.arg(status)::text = 'archived' AND p.archived_at IS NOT NULL))
  AND (sqlc.narg(project_id)::uuid IS NULL OR p.id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(name)::text IS NULL OR p.name = sqlc.narg(name)::text)
ORDER BY p.name;

-- The newest scan of each project, whatever its status (F-002 projects
-- list). The caller passes only projects it already filtered for visibility.
-- name: LatestProjectScans :many
SELECT DISTINCT ON (project_id) project_id, id, number, mode, status, created_at
FROM scans
WHERE project_id = ANY(@project_ids::uuid[])
ORDER BY project_id, number DESC;

-- Findings of each project's newest finished scan by rating, in the
-- project's CVSS version, with the thresholds of findings.Rating. None is not
-- counted. Projects without a finished scan have no row.
-- name: LatestFinishedScanCounts :many
WITH latest AS (
    SELECT DISTINCT ON (s.project_id) s.project_id, s.id, s.number, p.cvss_version
    FROM scans s
    JOIN projects p ON p.id = s.project_id
    WHERE s.project_id = ANY(@project_ids::uuid[])
      AND s.status IN ('done', 'failed', 'cancelled')
    ORDER BY s.project_id, s.number DESC
)
SELECT l.project_id, l.id AS scan_id, l.number AS scan_number,
       count(f.score) FILTER (WHERE f.score >= 9.0) AS critical,
       count(f.score) FILTER (WHERE f.score >= 7.0 AND f.score < 9.0) AS high,
       count(f.score) FILTER (WHERE f.score >= 4.0 AND f.score < 7.0) AS medium,
       count(f.score) FILTER (WHERE f.score > 0 AND f.score < 4.0) AS low
FROM latest l
LEFT JOIN LATERAL (
    SELECT CASE WHEN l.cvss_version = '3.1' THEN fi.cvss31_score ELSE fi.cvss40_score END AS score
    FROM findings fi
    WHERE fi.scan_id = l.id
) f ON true
GROUP BY l.project_id, l.id, l.number;

-- name: UpdateProject :exec
UPDATE projects
SET name = @name, description = @description, report_language = @report_language,
    cvss_version = @cvss_version, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- name: SetProjectArchived :exec
UPDATE projects
SET archived_at = sqlc.narg(archived_at)::timestamptz, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- Members and every row that references the project go with it
-- (ON DELETE CASCADE). The audit log has no foreign key and keeps its rows.
-- name: DeleteProject :execrows
DELETE FROM projects WHERE id = @id;

-- name: AddProjectMember :exec
INSERT INTO project_members (project_id, user_id, role, added_at, added_by)
VALUES (@project_id, @user_id, @role, sqlc.arg(now)::timestamptz, @added_by);

-- Members of one project, sorted by username; user_id narrows to one member.
-- name: ListProjectMembers :many
SELECT m.user_id, u.username, u.display_name, u.disabled_at, m.role, m.added_at
FROM project_members m
JOIN users u ON u.id = m.user_id
WHERE m.project_id = @project_id
  AND (sqlc.narg(user_id)::uuid IS NULL OR m.user_id = sqlc.narg(user_id)::uuid)
ORDER BY u.username;

-- name: GetProjectMemberRole :one
SELECT role FROM project_members WHERE project_id = @project_id AND user_id = @user_id;

-- name: UpdateProjectMemberRole :exec
UPDATE project_members SET role = @role WHERE project_id = @project_id AND user_id = @user_id;

-- name: DeleteProjectMember :exec
DELETE FROM project_members WHERE project_id = @project_id AND user_id = @user_id;

-- Disabled managers count: an admin assigns a new one if all are disabled.
-- name: CountProjectManagers :one
SELECT count(*) FROM project_members WHERE project_id = @project_id AND role = 'manager';

-- Active users who are not members, matching an ILIKE pattern on username
-- or display name. The pattern is escaped by the caller (backslash).
-- name: SearchMemberCandidates :many
SELECT u.id, u.username, u.display_name
FROM users u
WHERE u.disabled_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM project_members m WHERE m.project_id = @project_id AND m.user_id = u.id)
  AND (u.username ILIKE sqlc.arg(pattern)::text ESCAPE '\' OR u.display_name ILIKE sqlc.arg(pattern)::text ESCAPE '\')
ORDER BY u.username
LIMIT sqlc.arg(max_rows);

-- name: CountMemberCandidates :one
SELECT count(*)
FROM users u
WHERE u.disabled_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM project_members m WHERE m.project_id = @project_id AND m.user_id = u.id)
  AND (u.username ILIKE sqlc.arg(pattern)::text ESCAPE '\' OR u.display_name ILIKE sqlc.arg(pattern)::text ESCAPE '\');
