-- F-012: what people decide about a vulnerability. The caller has checked
-- the user's role in the project.

-- name: LockVulnerabilityStatus :one
SELECT status FROM vulnerabilities WHERE project_id = @project_id AND id = @id FOR UPDATE;

-- name: SetVulnerabilityStatus :exec
UPDATE vulnerabilities SET status = @status, updated_at = sqlc.arg(now)::timestamptz
WHERE project_id = @project_id AND id = @id;

-- A status change has both statuses, a comment alone has neither.
-- name: InsertUserVulnerabilityEvent :exec
INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, from_status, to_status, comment, created_at)
VALUES (@vulnerability_id, @kind, sqlc.arg(user_id)::uuid, sqlc.narg(from_status), sqlc.narg(to_status), sqlc.narg(comment), sqlc.arg(now)::timestamptz);

-- The newest entries of a vulnerability's history, without the texts that
-- were replaced.
-- name: ListVulnerabilityEvents :many
SELECT e.id, e.kind, e.from_status, e.to_status, e.comment, e.text_field, e.created_at,
    e.cvss_version, e.from_vector, e.from_score, e.to_vector, e.to_score, e.justification,
    e.user_id, u.username, u.display_name, e.scan_id, s.number AS scan_number
FROM vulnerability_events e
LEFT JOIN users u ON u.id = e.user_id
LEFT JOIN scans s ON s.id = e.scan_id
WHERE e.vulnerability_id = @vulnerability_id
ORDER BY e.seq DESC
LIMIT sqlc.arg(lim)::int;

-- name: CountVulnerabilityEvents :one
SELECT count(*) FROM vulnerability_events WHERE vulnerability_id = @vulnerability_id;

-- The latest comment written since the vulnerability has its status.
-- name: GetStatusComment :one
SELECT e.comment, e.created_at, u.id AS user_id, u.username, u.display_name
FROM vulnerability_events e
JOIN users u ON u.id = e.user_id
WHERE e.vulnerability_id = @vulnerability_id AND e.comment IS NOT NULL
  AND e.seq >= COALESCE((SELECT max(c.seq) FROM vulnerability_events c
                         WHERE c.vulnerability_id = @vulnerability_id AND c.kind = 'status'), 0)
ORDER BY e.seq DESC
LIMIT 1;

-- The texts for the reports.

-- name: LockVulnerabilityTexts :one
SELECT texts_version FROM vulnerabilities WHERE project_id = @project_id AND id = @id FOR UPDATE;

-- name: BumpTextsVersion :exec
UPDATE vulnerabilities SET texts_version = texts_version + 1, updated_at = sqlc.arg(now)::timestamptz
WHERE project_id = @project_id AND id = @id;

-- name: ListVulnerabilityTexts :many
SELECT t.field, t.body, t.updated_at, u.id AS user_id, u.username, u.display_name
FROM vulnerability_texts t
JOIN users u ON u.id = t.user_id
WHERE t.vulnerability_id = @vulnerability_id;

-- name: UpsertVulnerabilityText :exec
INSERT INTO vulnerability_texts (vulnerability_id, field, body, user_id, updated_at)
VALUES (@vulnerability_id, @field, @body, @user_id, sqlc.arg(now)::timestamptz)
ON CONFLICT (vulnerability_id, field) DO UPDATE SET
    body = EXCLUDED.body, user_id = EXCLUDED.user_id, updated_at = EXCLUDED.updated_at;

-- name: DeleteVulnerabilityText :exec
DELETE FROM vulnerability_texts WHERE vulnerability_id = @vulnerability_id AND field = @field;

-- name: InsertTextEvent :exec
INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, text_field, text_replaced, created_at)
VALUES (@vulnerability_id, @kind, sqlc.arg(user_id)::uuid, sqlc.arg(text_field)::text, sqlc.arg(text_replaced)::text, sqlc.arg(now)::timestamptz);

-- The adjusted CVSS vectors (F-013).

-- Each with the original scores of the finding it replaces: the one with the
-- highest score in that version.
-- name: ListVulnerabilityScores :many
SELECT s.vulnerability_id, s.version, s.vector, s.score, s.updated_at, u.id AS user_id, u.username, u.display_name,
    f.cvss31_vector, f.cvss31_score, f.cvss31_estimated, f.cvss40_vector, f.cvss40_score, f.cvss40_estimated
FROM vulnerability_scores s
JOIN users u ON u.id = s.user_id
JOIN vulnerabilities v ON v.id = s.vulnerability_id
JOIN findings f ON f.id = CASE WHEN s.version = '3.1' THEN v.cvss31_finding_id ELSE v.cvss40_finding_id END
WHERE s.vulnerability_id = ANY(@ids::uuid[]);

-- name: UpsertVulnerabilityScore :exec
INSERT INTO vulnerability_scores (vulnerability_id, version, vector, score, user_id, updated_at)
VALUES (@vulnerability_id, @version, @vector, @score, @user_id, sqlc.arg(now)::timestamptz)
ON CONFLICT (vulnerability_id, version) DO UPDATE SET
    vector = EXCLUDED.vector, score = EXCLUDED.score, user_id = EXCLUDED.user_id, updated_at = EXCLUDED.updated_at;

-- name: DeleteVulnerabilityScore :exec
DELETE FROM vulnerability_scores WHERE vulnerability_id = @vulnerability_id AND version = @version;

-- name: TouchVulnerability :exec
UPDATE vulnerabilities SET updated_at = sqlc.arg(now)::timestamptz WHERE project_id = @project_id AND id = @id;

-- name: InsertScoreEvent :exec
INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, cvss_version, from_vector, from_score, to_vector, to_score, justification, created_at)
VALUES (@vulnerability_id, @kind, sqlc.arg(user_id)::uuid, sqlc.arg(cvss_version)::text, sqlc.arg(from_vector)::text, sqlc.arg(from_score)::numeric,
    sqlc.arg(to_vector)::text, sqlc.arg(to_score)::numeric, sqlc.narg(justification), sqlc.arg(now)::timestamptz);
