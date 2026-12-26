-- F-008 (0.4). The caller has checked access to the project and that the
-- target is one of its own.

-- One test user, or all of the target's when id is null. A cancelled scan uses
-- it until its worker stops the job, or says nothing for a while.
-- name: ListTestUsers :many
SELECT sqlc.embed(t), u.username AS created_by_username,
       g.id AS scan_id, g.number AS scan_number, g.status AS scan_status,
       l.status AS login_test_status, s.username AS login_test_by, l.created_at AS login_test_asked_at, l.finished_at AS login_test_ended_at
FROM target_test_users t
JOIN users u ON u.id = t.created_by
LEFT JOIN login_tests l ON l.test_user_id = t.id
LEFT JOIN users s ON s.id = l.started_by
LEFT JOIN scans g ON g.id = (
    SELECT x.id FROM scans x
    WHERE x.test_user_id = t.id AND (x.status IN ('queued', 'running') OR EXISTS (
        SELECT 1 FROM scan_jobs j WHERE j.scan_id = x.id AND j.status = 'cancelled' AND j.seen_at >= sqlc.arg(unseen_since)::timestamptz
    ))
    ORDER BY x.number LIMIT 1
)
WHERE t.target_id = @target_id
  AND (sqlc.narg(id)::uuid IS NULL OR t.id = sqlc.narg(id)::uuid)
ORDER BY t.slot;

-- name: ListTestUserCredentials :many
SELECT sqlc.embed(c), u.username AS set_by_username
FROM target_test_user_credentials c
JOIN users u ON u.id = c.set_by
WHERE c.test_user_id = ANY(@test_user_ids::uuid[])
ORDER BY c.test_user_id, c.kind;

-- In the first free slot.
-- name: CreateTestUser :exec
INSERT INTO target_test_users (id, target_id, slot, name, method, settings, created_by, created_at, updated_at)
SELECT @id, @target_id, CASE WHEN EXISTS (SELECT 1 FROM target_test_users o WHERE o.target_id = @target_id AND o.slot = 1) THEN 2 ELSE 1 END,
       @name, @method, @settings, @created_by, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz;

-- The number of a one-time code depends on its period: with another one, those
-- of before say nothing.
-- name: UpdateTestUser :exec
UPDATE target_test_users
SET last_code = CASE WHEN settings->'totp'->'period' IS NOT DISTINCT FROM sqlc.arg(settings)::jsonb->'totp'->'period' THEN last_code ELSE 0 END,
    name = @name, method = @method, settings = sqlc.arg(settings)::jsonb, version = version + 1, updated_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- name: DeleteTestUser :exec
DELETE FROM target_test_users WHERE id = @id;

-- name: PutTestUserCredential :exec
INSERT INTO target_test_user_credentials (test_user_id, kind, value, set_by, set_at)
VALUES (@test_user_id, @kind, @value, @set_by, sqlc.arg(now)::timestamptz)
ON CONFLICT (test_user_id, kind) DO UPDATE SET value = excluded.value, set_by = excluded.set_by, set_at = excluded.set_at;

-- name: DeleteOtherTestUserCredentials :exec
DELETE FROM target_test_user_credentials
WHERE test_user_id = @test_user_id AND NOT kind = ANY(@keep::text[]);
