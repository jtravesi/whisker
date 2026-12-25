-- F-008 (0.4). Those of the api run after checking access to the project and
-- that the target and the test user are its own. Whoever changes what a test
-- tries deletes its row under the project lock; the worker finds out because
-- its own updates find nothing.

-- name: GetLoginTest :one
SELECT sqlc.embed(l), u.username AS started_by_username,
       EXISTS (SELECT 1 FROM login_test_pictures p WHERE p.test_user_id = l.test_user_id)::bool AS has_picture,
       (SELECT count(*) FROM login_tests o
        WHERE l.status = 'queued' AND (o.status = 'running' OR (o.status = 'queued' AND (o.created_at, o.id) < (l.created_at, l.id)))) AS ahead
FROM login_tests l
JOIN users u ON u.id = l.started_by
WHERE l.test_user_id = @test_user_id;

-- name: GetLoginTestPicture :one
SELECT png FROM login_test_pictures WHERE test_user_id = @test_user_id;

-- name: CreateLoginTest :exec
INSERT INTO login_tests (test_user_id, id, started_by, created_at, steps)
VALUES (@test_user_id, @id, @started_by, sqlc.arg(now)::timestamptz, @steps);

-- The tests of a target, or only that of one test user, until the end of the
-- transaction.
-- name: LockLoginTests :many
SELECT l.id, l.status, t.id AS test_user_id, t.name AS test_user_name, t.method, g.name AS target_name
FROM login_tests l
JOIN target_test_users t ON t.id = l.test_user_id
JOIN targets g ON g.id = t.target_id
WHERE t.target_id = @target_id AND (sqlc.narg(test_user_id)::uuid IS NULL OR t.id = sqlc.narg(test_user_id)::uuid)
ORDER BY l.id
FOR UPDATE OF l;

-- Those whose worker says nothing: it stopped in the middle.
-- name: LostLoginTests :many
SELECT sqlc.embed(l), t.name AS test_user_name, t.method, g.id AS target_id, g.name AS target_name, p.id AS project_id, p.name AS project_name
FROM login_tests l
JOIN target_test_users t ON t.id = l.test_user_id
JOIN targets g ON g.id = t.target_id
JOIN projects p ON p.id = g.project_id
WHERE l.status = 'running' AND l.seen_at < sqlc.arg(seen_before)::timestamptz
FOR UPDATE OF l SKIP LOCKED;

-- The next one, if none is running.
-- name: FindLoginTest :one
SELECT sqlc.embed(l), t.name AS test_user_name, t.method, g.id AS target_id, g.name AS target_name, p.id AS project_id, p.name AS project_name
FROM login_tests l
JOIN target_test_users t ON t.id = l.test_user_id
JOIN targets g ON g.id = t.target_id
JOIN projects p ON p.id = g.project_id
WHERE l.status = 'queued' AND NOT EXISTS (SELECT 1 FROM login_tests r WHERE r.status = 'running')
ORDER BY l.created_at, l.id
LIMIT 1
FOR UPDATE OF l SKIP LOCKED;

-- name: StartLoginTest :exec
UPDATE login_tests SET status = 'running', started_at = sqlc.arg(now)::timestamptz, seen_at = sqlc.arg(now)::timestamptz
WHERE id = @id;

-- name: DeleteLoginTest :exec
DELETE FROM login_tests WHERE id = @id;

-- name: KeepLoginTest :execrows
UPDATE login_tests SET seen_at = sqlc.arg(now)::timestamptz, steps = @steps
WHERE id = @id AND status = 'running';

-- name: FinishLoginTest :execrows
UPDATE login_tests
SET status = @status, finished_at = sqlc.arg(now)::timestamptz, seen_at = NULL, steps = @steps, result = @result
WHERE id = @id AND status = 'running';

-- name: PutLoginTestPicture :exec
INSERT INTO login_test_pictures (test_user_id, png) VALUES (@test_user_id, @png);

-- How the last login test of a test user ended, if it did.
-- name: GetLoginTestResult :one
SELECT result FROM login_tests WHERE test_user_id = @test_user_id AND result IS NOT NULL;

-- It never goes back: a code of before would be used again.
-- name: SetLastCode :exec
UPDATE target_test_users SET last_code = GREATEST(last_code, @last_code) WHERE id = @id;

-- The approved private addresses of a target for signing in. One that was
-- approved only to sign in is not for a host that is tested.
-- name: ListAddressesToSignIn :many
SELECT a.host, a.port, a.address
FROM target_addresses a
JOIN target_hosts h ON h.target_id = a.target_id AND h.host = a.host AND h.port = a.port
WHERE a.target_id = @target_id AND a.status = 'approved' AND (h.sign_in OR NOT a.sign_in_only)
ORDER BY a.host, a.port, a.address;
