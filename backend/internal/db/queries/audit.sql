-- name: InsertAuditEvent :exec
INSERT INTO audit_log (at, actor_user_id, action, target_user_id, outcome, reason, request_id, client_ip, details)
VALUES (@at, @actor_user_id, @action, @target_user_id, @outcome, @reason, @request_id, @client_ip, @details);

-- name: ListAuditEventsForTarget :many
SELECT * FROM audit_log WHERE target_user_id = @target_user_id ORDER BY id;

-- name: ListAuditEvents :many
SELECT * FROM audit_log ORDER BY id;
