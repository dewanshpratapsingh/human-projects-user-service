-- Audit log, e-mail outbox, idempotency records and expiry clean-up.

-- ---------------------------------------------------------------- audit

-- name: InsertAuditLog :exec
-- Always called inside the transaction of the change it records.
INSERT INTO audit_logs (id, actor_id, action, target_type, target_id,
                        before_state, after_state, metadata,
                        ip_address, user_agent, request_id)
VALUES (@id, sqlc.narg('actor_id'), @action, sqlc.narg('target_type'), sqlc.narg('target_id'),
        sqlc.narg('before_state'), sqlc.narg('after_state'), sqlc.narg('metadata'),
        sqlc.narg('ip_address'), sqlc.narg('user_agent'), sqlc.narg('request_id'));

-- name: ListAuditLogs :many
-- Newest first, keyset on (created_at, id). from inclusive, to exclusive.
SELECT * FROM audit_logs
WHERE (sqlc.narg('actor_id')::uuid    IS NULL OR actor_id    = sqlc.narg('actor_id')::uuid)
  AND (sqlc.narg('target_type')::text IS NULL OR target_type = sqlc.narg('target_type')::text)
  AND (sqlc.narg('target_id')::uuid   IS NULL OR target_id   = sqlc.narg('target_id')::uuid)
  AND (sqlc.narg('action')::text      IS NULL OR action      = sqlc.narg('action')::text)
  AND (sqlc.narg('from_time')::timestamptz IS NULL OR created_at >= sqlc.narg('from_time')::timestamptz)
  AND (sqlc.narg('to_time')::timestamptz   IS NULL OR created_at <  sqlc.narg('to_time')::timestamptz)
  AND (sqlc.narg('cursor_created_at')::timestamptz IS NULL
       OR (created_at, id) < (sqlc.narg('cursor_created_at')::timestamptz, sqlc.narg('cursor_id')::uuid))
ORDER BY created_at DESC, id DESC
LIMIT @page_size;

-- ---------------------------------------------------------------- outbox

-- name: EnqueueEmail :execrows
-- 0 rows = an e-mail with this dedup_key already exists (retried request).
INSERT INTO outbox_emails (id, event_type, dedup_key, recipient, encrypted_payload, encryption_key_version)
VALUES (@id, @event_type, @dedup_key, @recipient, @encrypted_payload, @encryption_key_version)
ON CONFLICT (dedup_key) DO NOTHING;

-- name: ClaimEmails :many
-- Claims due pending rows and processing rows whose lease expired (worker
-- crash). SKIP LOCKED lets several workers run side by side.
UPDATE outbox_emails o
SET status    = 'processing',
    locked_at = now(),
    attempts  = o.attempts + 1
WHERE o.id IN (
    SELECT id FROM outbox_emails
    WHERE (status = 'pending' AND available_at <= now())
       OR (status = 'processing' AND locked_at < now() - make_interval(secs => @lease_seconds::double precision))
    ORDER BY available_at
    LIMIT @batch_size
    FOR UPDATE SKIP LOCKED
)
RETURNING o.*;

-- name: MarkEmailSent :execrows
-- attempts guards against a worker whose lease expired and was re-claimed.
UPDATE outbox_emails
SET status = 'sent', sent_at = now(), locked_at = NULL, last_error = NULL
WHERE id = @id AND status = 'processing' AND attempts = @attempts;

-- name: RescheduleEmail :execrows
UPDATE outbox_emails
SET status = 'pending', locked_at = NULL, available_at = @available_at, last_error = @last_error::text
WHERE id = @id AND status = 'processing' AND attempts = @attempts;

-- name: MarkEmailDead :execrows
UPDATE outbox_emails
SET status = 'dead', locked_at = NULL, last_error = @last_error::text
WHERE id = @id AND status = 'processing' AND attempts = @attempts;

-- ---------------------------------------------------------------- idempotency

-- name: BeginIdempotentRequest :one
-- Returns the new row, or no rows when the key already exists; then call
-- GetIdempotencyRecord and compare request_hash.
INSERT INTO idempotency_records (id, scope_key, idempotency_key, request_hash, expires_at)
VALUES (@id, @scope_key, @idempotency_key, @request_hash, @expires_at)
ON CONFLICT (scope_key, idempotency_key) DO NOTHING
RETURNING *;

-- name: GetIdempotencyRecord :one
SELECT * FROM idempotency_records
WHERE scope_key = @scope_key AND idempotency_key = @idempotency_key AND expires_at > now();

-- name: CompleteIdempotentRequest :execrows
UPDATE idempotency_records
SET response_status = @response_status::integer, response_body = sqlc.narg('response_body')
WHERE id = @id AND response_status IS NULL;

-- name: AbandonIdempotentRequest :exec
-- The request failed before producing a response: allow a retry.
DELETE FROM idempotency_records WHERE id = @id AND response_status IS NULL;

-- ---------------------------------------------------------------- clean-up
-- Batched deletes for the scheduled clean-up job; call until 0 rows.

-- name: DeleteExpiredRefreshTokens :execrows
DELETE FROM refresh_tokens t WHERE t.id IN (
    SELECT x.id FROM refresh_tokens x WHERE x.expires_at < @before LIMIT @batch_size);

-- name: DeleteExpiredSessions :execrows
-- Their refresh tokens go with them (ON DELETE CASCADE).
DELETE FROM auth_sessions t WHERE t.id IN (
    SELECT x.id FROM auth_sessions x WHERE x.expires_at < @before LIMIT @batch_size);

-- name: DeleteExpiredEmailVerificationTokens :execrows
DELETE FROM email_verification_tokens t WHERE t.id IN (
    SELECT x.id FROM email_verification_tokens x WHERE x.expires_at < @before LIMIT @batch_size);

-- name: DeleteExpiredPasswordResetTokens :execrows
DELETE FROM password_reset_tokens t WHERE t.id IN (
    SELECT x.id FROM password_reset_tokens x WHERE x.expires_at < @before LIMIT @batch_size);

-- name: DeleteExpiredIdempotencyRecords :execrows
DELETE FROM idempotency_records t WHERE t.id IN (
    SELECT x.id FROM idempotency_records x WHERE x.expires_at < @before LIMIT @batch_size);

-- name: DeleteSentEmails :execrows
DELETE FROM outbox_emails t WHERE t.id IN (
    SELECT x.id FROM outbox_emails x WHERE x.status = 'sent' AND x.sent_at < @before LIMIT @batch_size);

-- name: DeleteExpiredIdempotencyKey :exec
-- Frees one expired key so it can be reused before the clean-up job runs.
DELETE FROM idempotency_records
WHERE scope_key = @scope_key AND idempotency_key = @idempotency_key AND expires_at <= now();

-- name: CountOutboxByStatus :many
-- Queue depth for metrics (sent rows are counted too until clean-up).
SELECT status, count(*)::bigint AS n FROM outbox_emails GROUP BY status;
