-- Sessions, refresh tokens and one-time (e-mail) tokens.

-- ---------------------------------------------------------------- sessions

-- name: CreateSession :one
INSERT INTO auth_sessions (id, user_id, client_type, device_name, user_agent, ip_address, expires_at)
VALUES (@id, @user_id, @client_type, sqlc.narg('device_name'), sqlc.narg('user_agent'),
        sqlc.narg('ip_address'), @expires_at)
RETURNING *;

-- name: GetSessionForUpdate :one
SELECT * FROM auth_sessions WHERE id = @id FOR UPDATE;

-- name: ListActiveSessions :many
SELECT * FROM auth_sessions
WHERE user_id = @user_id AND revoked_at IS NULL AND expires_at > now()
ORDER BY created_at DESC;

-- name: TouchSession :exec
UPDATE auth_sessions SET last_used_at = now()
WHERE id = @id AND revoked_at IS NULL;

-- name: RevokeSession :execrows
-- user_id guards ownership; 0 rows means not found or not yours.
UPDATE auth_sessions
SET revoked_at = now(), revoked_reason = @reason::text
WHERE id = @id AND user_id = @user_id AND revoked_at IS NULL;

-- name: RevokeAllSessions :execrows
UPDATE auth_sessions
SET revoked_at = now(), revoked_reason = @reason::text
WHERE user_id = @user_id AND revoked_at IS NULL;

-- ---------------------------------------------------------------- refresh tokens

-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (id, jti, user_id, session_id, family_id, expires_at)
VALUES (@id, @jti, @user_id, @session_id, @family_id, @expires_at)
RETURNING *;

-- name: GetRefreshTokenByJTIForUpdate :one
-- First step of rotation: lock the presented token.
SELECT * FROM refresh_tokens WHERE jti = @jti FOR UPDATE;

-- name: RotateRefreshToken :execrows
-- Marks the old token consumed. 0 rows means it was already revoked
-- (concurrent rotation or reuse) and the caller must treat it as reuse.
UPDATE refresh_tokens
SET revoked_at = now(), replaced_by = @replaced_by
WHERE id = @id AND revoked_at IS NULL;

-- name: RevokeRefreshTokenFamily :execrows
-- Reuse detected: kill every token in the family.
UPDATE refresh_tokens SET revoked_at = now()
WHERE family_id = @family_id AND revoked_at IS NULL;

-- name: RevokeSessionRefreshTokens :execrows
UPDATE refresh_tokens SET revoked_at = now()
WHERE session_id = @session_id AND revoked_at IS NULL;

-- name: RevokeUserRefreshTokens :execrows
UPDATE refresh_tokens SET revoked_at = now()
WHERE user_id = @user_id AND revoked_at IS NULL;

-- ---------------------------------------------------------------- one-time tokens
-- token_hash is the hex SHA-256 of the value e-mailed to the user.

-- name: CreateEmailVerificationToken :exec
INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at)
VALUES (@id, @user_id, @token_hash, @expires_at);

-- name: GetEmailVerificationTokenForUpdate :one
SELECT * FROM email_verification_tokens WHERE token_hash = @token_hash FOR UPDATE;

-- name: UseEmailVerificationToken :execrows
UPDATE email_verification_tokens SET used_at = now()
WHERE id = @id AND used_at IS NULL AND expires_at > now();

-- name: DeleteUnusedEmailVerificationTokens :exec
-- Issuing a new token invalidates earlier ones.
DELETE FROM email_verification_tokens WHERE user_id = @user_id AND used_at IS NULL;

-- name: CreatePasswordResetToken :exec
INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at)
VALUES (@id, @user_id, @token_hash, @expires_at);

-- name: GetPasswordResetTokenForUpdate :one
SELECT * FROM password_reset_tokens WHERE token_hash = @token_hash FOR UPDATE;

-- name: UsePasswordResetToken :execrows
UPDATE password_reset_tokens SET used_at = now()
WHERE id = @id AND used_at IS NULL AND expires_at > now();

-- name: DeleteUnusedPasswordResetTokens :exec
DELETE FROM password_reset_tokens WHERE user_id = @user_id AND used_at IS NULL;

-- name: RevokeOtherSessions :execrows
-- MFA activation: every session except the one that enrolled.
UPDATE auth_sessions
SET revoked_at = now(), revoked_reason = @reason::text
WHERE user_id = @user_id AND id <> @keep_session_id AND revoked_at IS NULL;

-- name: RevokeOtherSessionsRefreshTokens :execrows
UPDATE refresh_tokens SET revoked_at = now()
WHERE user_id = @user_id AND session_id <> @keep_session_id AND revoked_at IS NULL;

-- name: HasRecentEmailVerificationToken :one
-- Resend cooldown: an unused token issued in the last minute.
SELECT EXISTS (
    SELECT 1 FROM email_verification_tokens
    WHERE user_id = @user_id AND used_at IS NULL AND created_at > now() - interval '60 seconds'
)::boolean;

-- name: HasRecentPasswordResetToken :one
SELECT EXISTS (
    SELECT 1 FROM password_reset_tokens
    WHERE user_id = @user_id AND used_at IS NULL AND created_at > now() - interval '60 seconds'
)::boolean;

-- name: GetPasswordResetTokenByHash :one
-- Read without a lock to validate the new password before consuming.
SELECT * FROM password_reset_tokens WHERE token_hash = @token_hash;
