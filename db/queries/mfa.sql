-- MFA factors and recovery codes. Secrets arrive already encrypted.

-- name: CreateMFAFactor :one
INSERT INTO user_mfa_factors (id, user_id, factor_type, encrypted_secret, encryption_key_version)
VALUES (@id, @user_id, @factor_type, @encrypted_secret, @encryption_key_version)
RETURNING *;

-- name: GetLiveMFAFactorForUpdate :one
-- The pending or active factor of a type.
SELECT * FROM user_mfa_factors
WHERE user_id = @user_id AND factor_type = @factor_type AND revoked_at IS NULL
FOR UPDATE;

-- name: ActivateMFAFactor :execrows
UPDATE user_mfa_factors
SET verified_at = now(), last_used_step = @step::bigint
WHERE id = @id AND verified_at IS NULL AND revoked_at IS NULL;

-- name: AcceptTOTPStep :execrows
-- Records an accepted code. Rejects the same or an older time-step, so a
-- code can never be replayed. 0 rows = replay.
UPDATE user_mfa_factors
SET last_used_step = @step::bigint
WHERE id = @id
  AND verified_at IS NOT NULL
  AND revoked_at IS NULL
  AND (last_used_step IS NULL OR last_used_step < @step::bigint);

-- name: RevokeMFAFactor :execrows
UPDATE user_mfa_factors SET revoked_at = now()
WHERE id = @id AND revoked_at IS NULL;

-- name: InsertRecoveryCodes :exec
INSERT INTO mfa_recovery_codes (id, factor_id, code_hash)
SELECT unnest(@ids::uuid[]), @factor_id, unnest(@code_hashes::text[]);

-- name: DeleteRecoveryCodes :exec
-- Rotation replaces the whole set.
DELETE FROM mfa_recovery_codes WHERE factor_id = @factor_id;

-- name: UseRecoveryCode :execrows
-- 0 rows = unknown or already used.
UPDATE mfa_recovery_codes SET used_at = now()
WHERE factor_id = @factor_id AND code_hash = @code_hash AND used_at IS NULL;

-- name: CountUnusedRecoveryCodes :one
SELECT count(*) FROM mfa_recovery_codes
WHERE factor_id = @factor_id AND used_at IS NULL;

-- name: ListUsersWithActiveMFA :many
-- Batch form of UserHasActiveMFA for list pages.
SELECT DISTINCT user_id FROM user_mfa_factors
WHERE user_id = ANY(@user_ids::uuid[]) AND verified_at IS NOT NULL AND revoked_at IS NULL;

-- name: GetActiveMFAFactorForUpdate :one
SELECT * FROM user_mfa_factors
WHERE user_id = @user_id AND factor_type = 'totp' AND verified_at IS NOT NULL AND revoked_at IS NULL
FOR UPDATE;

-- name: UserHoldsPrivilegedRole :one
SELECT EXISTS (
    SELECT 1 FROM user_roles ur
    JOIN role_scopes rs ON rs.role_id = ur.role_id
    JOIN scopes s       ON s.id = rs.scope_id
    WHERE ur.user_id = @user_id AND s.is_privileged
)::boolean;
