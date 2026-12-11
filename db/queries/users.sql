-- Users. Soft-deleted rows (deleted_at IS NOT NULL) are invisible to every
-- query except those named ...IncludingDeleted.
--
-- Version counters:
--   row_version            bumped by API-visible changes (ETag / If-Match)
--   token_version          bumped to sign the user out everywhere
--   authorization_version  bumped whenever effective permissions may change

-- name: CreateUser :one
INSERT INTO users (id, email, password_hash, full_name)
VALUES (@id, @email, @password_hash, @full_name)
RETURNING *;

-- name: GetUserByID :one
SELECT * FROM users
WHERE id = @id AND deleted_at IS NULL;

-- name: GetUserByIDIncludingDeleted :one
SELECT * FROM users
WHERE id = @id;

-- name: GetUserByEmail :one
-- citext comparison: case-insensitive.
SELECT * FROM users
WHERE email = @email AND deleted_at IS NULL;

-- name: GetUserByIDForUpdate :one
-- Locks the row for the rest of the transaction.
SELECT * FROM users
WHERE id = @id AND deleted_at IS NULL
FOR UPDATE;

-- name: GetAuthState :one
-- The single query run on every authenticated request (immediate
-- revocation). Must be served by the primary.
SELECT
    u.status,
    u.token_version,
    u.authorization_version,
    (u.deleted_at IS NOT NULL)::boolean AS user_deleted,
    s.revoked_at                        AS session_revoked_at,
    s.expires_at                        AS session_expires_at
FROM users u
JOIN auth_sessions s ON s.user_id = u.id
WHERE u.id = @user_id AND s.id = @session_id;

-- name: UpdateUserFullName :one
-- expected_row_version NULL skips the optimistic-concurrency check
-- (self-service); admin updates always pass the If-Match version.
UPDATE users
SET full_name   = @full_name,
    row_version = row_version + 1
WHERE id = @id
  AND deleted_at IS NULL
  AND (sqlc.narg('expected_row_version')::bigint IS NULL
       OR row_version = sqlc.narg('expected_row_version')::bigint)
RETURNING *;

-- name: UpdateUserStatus :one
-- Disabling also invalidates every token and cached authorization.
UPDATE users
SET status                = @status::text,
    row_version           = row_version + 1,
    token_version         = token_version + CASE WHEN @status::text = 'disabled' THEN 1 ELSE 0 END,
    authorization_version = authorization_version + CASE WHEN @status::text = 'disabled' THEN 1 ELSE 0 END
WHERE id = @id
  AND deleted_at IS NULL
  AND row_version = @expected_row_version
RETURNING *;

-- name: UpdateUserPassword :exec
-- Password change or reset: every session must sign in again.
UPDATE users
SET password_hash         = @password_hash,
    token_version         = token_version + 1,
    authorization_version = authorization_version + 1
WHERE id = @id AND deleted_at IS NULL;

-- name: RehashUserPassword :execrows
-- Transparent upgrade of hash parameters at sign-in. The old-hash guard
-- makes it a no-op if the password changed concurrently.
UPDATE users
SET password_hash = @new_hash
WHERE id = @id AND password_hash = @old_hash AND deleted_at IS NULL;

-- name: MarkEmailVerified :execrows
UPDATE users
SET email_verified_at = now(),
    row_version       = row_version + 1
WHERE id = @id AND deleted_at IS NULL AND email_verified_at IS NULL;

-- name: IncrementTokenVersion :one
-- Logout-all.
UPDATE users
SET token_version = token_version + 1
WHERE id = @id AND deleted_at IS NULL
RETURNING token_version;

-- name: IncrementAuthorizationVersion :one
-- Role assignment changed for one user.
UPDATE users
SET authorization_version = authorization_version + 1,
    row_version           = row_version + 1
WHERE id = @id AND deleted_at IS NULL
RETURNING authorization_version, row_version;

-- name: IncrementAuthorizationVersionForUsers :execrows
-- Role permissions changed: every holder. Lock the rows first with
-- LockUsersForUpdate (ordered by id) to avoid deadlocks.
UPDATE users
SET authorization_version = authorization_version + 1
WHERE id = ANY(@ids::uuid[]) AND deleted_at IS NULL;

-- name: LockUsersForUpdate :many
-- Locks several users in a consistent order (by id).
SELECT id FROM users
WHERE id = ANY(@ids::uuid[]) AND deleted_at IS NULL
ORDER BY id
FOR UPDATE;

-- name: SoftDeleteUser :execrows
-- greatest(): a backwards clock step (NTP, VM clock sync) between creation
-- and deletion must not break the deleted_at >= created_at check.
UPDATE users
SET deleted_at            = greatest(now(), created_at),
    token_version         = token_version + 1,
    authorization_version = authorization_version + 1,
    row_version           = row_version + 1
WHERE id = @id AND deleted_at IS NULL;

-- Keyset pagination. Pass the previous page's last (created_at, id) as the
-- cursor; NULL starts from the first page. Two queries rather than a CASE
-- in ORDER BY so both directions can walk users_created_id_idx.
-- q is a case-insensitive prefix; the caller escapes %, _ and \.

-- name: ListUsersNewestFirst :many
SELECT u.* FROM users u
WHERE u.deleted_at IS NULL
  AND (sqlc.narg('status')::text IS NULL OR u.status = sqlc.narg('status')::text)
  AND (sqlc.narg('role')::text IS NULL OR EXISTS (
        SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = u.id AND r.name = sqlc.narg('role')::text))
  AND (sqlc.narg('q')::text IS NULL
       OR u.email     ILIKE sqlc.narg('q')::text || '%'
       OR u.full_name ILIKE sqlc.narg('q')::text || '%')
  AND (sqlc.narg('cursor_created_at')::timestamptz IS NULL
       OR (u.created_at, u.id) < (sqlc.narg('cursor_created_at')::timestamptz, sqlc.narg('cursor_id')::uuid))
ORDER BY u.created_at DESC, u.id DESC
LIMIT @page_size;

-- name: ListUsersOldestFirst :many
SELECT u.* FROM users u
WHERE u.deleted_at IS NULL
  AND (sqlc.narg('status')::text IS NULL OR u.status = sqlc.narg('status')::text)
  AND (sqlc.narg('role')::text IS NULL OR EXISTS (
        SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = u.id AND r.name = sqlc.narg('role')::text))
  AND (sqlc.narg('q')::text IS NULL
       OR u.email     ILIKE sqlc.narg('q')::text || '%'
       OR u.full_name ILIKE sqlc.narg('q')::text || '%')
  AND (sqlc.narg('cursor_created_at')::timestamptz IS NULL
       OR (u.created_at, u.id) > (sqlc.narg('cursor_created_at')::timestamptz, sqlc.narg('cursor_id')::uuid))
ORDER BY u.created_at ASC, u.id ASC
LIMIT @page_size;

-- name: RestoreUser :one
-- Undo a soft delete. Fails with unique_violation on
-- users_email_active_unique if another live account now owns the e-mail:
-- the caller reports a conflict; ownership is never moved or merged.
-- Versions were bumped at deletion, so old tokens stay invalid.
UPDATE users
SET deleted_at  = NULL,
    row_version = row_version + 1
WHERE id = @id AND deleted_at IS NOT NULL
RETURNING *;

-- name: GetAuthorizationVersion :one
-- Read together with ListUserScopes in one REPEATABLE READ snapshot, so the
-- scope set cached under a version is exactly that version's.
SELECT authorization_version FROM users
WHERE id = @id AND deleted_at IS NULL;

-- name: LockActiveSubjectForShare :one
-- Authorization recheck inside a mutation transaction. The share lock
-- makes concurrent permission changes (which update this row to bump
-- authorization_version) wait until the mutation commits.
SELECT authorization_version FROM users
WHERE id = @id AND deleted_at IS NULL AND status = 'active'
FOR SHARE;
