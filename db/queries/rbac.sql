-- Roles, scopes and assignments.
--
-- Privileged mutations (role assignment, role scopes, deleting users who may
-- be super admins) start with LockAuthzControl so they serialize, then lock
-- affected users with LockUsersForUpdate (ordered by id).

-- ---------------------------------------------------------------- control

-- name: LockAuthzControl :one
SELECT id FROM authz_control FOR UPDATE;

-- ---------------------------------------------------------------- scopes

-- name: ListScopes :many
SELECT * FROM scopes ORDER BY name;

-- name: GetScopesByNames :many
SELECT * FROM scopes WHERE name = ANY(@names::text[]) ORDER BY name;

-- ---------------------------------------------------------------- roles

-- name: ListRolesWithScopes :many
SELECT r.*,
       COALESCE(array_agg(s.name ORDER BY s.name) FILTER (WHERE s.name IS NOT NULL), '{}')::text[] AS scope_names
FROM roles r
LEFT JOIN role_scopes rs ON rs.role_id = r.id
LEFT JOIN scopes s       ON s.id = rs.scope_id
GROUP BY r.id
ORDER BY r.name;

-- name: GetRoleWithScopes :one
SELECT r.*,
       COALESCE(array_agg(s.name ORDER BY s.name) FILTER (WHERE s.name IS NOT NULL), '{}')::text[] AS scope_names
FROM roles r
LEFT JOIN role_scopes rs ON rs.role_id = r.id
LEFT JOIN scopes s       ON s.id = rs.scope_id
WHERE r.id = @id
GROUP BY r.id;

-- name: GetRoleByIDForUpdate :one
SELECT * FROM roles WHERE id = @id FOR UPDATE;

-- name: GetRoleByName :one
SELECT * FROM roles WHERE name = @name;

-- name: GetRolesByIDs :many
SELECT * FROM roles WHERE id = ANY(@ids::uuid[]) ORDER BY name;

-- name: CreateRole :one
INSERT INTO roles (id, name, description)
VALUES (@id, @name, sqlc.narg('description'))
RETURNING *;

-- name: UpdateRole :one
-- The service merges the PATCH onto the current row and passes full values.
-- System roles keep their name (checked in the service as well).
UPDATE roles
SET name        = CASE WHEN is_system THEN name ELSE @name END,
    description = sqlc.narg('description'),
    row_version = row_version + 1
WHERE id = @id AND row_version = @expected_row_version
RETURNING *;

-- name: BumpRoleRowVersion :one
UPDATE roles
SET row_version = row_version + 1
WHERE id = @id AND row_version = @expected_row_version
RETURNING row_version;

-- name: DeleteRole :execrows
-- Fails with restrict_violation (23001) while the role is assigned.
DELETE FROM roles WHERE id = @id AND NOT is_system;

-- name: DeleteRoleScopes :exec
DELETE FROM role_scopes WHERE role_id = @role_id;

-- name: InsertRoleScopes :exec
INSERT INTO role_scopes (role_id, scope_id)
SELECT @role_id, unnest(@scope_ids::uuid[]);

-- name: ListRoleHolderIDs :many
-- Live users holding the role, ordered for consistent locking.
SELECT u.id FROM users u
JOIN user_roles ur ON ur.user_id = u.id
WHERE ur.role_id = @role_id AND u.deleted_at IS NULL
ORDER BY u.id;

-- name: CountRoleHoldersWithoutMFA :one
-- Holders that would block making the role privileged.
SELECT count(*) FROM users u
JOIN user_roles ur ON ur.user_id = u.id
WHERE ur.role_id = @role_id
  AND u.deleted_at IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM user_mfa_factors f
      WHERE f.user_id = u.id AND f.verified_at IS NOT NULL AND f.revoked_at IS NULL);

-- ---------------------------------------------------------------- user roles

-- name: ListUserRoles :many
SELECT r.* FROM roles r
JOIN user_roles ur ON ur.role_id = r.id
WHERE ur.user_id = @user_id
ORDER BY r.name;

-- name: ListRolesForUsers :many
-- Batch load for list pages (avoids N+1).
SELECT ur.user_id, r.id AS role_id, r.name AS role_name
FROM user_roles ur
JOIN roles r ON r.id = ur.role_id
WHERE ur.user_id = ANY(@user_ids::uuid[])
ORDER BY ur.user_id, r.name;

-- name: DeleteUserRoles :exec
DELETE FROM user_roles WHERE user_id = @user_id;

-- name: InsertUserRoles :exec
INSERT INTO user_roles (user_id, role_id, granted_by)
SELECT @user_id, unnest(@role_ids::uuid[]), sqlc.narg('granted_by')::uuid;

-- name: AssignRole :exec
INSERT INTO user_roles (user_id, role_id, granted_by)
VALUES (@user_id, @role_id, sqlc.narg('granted_by')::uuid)
ON CONFLICT (user_id, role_id) DO NOTHING;

-- ---------------------------------------------------------------- effective permissions

-- name: ListUserScopes :many
-- Effective scopes: union over all of the user's roles.
SELECT DISTINCT s.name, s.is_privileged
FROM user_roles ur
JOIN role_scopes rs ON rs.role_id = ur.role_id
JOIN scopes s       ON s.id = rs.scope_id
WHERE ur.user_id = @user_id
ORDER BY s.name;

-- name: ListGrantableRoleIDs :many
-- Roles the user may assign to others (delegation policy).
SELECT DISTINCT g.grantable_role_id
FROM role_grantable_roles g
JOIN user_roles ur ON ur.role_id = g.grantor_role_id
WHERE ur.user_id = @user_id;

-- name: CountActiveSuperAdmins :one
-- Call after LockAuthzControl. excluding_user_id answers "would any remain
-- if this user lost the role / were disabled / deleted?".
SELECT count(*) FROM users u
JOIN user_roles ur ON ur.user_id = u.id
JOIN roles r       ON r.id = ur.role_id
WHERE r.name = 'super_admin'
  AND u.status = 'active'
  AND u.deleted_at IS NULL
  AND (sqlc.narg('excluding_user_id')::uuid IS NULL OR u.id <> sqlc.narg('excluding_user_id')::uuid);

-- name: UserHasActiveMFA :one
SELECT EXISTS (
    SELECT 1 FROM user_mfa_factors
    WHERE user_id = @user_id AND verified_at IS NOT NULL AND revoked_at IS NULL
)::boolean;

-- name: ListPrivilegedRoleIDs :many
-- Roles among role_ids that grant at least one privileged scope.
SELECT DISTINCT rs.role_id
FROM role_scopes rs
JOIN scopes s ON s.id = rs.scope_id
WHERE rs.role_id = ANY(@role_ids::uuid[]) AND s.is_privileged;

-- name: RemoveUserRoles :exec
DELETE FROM user_roles WHERE user_id = @user_id AND role_id = ANY(@role_ids::uuid[]);

-- name: AddGrantableRole :exec
-- Delegation policy entry: holders of grantor may assign grantable.
INSERT INTO role_grantable_roles (grantor_role_id, grantable_role_id)
VALUES (@grantor_role_id, @grantable_role_id)
ON CONFLICT DO NOTHING;

-- name: CountSuperAdminHolders :one
-- Bootstrap guard: any live holder of super_admin, active or disabled.
SELECT count(*) FROM users u
JOIN user_roles ur ON ur.user_id = u.id
JOIN roles r       ON r.id = ur.role_id
WHERE r.name = 'super_admin' AND u.deleted_at IS NULL;
