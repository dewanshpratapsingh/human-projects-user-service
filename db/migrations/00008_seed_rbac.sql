-- +goose Up
-- System roles and the scope registry. Ids are fixed so later migrations
-- and tests can refer to them; the application refers to roles and scopes
-- by name. internal/rbac/scopes.go must list exactly these scopes (a test
-- enforces it from Stage 12).

INSERT INTO roles (id, name, description, is_system) VALUES
    ('01900000-0000-7000-8000-000000000001', 'super_admin', 'Full control, including roles and permissions.', true),
    ('01900000-0000-7000-8000-000000000002', 'admin',       'Operational administration of users.',          true),
    ('01900000-0000-7000-8000-000000000003', 'user',        'Default role for every account.',               true);

-- is_privileged marks scopes that make a role privileged: holders need MFA
-- and grants of such roles need MFA.
INSERT INTO scopes (id, name, module, action, description, is_privileged) VALUES
    ('01900000-0000-7000-8000-000000000101', 'users:read',             'users', 'read',               'Read any user.',                              true),
    ('01900000-0000-7000-8000-000000000102', 'users:read:self',        'users', 'read:self',          'Read own profile.',                           false),
    ('01900000-0000-7000-8000-000000000103', 'users:write',            'users', 'write',              'Update any user, including status.',          true),
    ('01900000-0000-7000-8000-000000000104', 'users:write:self',       'users', 'write:self',         'Update own profile and password.',            false),
    ('01900000-0000-7000-8000-000000000105', 'users:delete',           'users', 'delete',             'Delete any user.',                            true),
    ('01900000-0000-7000-8000-000000000106', 'users:delete:self',      'users', 'delete:self',        'Delete own account.',                         false),
    ('01900000-0000-7000-8000-000000000111', 'roles:read',             'roles', 'read',               'List roles and scopes.',                      true),
    ('01900000-0000-7000-8000-000000000112', 'roles:create',           'roles', 'create',             'Create roles.',                               true),
    ('01900000-0000-7000-8000-000000000113', 'roles:update',           'roles', 'update',             'Rename or describe roles.',                   true),
    ('01900000-0000-7000-8000-000000000114', 'roles:delete',           'roles', 'delete',             'Delete non-system roles.',                    true),
    ('01900000-0000-7000-8000-000000000115', 'roles:assign',           'roles', 'assign',             'Assign delegable roles to users.',            true),
    ('01900000-0000-7000-8000-000000000116', 'roles:manage_permissions','roles', 'manage_permissions', 'Change which scopes a role grants.',          true),
    ('01900000-0000-7000-8000-000000000121', 'auth:manage',            'auth',  'manage',             'Revoke other users'' sessions.',              true),
    ('01900000-0000-7000-8000-000000000131', 'audit:read',             'audit', 'read',               'Read the audit log.',                         true);

-- super_admin: every scope.
INSERT INTO role_scopes (role_id, scope_id)
SELECT '01900000-0000-7000-8000-000000000001', id FROM scopes;

-- admin: user administration, role assignment, audit; no role/permission design.
INSERT INTO role_scopes (role_id, scope_id)
SELECT '01900000-0000-7000-8000-000000000002', id FROM scopes
WHERE name IN (
    'users:read', 'users:read:self', 'users:write', 'users:write:self',
    'users:delete', 'users:delete:self',
    'roles:read', 'roles:assign', 'auth:manage', 'audit:read'
);

-- user: self-service only.
INSERT INTO role_scopes (role_id, scope_id)
SELECT '01900000-0000-7000-8000-000000000003', id FROM scopes
WHERE name IN ('users:read:self', 'users:write:self', 'users:delete:self');

-- Delegation: super_admin may grant every system role; admin may grant user.
INSERT INTO role_grantable_roles (grantor_role_id, grantable_role_id) VALUES
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000001'),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000002'),
    ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000003'),
    ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000003');

-- +goose Down
DELETE FROM role_grantable_roles
WHERE grantor_role_id IN ('01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000002');
DELETE FROM role_scopes
WHERE role_id IN ('01900000-0000-7000-8000-000000000001',
                  '01900000-0000-7000-8000-000000000002',
                  '01900000-0000-7000-8000-000000000003');
DELETE FROM scopes WHERE id::text LIKE '01900000-0000-7000-8000-0000000001%';
DELETE FROM roles  WHERE id IN ('01900000-0000-7000-8000-000000000001',
                                '01900000-0000-7000-8000-000000000002',
                                '01900000-0000-7000-8000-000000000003');
