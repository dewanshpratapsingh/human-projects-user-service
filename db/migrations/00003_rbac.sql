-- +goose Up
CREATE TABLE roles (
    id          uuid         PRIMARY KEY,
    name        varchar(100) NOT NULL,
    description text,
    is_system   boolean      NOT NULL DEFAULT false,
    row_version bigint       NOT NULL DEFAULT 1,
    created_at  timestamptz  NOT NULL DEFAULT now(),
    updated_at  timestamptz  NOT NULL DEFAULT now(),

    CONSTRAINT roles_name_unique          UNIQUE (name),
    CONSTRAINT roles_name_format          CHECK (name ~ '^[a-z][a-z0-9_]{2,99}$'),
    CONSTRAINT roles_description_length   CHECK (description IS NULL OR char_length(description) <= 500),
    CONSTRAINT roles_row_version_positive CHECK (row_version > 0)
);

CREATE TRIGGER roles_set_updated_at
    BEFORE UPDATE ON roles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Registry of assignable permissions. Rows come only from migrations; the
-- application role can read them but never create them.
CREATE TABLE scopes (
    id            uuid         PRIMARY KEY,
    name          varchar(150) NOT NULL,
    module        varchar(100) NOT NULL,
    action        varchar(100) NOT NULL,
    description   text,
    is_privileged boolean      NOT NULL DEFAULT false,
    created_at    timestamptz  NOT NULL DEFAULT now(),

    CONSTRAINT scopes_name_unique   UNIQUE (name),
    CONSTRAINT scopes_name_matches  CHECK (name = module || ':' || action),
    CONSTRAINT scopes_module_format CHECK (module ~ '^[a-z][a-z_]*$'),
    CONSTRAINT scopes_action_format CHECK (action ~ '^[a-z][a-z_]*(:self)?$')
);

-- Deleting a role removes its scope mapping; a scope cannot be deleted
-- while any role uses it.
CREATE TABLE role_scopes (
    role_id    uuid        NOT NULL REFERENCES roles (id)  ON DELETE CASCADE,
    scope_id   uuid        NOT NULL REFERENCES scopes (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id, scope_id)
);
CREATE INDEX role_scopes_scope_idx ON role_scopes (scope_id);

-- A role cannot be deleted while assigned (ROLE_IN_USE). Users are only
-- soft-deleted, so the user FK never cascades.
CREATE TABLE user_roles (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    role_id    uuid        NOT NULL REFERENCES roles (id) ON DELETE RESTRICT,
    granted_by uuid                 REFERENCES users (id) ON DELETE SET NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX user_roles_role_user_idx ON user_roles (role_id, user_id);

-- Delegation policy: holders of grantor_role may assign grantable_role.
CREATE TABLE role_grantable_roles (
    grantor_role_id   uuid        NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    grantable_role_id uuid        NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (grantor_role_id, grantable_role_id)
);
CREATE INDEX role_grantable_roles_grantable_idx ON role_grantable_roles (grantable_role_id);

-- Singleton row. Privileged role mutations first run
--   SELECT ... FROM authz_control FOR UPDATE
-- which serializes them and protects the last-super-admin invariant.
CREATE TABLE authz_control (
    id         boolean     PRIMARY KEY DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT authz_control_singleton CHECK (id)
);
INSERT INTO authz_control (id) VALUES (true);

-- +goose StatementBegin
CREATE FUNCTION authz_control_keep_row() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'authz_control row cannot be removed'
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER authz_control_no_delete
    BEFORE DELETE ON authz_control
    FOR EACH ROW EXECUTE FUNCTION authz_control_keep_row();

CREATE TRIGGER authz_control_no_truncate
    BEFORE TRUNCATE ON authz_control
    FOR EACH STATEMENT EXECUTE FUNCTION authz_control_keep_row();

-- +goose Down
DROP TABLE IF EXISTS authz_control;
DROP FUNCTION IF EXISTS authz_control_keep_row();
DROP TABLE IF EXISTS role_grantable_roles;
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS role_scopes;
DROP TABLE IF EXISTS scopes;
DROP TABLE IF EXISTS roles;
