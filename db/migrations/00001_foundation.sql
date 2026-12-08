-- +goose Up
-- citext is a trusted extension (PostgreSQL 13+): the database owner can create it.
CREATE EXTENSION IF NOT EXISTS citext;

-- Maintains updated_at on every UPDATE.
-- +goose StatementBegin
CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- Revocation is permanent: once revoked_at is set it can never be cleared
-- or changed. Used by sessions and refresh tokens.
-- +goose StatementBegin
CREATE FUNCTION prevent_unrevoke() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'revocation of % % is permanent', TG_TABLE_NAME, OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- One-time tokens and recovery codes: used_at is write-once.
-- +goose StatementBegin
CREATE FUNCTION prevent_reuse() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at THEN
        RAISE EXCEPTION '% % has already been used', TG_TABLE_NAME, OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- Append-only tables reject UPDATE for every role, including the owner.
-- +goose StatementBegin
CREATE FUNCTION reject_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION IF EXISTS reject_update();
DROP FUNCTION IF EXISTS prevent_reuse();
DROP FUNCTION IF EXISTS prevent_unrevoke();
DROP FUNCTION IF EXISTS set_updated_at();
-- citext stays installed: dropping an extension is an operator decision.
