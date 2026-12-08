-- +goose Up
-- TOTP secrets are AES-GCM encrypted by the application with versioned keys
-- held outside PostgreSQL. A factor is pending until verified_at is set.
CREATE TABLE user_mfa_factors (
    id                     uuid        PRIMARY KEY,
    user_id                uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    factor_type            varchar(20) NOT NULL,
    encrypted_secret       bytea       NOT NULL,
    encryption_key_version integer     NOT NULL,
    verified_at            timestamptz,
    -- Last accepted TOTP time-step; codes for this step or earlier are rejected.
    last_used_step         bigint,
    created_at             timestamptz NOT NULL DEFAULT now(),
    revoked_at             timestamptz,

    CONSTRAINT user_mfa_factors_type        CHECK (factor_type IN ('totp')),
    CONSTRAINT user_mfa_factors_key_version CHECK (encryption_key_version > 0),
    CONSTRAINT user_mfa_factors_secret_size CHECK (octet_length(encrypted_secret) BETWEEN 16 AND 512),
    CONSTRAINT user_mfa_factors_step        CHECK (last_used_step IS NULL OR last_used_step >= 0)
);

-- At most one live (pending or active) factor of each type per user.
CREATE UNIQUE INDEX user_mfa_factors_one_live_per_type
    ON user_mfa_factors (user_id, factor_type)
    WHERE revoked_at IS NULL;

CREATE TRIGGER user_mfa_factors_prevent_unrevoke
    BEFORE UPDATE OF revoked_at ON user_mfa_factors
    FOR EACH ROW EXECUTE FUNCTION prevent_unrevoke();

-- Recovery codes are stored hashed and are single-use.
CREATE TABLE mfa_recovery_codes (
    id         uuid        PRIMARY KEY,
    factor_id  uuid        NOT NULL REFERENCES user_mfa_factors (id) ON DELETE CASCADE,
    code_hash  text        NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT mfa_recovery_codes_unique UNIQUE (factor_id, code_hash),
    CONSTRAINT mfa_recovery_codes_hash   CHECK (char_length(code_hash) BETWEEN 32 AND 256)
);

CREATE TRIGGER mfa_recovery_codes_single_use
    BEFORE UPDATE OF used_at ON mfa_recovery_codes
    FOR EACH ROW EXECUTE FUNCTION prevent_reuse();

-- +goose Down
DROP TABLE IF EXISTS mfa_recovery_codes;
DROP TABLE IF EXISTS user_mfa_factors;
