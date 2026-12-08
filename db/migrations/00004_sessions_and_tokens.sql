-- +goose Up
CREATE TABLE auth_sessions (
    id             uuid        PRIMARY KEY,
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    client_type    varchar(20) NOT NULL,
    device_name    varchar(100),
    user_agent     text,
    ip_address     inet,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz,
    revoked_reason varchar(50),

    -- Lets refresh_tokens prove a session belongs to the same user.
    CONSTRAINT auth_sessions_id_user_unique   UNIQUE (id, user_id),
    CONSTRAINT auth_sessions_client_type      CHECK (client_type IN ('web', 'mobile')),
    CONSTRAINT auth_sessions_expiry_after     CHECK (expires_at > created_at),
    CONSTRAINT auth_sessions_user_agent_len   CHECK (user_agent IS NULL OR char_length(user_agent) <= 512),
    CONSTRAINT auth_sessions_revoked_reason   CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
);

-- Active sessions per user (session list, logout-all).
CREATE INDEX auth_sessions_user_active_idx
    ON auth_sessions (user_id, created_at DESC)
    WHERE revoked_at IS NULL;
CREATE INDEX auth_sessions_expiry_idx ON auth_sessions (expires_at);

CREATE TRIGGER auth_sessions_prevent_unrevoke
    BEFORE UPDATE OF revoked_at ON auth_sessions
    FOR EACH ROW EXECUTE FUNCTION prevent_unrevoke();

-- Stores the refresh JWT's random jti, never the token itself.
CREATE TABLE refresh_tokens (
    id          uuid        PRIMARY KEY,
    jti         text        NOT NULL,
    user_id     uuid        NOT NULL,
    session_id  uuid        NOT NULL,
    family_id   uuid        NOT NULL,
    issued_at   timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz,
    replaced_by uuid        REFERENCES refresh_tokens (id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT refresh_tokens_jti_unique        UNIQUE (jti),
    -- 32 random bytes, base64url without padding = 43 chars.
    CONSTRAINT refresh_tokens_jti_length        CHECK (char_length(jti) BETWEEN 43 AND 128),
    CONSTRAINT refresh_tokens_expiry_after      CHECK (expires_at > issued_at),
    CONSTRAINT refresh_tokens_not_self_replaced CHECK (replaced_by IS NULL OR replaced_by <> id),
    CONSTRAINT refresh_tokens_replaced_revoked  CHECK (replaced_by IS NULL OR revoked_at IS NOT NULL),
    CONSTRAINT refresh_tokens_user_fk
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    -- A token can only point at a session of the same user.
    CONSTRAINT refresh_tokens_session_user_fk
        FOREIGN KEY (session_id, user_id) REFERENCES auth_sessions (id, user_id) ON DELETE CASCADE
);

CREATE INDEX refresh_tokens_user_idx    ON refresh_tokens (user_id);
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (session_id);
CREATE INDEX refresh_tokens_family_idx  ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_expiry_idx  ON refresh_tokens (expires_at);

CREATE TRIGGER refresh_tokens_prevent_unrevoke
    BEFORE UPDATE OF revoked_at ON refresh_tokens
    FOR EACH ROW EXECUTE FUNCTION prevent_unrevoke();

-- One-time tokens store a SHA-256 hash (hex) of the value sent by e-mail.
CREATE TABLE email_verification_tokens (
    id         uuid        PRIMARY KEY,
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    token_hash text        NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT email_verification_tokens_hash_unique UNIQUE (token_hash),
    CONSTRAINT email_verification_tokens_hash_format CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT email_verification_tokens_expiry      CHECK (expires_at > created_at)
);
CREATE INDEX email_verification_tokens_user_idx   ON email_verification_tokens (user_id);
CREATE INDEX email_verification_tokens_expiry_idx ON email_verification_tokens (expires_at);
CREATE TRIGGER email_verification_tokens_single_use
    BEFORE UPDATE OF used_at ON email_verification_tokens
    FOR EACH ROW EXECUTE FUNCTION prevent_reuse();

CREATE TABLE password_reset_tokens (
    id         uuid        PRIMARY KEY,
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    token_hash text        NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT password_reset_tokens_hash_unique UNIQUE (token_hash),
    CONSTRAINT password_reset_tokens_hash_format CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT password_reset_tokens_expiry      CHECK (expires_at > created_at)
);
CREATE INDEX password_reset_tokens_user_idx   ON password_reset_tokens (user_id);
CREATE INDEX password_reset_tokens_expiry_idx ON password_reset_tokens (expires_at);
CREATE TRIGGER password_reset_tokens_single_use
    BEFORE UPDATE OF used_at ON password_reset_tokens
    FOR EACH ROW EXECUTE FUNCTION prevent_reuse();

-- +goose Down
DROP TABLE IF EXISTS password_reset_tokens;
DROP TABLE IF EXISTS email_verification_tokens;
DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS auth_sessions;
