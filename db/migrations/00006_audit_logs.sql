-- +goose Up
-- Append-only. before_state / after_state hold allowlisted fields only and
-- never secrets (password hashes, tokens, MFA material, reset tokens).
-- The application role may only SELECT and INSERT; UPDATE is rejected for
-- every role by trigger. Retention deletes run as the migration role.
CREATE TABLE audit_logs (
    id           uuid         PRIMARY KEY,
    actor_id     uuid         REFERENCES users (id) ON DELETE SET NULL,
    action       varchar(150) NOT NULL,
    target_type  varchar(100),
    target_id    uuid,
    before_state jsonb,
    after_state  jsonb,
    metadata     jsonb,
    ip_address   inet,
    user_agent   text,
    request_id   uuid,
    created_at   timestamptz  NOT NULL DEFAULT now(),

    CONSTRAINT audit_logs_action_format CHECK (action ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
    CONSTRAINT audit_logs_target_pair   CHECK (target_id IS NULL OR target_type IS NOT NULL),
    CONSTRAINT audit_logs_user_agent    CHECK (user_agent IS NULL OR char_length(user_agent) <= 512),
    CONSTRAINT audit_logs_before_object CHECK (before_state IS NULL OR jsonb_typeof(before_state) = 'object'),
    CONSTRAINT audit_logs_after_object  CHECK (after_state IS NULL OR jsonb_typeof(after_state) = 'object'),
    CONSTRAINT audit_logs_meta_object   CHECK (metadata IS NULL OR jsonb_typeof(metadata) = 'object')
);

CREATE INDEX audit_logs_created_idx       ON audit_logs (created_at DESC, id DESC);
CREATE INDEX audit_logs_actor_created_idx ON audit_logs (actor_id, created_at DESC);
CREATE INDEX audit_logs_target_idx        ON audit_logs (target_type, target_id, created_at DESC);

CREATE TRIGGER audit_logs_append_only
    BEFORE UPDATE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION reject_update();

-- +goose Down
DROP TABLE IF EXISTS audit_logs;
