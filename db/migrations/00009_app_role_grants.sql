-- +goose ENVSUB ON
-- +goose Up
-- Least-privilege grants for the API's database role. ${APP_DB_ROLE} is
-- substituted by cmd/migrate (default backend_app) after validating it is a
-- plain identifier; the role itself is created by the platform, not here.
--
-- Highlights:
--   users           no DELETE (soft delete only)
--   scopes          read-only (registry comes from migrations)
--   audit_logs      SELECT + INSERT only (append-only)
--   authz_control   SELECT + UPDATE (needed for SELECT ... FOR UPDATE)
--   token tables    DELETE allowed for the expiry clean-up job

GRANT USAGE ON SCHEMA public TO ${APP_DB_ROLE};

GRANT SELECT, INSERT, UPDATE         ON users                     TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON roles                     TO ${APP_DB_ROLE};
GRANT SELECT                         ON scopes                    TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, DELETE         ON role_scopes               TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, DELETE         ON user_roles                TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, DELETE         ON role_grantable_roles      TO ${APP_DB_ROLE};
GRANT SELECT, UPDATE                 ON authz_control             TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON auth_sessions             TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON refresh_tokens            TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON email_verification_tokens TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON password_reset_tokens     TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE         ON user_mfa_factors          TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_recovery_codes        TO ${APP_DB_ROLE};
GRANT SELECT, INSERT                 ON audit_logs                TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON outbox_emails             TO ${APP_DB_ROLE};
GRANT SELECT, INSERT, UPDATE, DELETE ON idempotency_records       TO ${APP_DB_ROLE};

-- The trigger functions are invoked by triggers, never called directly.
REVOKE EXECUTE ON FUNCTION set_updated_at(), prevent_unrevoke(), prevent_reuse(),
    reject_update(), authz_control_keep_row() FROM PUBLIC;

-- +goose Down
REVOKE ALL ON
    users, roles, scopes, role_scopes, user_roles, role_grantable_roles,
    authz_control, auth_sessions, refresh_tokens, email_verification_tokens,
    password_reset_tokens, user_mfa_factors, mfa_recovery_codes, audit_logs,
    outbox_emails, idempotency_records
FROM ${APP_DB_ROLE};
REVOKE USAGE ON SCHEMA public FROM ${APP_DB_ROLE};
GRANT EXECUTE ON FUNCTION set_updated_at(), prevent_unrevoke(), prevent_reuse(),
    reject_update(), authz_control_keep_row() TO PUBLIC;
