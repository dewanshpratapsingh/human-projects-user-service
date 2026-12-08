-- +goose Up
-- Least-privilege grants for the API's database role. cmd/migrate passes
-- the role name in the session setting backend.app_role (default
-- backend_app); format('%I') quotes it, so no SQL text is substituted.
-- The role itself is created by the platform, not here.
--
--   users           no DELETE (soft delete only)
--   scopes          read-only (the registry comes from migrations)
--   audit_logs      SELECT + INSERT only (append-only)
--   authz_control   SELECT + UPDATE (needed for SELECT ... FOR UPDATE)
--   token tables    DELETE allowed for the expiry clean-up job

-- +goose StatementBegin
DO $$
DECLARE
    app  text := current_setting('backend.app_role');
    spec text[][] := ARRAY[
        ['users',                     'SELECT, INSERT, UPDATE'],
        ['roles',                     'SELECT, INSERT, UPDATE, DELETE'],
        ['scopes',                    'SELECT'],
        ['role_scopes',               'SELECT, INSERT, DELETE'],
        ['user_roles',                'SELECT, INSERT, DELETE'],
        ['role_grantable_roles',      'SELECT, INSERT, DELETE'],
        ['authz_control',             'SELECT, UPDATE'],
        ['auth_sessions',             'SELECT, INSERT, UPDATE, DELETE'],
        ['refresh_tokens',            'SELECT, INSERT, UPDATE, DELETE'],
        ['email_verification_tokens', 'SELECT, INSERT, UPDATE, DELETE'],
        ['password_reset_tokens',     'SELECT, INSERT, UPDATE, DELETE'],
        ['user_mfa_factors',          'SELECT, INSERT, UPDATE'],
        ['mfa_recovery_codes',        'SELECT, INSERT, UPDATE, DELETE'],
        ['audit_logs',                'SELECT, INSERT'],
        ['outbox_emails',             'SELECT, INSERT, UPDATE, DELETE'],
        ['idempotency_records',       'SELECT, INSERT, UPDATE, DELETE']
    ];
    i int;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = app) THEN
        RAISE EXCEPTION 'application role % does not exist', app;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', app);
    FOR i IN 1 .. array_length(spec, 1) LOOP
        EXECUTE format('GRANT %s ON %I TO %I', spec[i][2], spec[i][1], app);
    END LOOP;
END;
$$;
-- +goose StatementEnd

-- Trigger functions are invoked by triggers, never called directly.
REVOKE EXECUTE ON FUNCTION set_updated_at(), prevent_unrevoke(), prevent_reuse(),
    reject_update(), authz_control_keep_row() FROM PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE
    app text := current_setting('backend.app_role');
BEGIN
    EXECUTE format('REVOKE ALL ON users, roles, scopes, role_scopes, user_roles, role_grantable_roles, '
                   'authz_control, auth_sessions, refresh_tokens, email_verification_tokens, '
                   'password_reset_tokens, user_mfa_factors, mfa_recovery_codes, audit_logs, '
                   'outbox_emails, idempotency_records FROM %I', app);
    EXECUTE format('REVOKE USAGE ON SCHEMA public FROM %I', app);
END;
$$;
-- +goose StatementEnd

GRANT EXECUTE ON FUNCTION set_updated_at(), prevent_unrevoke(), prevent_reuse(),
    reject_update(), authz_control_keep_row() TO PUBLIC;
