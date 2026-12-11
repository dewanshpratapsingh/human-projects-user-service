package migrate

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"backend/internal/platform/testenv"
)

// Every table the migrations create, in sorted order.
var wantTables = []string{
	"audit_logs", "auth_sessions", "authz_control", "email_verification_tokens",
	"idempotency_records", "mfa_recovery_codes", "outbox_emails",
	"password_reset_tokens", "refresh_tokens", "role_grantable_roles",
	"role_scopes", "roles", "scopes", "user_mfa_factors", "user_roles", "users",
}

const latestVersion = 9

func openRunner(t *testing.T) *Runner {
	t.Helper()
	r, err := Open(Options{DatabaseURL: testenv.MigrateURL(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func connect(t *testing.T, url string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	return conn
}

func appTables(t *testing.T, conn *pgx.Conn) []string {
	t.Helper()
	rows, err := conn.Query(context.Background(), `
		SELECT table_name FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'goose_db_version'
		ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// TestMigrationsRoundTrip runs down to zero, up, down to zero and up again,
// proving every Down undoes its Up. It leaves the schema at the latest
// version for the tests that follow.
func TestMigrationsRoundTrip(t *testing.T) {
	testenv.LockSchema(t, true)
	ctx := context.Background()
	r := openRunner(t)
	owner := connect(t, testenv.MigrateURL(t))

	for round := 1; round <= 2; round++ {
		if _, err := r.DownTo(ctx, 0); err != nil {
			t.Fatalf("round %d down: %v", round, err)
		}
		if got := appTables(t, owner); len(got) != 0 {
			t.Fatalf("round %d: tables left after down to 0: %v", round, got)
		}
		var funcs int
		// Functions in public that do not belong to an extension (citext).
		if err := owner.QueryRow(ctx, `
			SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
			WHERE n.nspname = 'public' AND NOT EXISTS (
				SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')`,
		).Scan(&funcs); err != nil {
			t.Fatal(err)
		}
		if funcs != 0 {
			t.Fatalf("round %d: %d functions left after down to 0", round, funcs)
		}

		res, err := r.Up(ctx)
		if err != nil {
			t.Fatalf("round %d up: %v", round, err)
		}
		if len(res) != latestVersion {
			t.Fatalf("round %d: applied %d migrations, want %d", round, len(res), latestVersion)
		}
		if got := appTables(t, owner); !slices.Equal(got, wantTables) {
			t.Fatalf("round %d tables:\n got %v\nwant %v", round, got, wantTables)
		}
	}

	v, err := r.GetDBVersion(ctx)
	if err != nil || v != latestVersion {
		t.Fatalf("version = %d, %v", v, err)
	}
	if pending, err := r.HasPending(ctx); err != nil || pending {
		t.Fatalf("pending = %v, %v", pending, err)
	}
}

func TestOpenRejectsUnsafeRoleName(t *testing.T) {
	for _, role := range []string{"Robert'); DROP TABLE users;--", "has space", "UPPER", "1starts_digit"} {
		if _, err := Open(Options{DatabaseURL: "postgres://u@localhost/db", AppRole: role}); err == nil {
			t.Errorf("role %q accepted", role)
		}
	}
}

// ---------------------------------------------------------------- constraints

// The rest run against the migrated schema with the real roles. Each case
// runs inside a transaction that is always rolled back, so nothing persists.

type dbCase struct {
	name  string
	owner bool     // run as the migration owner instead of the app role
	setup []string // statements that must succeed
	stmt  string   // statement that must fail ...
	code  string   // ... with this SQLSTATE; empty means it must succeed
}

const (
	userA   = "'01900000-0000-7000-8000-00000000a001'"
	userB   = "'01900000-0000-7000-8000-00000000b001'"
	sessA   = "'01900000-0000-7000-8000-00000000a101'"
	sessB   = "'01900000-0000-7000-8000-00000000b101'"
	tokA    = "'01900000-0000-7000-8000-00000000a201'"
	tokA2   = "'01900000-0000-7000-8000-00000000a202'"
	hash    = "'$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA'"
	jti1    = "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'"
	jti2    = "'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'"
	sha     = "'" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + "'"
	roleUsr = "'01900000-0000-7000-8000-000000000003'"
)

var (
	insertUserA = "INSERT INTO users (id, email, password_hash, full_name) VALUES (" + userA + ", 'alice@example.com', " + hash + ", 'Alice')"
	insertUserB = "INSERT INTO users (id, email, password_hash, full_name) VALUES (" + userB + ", 'bob@example.com', " + hash + ", 'Bob')"
	insertSessA = "INSERT INTO auth_sessions (id, user_id, client_type, expires_at) VALUES (" + sessA + ", " + userA + ", 'web', now() + interval '1 day')"
	insertSessB = "INSERT INTO auth_sessions (id, user_id, client_type, expires_at) VALUES (" + sessB + ", " + userB + ", 'mobile', now() + interval '1 day')"
	insertTokA  = "INSERT INTO refresh_tokens (id, jti, user_id, session_id, family_id, expires_at) VALUES (" + tokA + ", " + jti1 + ", " + userA + ", " + sessA + ", " + sessA + ", now() + interval '1 day')"
)

func TestSchemaConstraintsAndPrivileges(t *testing.T) {
	testenv.LockSchema(t, false)
	ctx := context.Background()
	app := connect(t, testenv.DatabaseURL(t))
	owner := connect(t, testenv.MigrateURL(t))

	var v int64
	if err := owner.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version").Scan(&v); err != nil || v != latestVersion {
		t.Skipf("schema not at version %d (got %d, %v); run TestMigrationsRoundTrip or `go run ./cmd/migrate up`", latestVersion, v, err)
	}

	cases := []dbCase{
		// users
		{name: "valid user", stmt: insertUserA},
		{name: "duplicate email, different case", setup: []string{insertUserA},
			stmt: "INSERT INTO users (id, email, password_hash, full_name) VALUES (" + userB + ", 'ALICE@Example.com', " + hash + ", 'A2')", code: "23505"},
		{name: "email reusable after soft delete", setup: []string{insertUserA, "UPDATE users SET deleted_at = now() WHERE id = " + userA},
			stmt: "INSERT INTO users (id, email, password_hash, full_name) VALUES (" + userB + ", 'alice@example.com', " + hash + ", 'A2')"},
		{name: "invalid status",
			stmt: "INSERT INTO users (id, email, password_hash, full_name, status) VALUES (" + userA + ", 'a@example.com', " + hash + ", 'A', 'banned')", code: "23514"},
		{name: "token_version must be positive", setup: []string{insertUserA},
			stmt: "UPDATE users SET token_version = 0 WHERE id = " + userA, code: "23514"},
		{name: "password hash must be argon2id", stmt: "INSERT INTO users (id, email, password_hash, full_name) VALUES (" + userA + ", 'a@example.com', 'plaintext', 'A')", code: "23514"},
		{name: "blank full name", stmt: "INSERT INTO users (id, email, password_hash, full_name) VALUES (" + userA + ", 'a@example.com', " + hash + ", '   ')", code: "23514"},
		{name: "app cannot hard-delete users", setup: []string{insertUserA},
			stmt: "DELETE FROM users WHERE id = " + userA, code: "42501"},

		// RBAC
		{name: "app cannot add scopes", stmt: "INSERT INTO scopes (id, name, module, action) VALUES (uuidv7(), 'x:y', 'x', 'y')", code: "42501"},
		{name: "scope name must match module:action", owner: true,
			stmt: "INSERT INTO scopes (id, name, module, action) VALUES (uuidv7(), 'x:z', 'x', 'y')", code: "23514"},
		{name: "role name format", stmt: "INSERT INTO roles (id, name) VALUES (uuidv7(), 'Bad Name')", code: "23514"},
		{name: "duplicate role name", stmt: "INSERT INTO roles (id, name) VALUES (uuidv7(), 'admin')", code: "23505"},
		{name: "assigned role cannot be deleted", setup: []string{insertUserA,
			"INSERT INTO roles (id, name) VALUES ('01900000-0000-7000-8000-00000000c001', 'support_agent')",
			"INSERT INTO user_roles (user_id, role_id) VALUES (" + userA + ", '01900000-0000-7000-8000-00000000c001')"},
			// ON DELETE RESTRICT reports restrict_violation; Stage 15 maps it to ROLE_IN_USE.
			stmt: "DELETE FROM roles WHERE id = '01900000-0000-7000-8000-00000000c001'", code: "23001"},
		{name: "unassigned role delete cascades its scopes",
			setup: []string{"INSERT INTO roles (id, name) VALUES ('01900000-0000-7000-8000-00000000c001', 'support_agent')",
				"INSERT INTO role_scopes (role_id, scope_id) SELECT '01900000-0000-7000-8000-00000000c001', id FROM scopes WHERE name = 'users:read'"},
			stmt: "DELETE FROM roles WHERE id = '01900000-0000-7000-8000-00000000c001'"},
		{name: "app can lock authz_control", stmt: "SELECT * FROM authz_control FOR UPDATE"},
		{name: "app cannot insert authz_control", stmt: "INSERT INTO authz_control (id) VALUES (true)", code: "42501"},
		{name: "app cannot delete authz_control", stmt: "DELETE FROM authz_control", code: "42501"},
		{name: "owner cannot delete authz_control", owner: true, stmt: "DELETE FROM authz_control", code: "42501"},
		{name: "authz_control is a singleton", owner: true, stmt: "INSERT INTO authz_control (id) VALUES (false)", code: "23514"},

		// sessions and refresh tokens
		{name: "valid refresh token", setup: []string{insertUserA, insertSessA}, stmt: insertTokA},
		{name: "token cannot use another user's session", setup: []string{insertUserA, insertUserB, insertSessB},
			stmt: "INSERT INTO refresh_tokens (id, jti, user_id, session_id, family_id, expires_at) VALUES (" + tokA + ", " + jti1 + ", " + userA + ", " + sessB + ", " + sessB + ", now() + interval '1 day')", code: "23503"},
		{name: "jti must be long and random-sized", setup: []string{insertUserA, insertSessA},
			stmt: "INSERT INTO refresh_tokens (id, jti, user_id, session_id, family_id, expires_at) VALUES (" + tokA + ", 'short', " + userA + ", " + sessA + ", " + sessA + ", now() + interval '1 day')", code: "23514"},
		{name: "duplicate jti", setup: []string{insertUserA, insertSessA, insertTokA},
			stmt: "INSERT INTO refresh_tokens (id, jti, user_id, session_id, family_id, expires_at) VALUES (" + tokA2 + ", " + jti1 + ", " + userA + ", " + sessA + ", " + sessA + ", now() + interval '1 day')", code: "23505"},
		{name: "replaced token must be revoked", setup: []string{insertUserA, insertSessA, insertTokA,
			"INSERT INTO refresh_tokens (id, jti, user_id, session_id, family_id, expires_at) VALUES (" + tokA2 + ", " + jti2 + ", " + userA + ", " + sessA + ", " + sessA + ", now() + interval '1 day')"},
			stmt: "UPDATE refresh_tokens SET replaced_by = " + tokA2 + " WHERE id = " + tokA, code: "23514"},
		{name: "revoked token cannot be restored", setup: []string{insertUserA, insertSessA, insertTokA,
			"UPDATE refresh_tokens SET revoked_at = now() WHERE id = " + tokA},
			stmt: "UPDATE refresh_tokens SET revoked_at = NULL WHERE id = " + tokA, code: "23514"},
		{name: "revoked session cannot be restored", setup: []string{insertUserA, insertSessA,
			"UPDATE auth_sessions SET revoked_at = now(), revoked_reason = 'logout' WHERE id = " + sessA},
			stmt: "UPDATE auth_sessions SET revoked_at = NULL, revoked_reason = NULL WHERE id = " + sessA, code: "23514"},
		{name: "session revocation needs a reason", setup: []string{insertUserA, insertSessA},
			stmt: "UPDATE auth_sessions SET revoked_at = now() WHERE id = " + sessA, code: "23514"},
		{name: "invalid client type", setup: []string{insertUserA},
			stmt: "INSERT INTO auth_sessions (id, user_id, client_type, expires_at) VALUES (" + sessA + ", " + userA + ", 'tv', now() + interval '1 day')", code: "23514"},

		// one-time tokens and MFA
		{name: "reset token is single-use", setup: []string{insertUserA,
			"INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES (uuidv7(), " + userA + ", " + sha + ", now() + interval '1 hour')",
			"UPDATE password_reset_tokens SET used_at = now()"},
			stmt: "UPDATE password_reset_tokens SET used_at = now() + interval '1 second'", code: "23514"},
		{name: "reset token must be stored hashed", setup: []string{insertUserA},
			stmt: "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES (uuidv7(), " + userA + ", 'raw-token-value', now() + interval '1 hour')", code: "23514"},
		{name: "one live TOTP factor per user", setup: []string{insertUserA,
			"INSERT INTO user_mfa_factors (id, user_id, factor_type, encrypted_secret, encryption_key_version) VALUES (uuidv7(), " + userA + ", 'totp', '\\x00112233445566778899aabbccddeeff', 1)"},
			stmt: "INSERT INTO user_mfa_factors (id, user_id, factor_type, encrypted_secret, encryption_key_version) VALUES (uuidv7(), " + userA + ", 'totp', '\\x00112233445566778899aabbccddeeff', 1)", code: "23505"},

		// audit logs
		{name: "app can append audit", stmt: "INSERT INTO audit_logs (id, action) VALUES (uuidv7(), 'user.created')"},
		{name: "audit action format", stmt: "INSERT INTO audit_logs (id, action) VALUES (uuidv7(), 'Created User')", code: "23514"},
		{name: "app cannot update audit", setup: []string{"INSERT INTO audit_logs (id, action) VALUES (uuidv7(), 'user.created')"},
			stmt: "UPDATE audit_logs SET action = 'user.deleted'", code: "42501"},
		{name: "app cannot delete audit", setup: []string{"INSERT INTO audit_logs (id, action) VALUES (uuidv7(), 'user.created')"},
			stmt: "DELETE FROM audit_logs", code: "42501"},
		{name: "owner cannot update audit", owner: true, setup: []string{"INSERT INTO audit_logs (id, action) VALUES (uuidv7(), 'user.created')"},
			stmt: "UPDATE audit_logs SET action = 'user.deleted'", code: "42501"},

		// outbox and idempotency
		{name: "sent outbox row needs sent_at",
			stmt: "INSERT INTO outbox_emails (id, event_type, dedup_key, recipient, encrypted_payload, encryption_key_version, status) VALUES (uuidv7(), 'email.verify', 'k1', 'a@example.com', '\\x00', 1, 'sent')", code: "23514"},
		{name: "outbox dedup key unique", setup: []string{
			"INSERT INTO outbox_emails (id, event_type, dedup_key, recipient, encrypted_payload, encryption_key_version) VALUES (uuidv7(), 'email.verify', 'k1', 'a@example.com', '\\x00', 1)"},
			stmt: "INSERT INTO outbox_emails (id, event_type, dedup_key, recipient, encrypted_payload, encryption_key_version) VALUES (uuidv7(), 'email.verify', 'k1', 'a@example.com', '\\x00', 1)", code: "23505"},
		{name: "idempotency body needs status",
			stmt: "INSERT INTO idempotency_records (id, scope_key, idempotency_key, request_hash, response_body, expires_at) VALUES (uuidv7(), 'signup', 'key-0123456789abcdef', decode(repeat('00', 32), 'hex'), '{}', now() + interval '1 day')", code: "23514"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := app
			if c.owner {
				conn = owner
			}
			runCase(t, conn, c)
		})
	}
}

func runCase(t *testing.T, conn *pgx.Conn, c dbCase) {
	t.Helper()
	ctx := context.Background()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)

	for _, s := range c.setup {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatalf("setup %q: %v", s, err)
		}
	}
	_, err = tx.Exec(ctx, c.stmt)
	if c.code == "" {
		if err != nil {
			t.Fatalf("want success, got %v", err)
		}
		return
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("want SQLSTATE %s, got %v", c.code, err)
	}
	if pgErr.Code != c.code {
		t.Fatalf("want SQLSTATE %s, got %s: %s", c.code, pgErr.Code, pgErr.Message)
	}
}

func TestUpdatedAtTriggerRunsForAppRole(t *testing.T) {
	testenv.LockSchema(t, false)
	ctx := context.Background()
	app := connect(t, testenv.DatabaseURL(t))
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "INSERT INTO users (id, email, password_hash, full_name, created_at, updated_at) VALUES ("+userA+", 'a@example.com', "+hash+", 'A', '2020-01-01', '2020-01-01')"); err != nil {
		t.Fatal(err)
	}
	var changed bool
	if err := tx.QueryRow(ctx, "UPDATE users SET full_name = 'B' WHERE id = "+userA+" RETURNING updated_at > '2020-01-02'").Scan(&changed); err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("updated_at not maintained by trigger")
	}
}

func TestSeedData(t *testing.T) {
	testenv.LockSchema(t, false)
	ctx := context.Background()
	app := connect(t, testenv.DatabaseURL(t))

	scopesOf := func(role string) []string {
		rows, err := app.Query(ctx, `
			SELECT s.name FROM role_scopes rs
			JOIN roles r ON r.id = rs.role_id JOIN scopes s ON s.id = rs.scope_id
			WHERE r.name = $1 ORDER BY s.name`, role)
		if err != nil {
			t.Fatal(err)
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return names
	}

	var all []string
	rows, err := app.Query(ctx, "SELECT name FROM scopes ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	all, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 14 {
		t.Fatalf("got %d scopes, want 14: %v", len(all), all)
	}
	if got := scopesOf("super_admin"); !slices.Equal(got, all) {
		t.Errorf("super_admin scopes = %v, want all", got)
	}
	if got := scopesOf("user"); !slices.Equal(got, []string{"users:delete:self", "users:read:self", "users:write:self"}) {
		t.Errorf("user scopes = %v", got)
	}
	admin := scopesOf("admin")
	for _, forbidden := range []string{"roles:create", "roles:update", "roles:delete", "roles:manage_permissions"} {
		if slices.Contains(admin, forbidden) {
			t.Errorf("admin must not have %s", forbidden)
		}
	}

	var system int
	if err := app.QueryRow(ctx, "SELECT count(*) FROM roles WHERE is_system").Scan(&system); err != nil || system != 3 {
		t.Errorf("system roles = %d, %v", system, err)
	}

	rows, err = app.Query(ctx, `
		SELECT g.name || '->' || r.name FROM role_grantable_roles x
		JOIN roles g ON g.id = x.grantor_role_id JOIN roles r ON r.id = x.grantable_role_id
		WHERE g.is_system AND r.is_system -- tests running in parallel add custom roles
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	pairs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"admin->user", "super_admin->admin", "super_admin->super_admin", "super_admin->user"}
	if !slices.Equal(pairs, want) {
		t.Errorf("delegation = %v, want %v", pairs, want)
	}

	var selfPrivileged int
	if err := app.QueryRow(ctx, "SELECT count(*) FROM scopes WHERE is_privileged AND action LIKE '%:self'").Scan(&selfPrivileged); err != nil || selfPrivileged != 0 {
		t.Errorf("self scopes marked privileged: %d, %v", selfPrivileged, err)
	}
}
