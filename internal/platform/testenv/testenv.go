// Package testenv gives tests access to real local services. It loads the
// repository's .env once (process variables win) and skips the calling test
// when the needed TEST_* variable is unset, so `go test ./...` stays green on
// machines without PostgreSQL or Redis.
package testenv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"backend/internal/platform/config"
)

var loadOnce sync.Once

func load(t testing.TB) {
	t.Helper()
	loadOnce.Do(func() {
		path, err := config.FindRepoFile(".env")
		if err != nil {
			return
		}
		if _, err := config.LoadDotEnv(path); err != nil {
			t.Logf("testenv: %v", err)
		}
	})
}

// Require returns the value of the named variable or skips the test.
func Require(t testing.TB, name string) string {
	t.Helper()
	load(t)
	v := os.Getenv(name)
	if v == "" {
		t.Skipf("%s not set; skipping test that needs a live service", name)
	}
	return v
}

// DatabaseURL returns TEST_DATABASE_URL (app role, backend_test database).
func DatabaseURL(t testing.TB) string { return Require(t, "TEST_DATABASE_URL") }

// RedisURL returns TEST_REDIS_URL.
func RedisURL(t testing.TB) string { return Require(t, "TEST_REDIS_URL") }

// MigrateURL returns TEST_MIGRATE_DATABASE_URL (owner role, backend_test).
func MigrateURL(t testing.TB) string { return Require(t, "TEST_MIGRATE_DATABASE_URL") }

// schemaLockKey is the advisory lock that coordinates test packages
// sharing backend_test: schema-changing tests hold it exclusively, tests
// that only need the migrated schema hold it shared.
const schemaLockKey int64 = 0x7465737473636865 // "testsche"

// LockSchema takes the shared test-schema lock until the test ends. With
// exclusive=true no other test package can use the schema meanwhile.
// go test runs packages in parallel processes, so this is a database lock.
func LockSchema(t testing.TB, exclusive bool) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, DatabaseURL(t))
	if err != nil {
		t.Fatalf("testenv: connect for schema lock: %v", err)
	}
	fn := "pg_advisory_lock_shared"
	if exclusive {
		fn = "pg_advisory_lock"
	}
	if _, err := conn.Exec(ctx, "SELECT "+fn+"($1)", schemaLockKey); err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("testenv: %s: %v", fn, err)
	}
	// Closing the session releases the lock.
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
}

// UniqueDomain returns an e-mail domain unique to this test run, so tests
// that commit data can find (and remove) exactly what they created.
func UniqueDomain(t testing.TB) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return "t" + hex.EncodeToString(b[:]) + ".svc-test.example"
}

// CleanupUsers registers a cleanup that deletes, as the owner role, every
// user whose e-mail ends in "@"+domain and everything that references them
// (audit rows, refresh tokens, sessions, MFA, roles). The app role cannot
// hard-delete users or audit rows, by design.
func CleanupUsers(t testing.TB, domain string) {
	t.Helper()
	ownerURL := MigrateURL(t)
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, ownerURL)
		if err != nil {
			t.Logf("cleanup: %v", err)
			return
		}
		defer conn.Close(ctx)
		users := `(SELECT id FROM users WHERE email LIKE '%@' || $1)`
		sessions := `(SELECT id FROM auth_sessions WHERE user_id IN ` + users + `)`
		for _, stmt := range []string{
			"DELETE FROM audit_logs WHERE actor_id IN " + users + " OR target_id IN " + users + " OR target_id IN " + sessions,
			"DELETE FROM audit_logs WHERE target_id IN (SELECT id FROM outbox_emails WHERE recipient LIKE '%@' || $1)",
			"DELETE FROM outbox_emails WHERE recipient LIKE '%@' || $1",
			"DELETE FROM refresh_tokens WHERE user_id IN " + users,
			"DELETE FROM email_verification_tokens WHERE user_id IN " + users,
			"DELETE FROM password_reset_tokens WHERE user_id IN " + users,
			"DELETE FROM auth_sessions WHERE user_id IN " + users,
			"DELETE FROM mfa_recovery_codes WHERE factor_id IN (SELECT id FROM user_mfa_factors WHERE user_id IN " + users + ")",
			"DELETE FROM user_mfa_factors WHERE user_id IN " + users,
			"DELETE FROM user_roles WHERE user_id IN " + users,
			"DELETE FROM users WHERE email LIKE '%@' || $1",
		} {
			if _, err := conn.Exec(ctx, stmt, domain); err != nil {
				t.Logf("cleanup %q: %v", stmt, err)
			}
		}
	})
}
