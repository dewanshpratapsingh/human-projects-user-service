// Package testenv gives tests access to real local services. It loads the
// repository's .env once (process variables win) and skips the calling test
// when the needed TEST_* variable is unset, so `go test ./...` stays green on
// machines without PostgreSQL or Redis.
package testenv

import (
	"context"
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
		conn.Close(ctx)
		t.Fatalf("testenv: %s: %v", fn, err)
	}
	// Closing the session releases the lock.
	t.Cleanup(func() { conn.Close(context.Background()) })
}
