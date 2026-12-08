// Package testenv gives tests access to real local services. It loads the
// repository's .env once (process variables win) and skips the calling test
// when the needed TEST_* variable is unset, so `go test ./...` stays green on
// machines without PostgreSQL or Redis.
package testenv

import (
	"os"
	"sync"
	"testing"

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
