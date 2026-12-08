package database

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/platform/config"
	"backend/internal/platform/testenv"
)

func testDBConfig(t *testing.T) config.DatabaseConfig {
	t.Helper()
	return config.DatabaseConfig{
		URL:                    config.Secret(testenv.DatabaseURL(t)),
		MaxConns:               4,
		MinConns:               0,
		MaxConnLifetime:        time.Hour,
		MaxConnIdleTime:        time.Minute,
		ConnectTimeout:         5 * time.Second,
		StatementTimeout:       30 * time.Second,
		LockTimeout:            5 * time.Second,
		IdleInTxSessionTimeout: time.Minute,
	}
}

func openTestPool(t *testing.T, cfg config.DatabaseConfig) *pgxpool.Pool {
	t.Helper()
	pool, err := Open(context.Background(), cfg, "backend-test")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestOpenAppliesSessionSettings(t *testing.T) {
	pool := openTestPool(t, testDBConfig(t))
	ctx := context.Background()

	version, num, err := ServerVersion(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s", version)
	if num < MinServerVersionNum {
		t.Errorf("server version %s is below the supported minimum 18.0", version)
	}

	settings := map[string]string{
		"timezone":                            "UTC",
		"statement_timeout":                   "30s",
		"lock_timeout":                        "5s",
		"idle_in_transaction_session_timeout": "1min",
		"application_name":                    "backend-test",
	}
	for name, want := range settings {
		var got string
		if err := pool.QueryRow(ctx, "SELECT current_setting($1)", name).Scan(&got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestOpenRejectsBadURLWithoutLeaking(t *testing.T) {
	cfg := testDBConfig(t)
	cfg.URL = "postgres://user:leaky-password@%zz/db"
	_, err := Open(context.Background(), cfg, "backend-test")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "leaky-password") {
		t.Fatalf("error leaks password: %v", err)
	}
}

func TestStatementTimeoutEnforced(t *testing.T) {
	cfg := testDBConfig(t)
	cfg.StatementTimeout = 100 * time.Millisecond
	cfg.LockTimeout = 50 * time.Millisecond
	pool := openTestPool(t, cfg)

	_, err := pool.Exec(context.Background(), "SELECT pg_sleep(2)")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" { // query_canceled
		t.Fatalf("want statement timeout (57014), got %v", err)
	}
}

// Temp tables are per connection, so these tests pin one pooled connection.
func withConn(t *testing.T, fn func(ctx context.Context, conn *pgxpool.Conn)) {
	t.Helper()
	pool := openTestPool(t, testDBConfig(t))
	ctx := context.Background()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "CREATE TEMP TABLE items (id int PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	fn(ctx, conn)
}

func count(t *testing.T, ctx context.Context, conn *pgxpool.Conn) int {
	t.Helper()
	var n int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM items").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWithTxLiveCommitAndRollback(t *testing.T) {
	withConn(t, func(ctx context.Context, conn *pgxpool.Conn) {
		err := WithTx(ctx, conn, TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "INSERT INTO items VALUES (1), (2)")
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if n := count(t, ctx, conn); n != 2 {
			t.Fatalf("after commit: %d rows, want 2", n)
		}

		err = WithTx(ctx, conn, TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "INSERT INTO items VALUES (3)"); err != nil {
				return err
			}
			return errBoom
		})
		if !errors.Is(err, errBoom) {
			t.Fatalf("err = %v", err)
		}
		if n := count(t, ctx, conn); n != 2 {
			t.Fatalf("after rollback: %d rows, want 2", n)
		}
	})
}

func TestWithTxLivePanicRollsBack(t *testing.T) {
	withConn(t, func(ctx context.Context, conn *pgxpool.Conn) {
		func() {
			defer func() { _ = recover() }()
			_ = WithTx(ctx, conn, TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, "INSERT INTO items VALUES (9)"); err != nil {
					return err
				}
				panic("kaboom")
			})
		}()
		if n := count(t, ctx, conn); n != 0 {
			t.Fatalf("panic left %d rows", n)
		}
		// The connection must be usable again (no open transaction).
		if _, err := conn.Exec(ctx, "SELECT 1"); err != nil {
			t.Fatalf("connection unusable after panic: %v", err)
		}
	})
}

func TestWithTxLiveRollbackAfterCancel(t *testing.T) {
	withConn(t, func(ctx context.Context, conn *pgxpool.Conn) {
		cctx, cancel := context.WithCancel(ctx)
		err := WithTx(cctx, conn, TxOptions{}, func(c context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(c, "INSERT INTO items VALUES (5)"); err != nil {
				return err
			}
			cancel()
			return c.Err()
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if n := count(t, ctx, conn); n != 0 {
			t.Fatalf("cancelled tx left %d rows", n)
		}
	})
}

// PostgreSQL allows read-only transactions to write temporary tables, so
// this checks the transaction mode and a write to a permanent relation.
func TestWithTxLiveReadOnly(t *testing.T) {
	pool := openTestPool(t, testDBConfig(t))
	var mode string
	err := WithTx(context.Background(), pool, TxOptions{ReadOnly: true}, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SHOW transaction_read_only").Scan(&mode); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "CREATE TABLE should_not_exist (id int)")
		return err
	})
	if mode != "on" {
		t.Fatalf("transaction_read_only = %q, want on", mode)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25006" { // read_only_sql_transaction
		t.Fatalf("want read-only violation, got %v", err)
	}
}

func TestWithTxLiveIsolationLevel(t *testing.T) {
	pool := openTestPool(t, testDBConfig(t))
	var level string
	err := WithTx(context.Background(), pool, TxOptions{IsoLevel: pgx.Serializable}, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SHOW transaction_isolation").Scan(&level)
	})
	if err != nil {
		t.Fatal(err)
	}
	if level != "serializable" {
		t.Fatalf("isolation = %q, want serializable", level)
	}
}
