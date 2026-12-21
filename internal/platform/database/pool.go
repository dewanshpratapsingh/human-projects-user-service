// Package database owns the PostgreSQL connection pool and the transaction
// helper every service uses for multi-statement work.
package database

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/platform/config"
)

// MinServerVersionNum is the lowest PostgreSQL server_version_num the
// application supports (18.0).
const MinServerVersionNum = 180000

// Open creates a pool from cfg, applies per-connection session limits and
// verifies connectivity. Errors never include the connection string.
func Open(ctx context.Context, cfg config.DatabaseConfig, appName string, tracer ...pgx.QueryTracer) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(cfg.URL.Reveal())
	if err != nil {
		// Deliberately not wrapped: parse errors can echo the URL.
		return nil, errors.New("database: DATABASE_URL could not be parsed")
	}

	pc.MaxConns = cfg.MaxConns
	pc.MinConns = cfg.MinConns
	pc.MaxConnLifetime = cfg.MaxConnLifetime
	pc.MaxConnLifetimeJitter = cfg.MaxConnLifetime / 10
	pc.MaxConnIdleTime = cfg.MaxConnIdleTime
	pc.HealthCheckPeriod = 30 * time.Second
	pc.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	if len(tracer) > 0 && tracer[0] != nil {
		pc.ConnConfig.Tracer = tracer[0]
	}

	rp := pc.ConnConfig.RuntimeParams
	rp["application_name"] = appName
	rp["timezone"] = "UTC"
	rp["statement_timeout"] = millis(cfg.StatementTimeout)
	rp["lock_timeout"] = millis(cfg.LockTimeout)
	rp["idle_in_transaction_session_timeout"] = millis(cfg.IdleInTxSessionTimeout)

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("database: create pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: ping: %w", err)
	}
	return pool, nil
}

// ServerVersion returns the server's version string and numeric version.
func ServerVersion(ctx context.Context, pool *pgxpool.Pool) (string, int, error) {
	var version, num string
	err := pool.QueryRow(ctx,
		"SELECT current_setting('server_version'), current_setting('server_version_num')",
	).Scan(&version, &num)
	if err != nil {
		return "", 0, fmt.Errorf("database: server version: %w", err)
	}
	n, err := strconv.Atoi(num)
	if err != nil {
		return "", 0, fmt.Errorf("database: server_version_num %q: %w", num, err)
	}
	return version, n, nil
}

// Ping checks connectivity with a bounded wait, for readiness probes.
func Ping(ctx context.Context, pool *pgxpool.Pool, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return pool.Ping(ctx)
}

func millis(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10)
}
