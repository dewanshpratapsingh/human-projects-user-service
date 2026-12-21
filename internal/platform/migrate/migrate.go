// Package migrate runs the embedded goose migrations. It is used by
// cmd/migrate and by tests; the API binary never migrates on startup.
package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"backend/db/migrations"
)

// AppRoleEnv names the variable holding the role that receives grants.
const AppRoleEnv = "APP_DB_ROLE"

// DefaultAppRole is used when AppRoleEnv is unset.
const DefaultAppRole = "backend_app"

// lockID is the advisory-lock key that stops two migrators running at once.
const lockID int64 = 0x6261636b656e64 // "backend"

var identRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Options configures Open.
type Options struct {
	DatabaseURL string // migration-owner credentials, never the app role
	AppRole     string // role that receives grants; DefaultAppRole if empty
	Logger      *slog.Logger
	// LockTimeout bounds how long DDL waits for table locks, so a migration
	// never queues behind long transactions and blocks live traffic.
	LockTimeout time.Duration
}

// Runner wraps a goose provider and its database handle.
type Runner struct {
	*goose.Provider
	db *sql.DB
}

// Open validates options, connects and prepares the provider.
func Open(opts Options) (*Runner, error) {
	if opts.DatabaseURL == "" {
		return nil, errors.New("migrate: database URL is required")
	}
	if opts.AppRole == "" {
		opts.AppRole = DefaultAppRole
	}
	if !identRe.MatchString(opts.AppRole) {
		return nil, fmt.Errorf("migrate: %s must be a lowercase SQL identifier", AppRoleEnv)
	}
	if opts.LockTimeout <= 0 {
		opts.LockTimeout = 10 * time.Second
	}

	cc, err := pgx.ParseConfig(opts.DatabaseURL)
	if err != nil {
		// Not wrapped: parse errors can echo the URL.
		return nil, errors.New("migrate: database URL could not be parsed")
	}
	cc.RuntimeParams["application_name"] = "backend-migrate"
	cc.RuntimeParams["timezone"] = "UTC"
	cc.RuntimeParams["lock_timeout"] = fmt.Sprint(opts.LockTimeout.Milliseconds())
	// The grants migration reads the role from this session setting and
	// quotes it with format('%I'); the regexp above is defence in depth.
	cc.RuntimeParams["backend.app_role"] = opts.AppRole
	db := stdlib.OpenDB(*cc)
	db.SetMaxOpenConns(2)

	locker, err := lock.NewPostgresSessionLocker(lock.WithLockID(lockID))
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: locker: %w", err)
	}
	popts := []goose.ProviderOption{goose.WithSessionLocker(locker)}
	if opts.Logger != nil {
		popts = append(popts, goose.WithSlog(opts.Logger))
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, popts...)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Runner{Provider: p, db: db}, nil
}

// Ping checks the connection.
func (r *Runner) Ping(ctx context.Context) error { return r.db.PingContext(ctx) }

// Close releases the provider and its connections.
func (r *Runner) Close() error { return r.Provider.Close() }
