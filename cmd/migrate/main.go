// Command migrate applies database schema migrations.
//
// It runs as its own deployment step with migration-owner credentials
// (MIGRATE_DATABASE_URL), never on API startup. An advisory lock prevents
// two migrators from running at once.
//
//	migrate up              apply all pending migrations
//	migrate up-by-one       apply the next migration
//	migrate up-to VERSION   apply up to and including VERSION
//	migrate down            roll back the latest migration   (development/test only)
//	migrate down-to VERSION roll back to VERSION             (development/test only)
//	migrate status          list migrations and whether they are applied
//	migrate version         print the current version
//
// Environment: MIGRATE_DATABASE_URL (required), APP_DB_ROLE (default
// backend_app), APP_ENV, MIGRATE_LOCK_TIMEOUT (default 10s).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"text/tabwriter"
	"time"

	"backend/internal/platform/config"
	"backend/internal/platform/logger"
	"backend/internal/platform/migrate"
)

const usage = `usage: migrate <command> [version]

commands:
  up                 apply all pending migrations
  up-by-one          apply the next pending migration
  up-to VERSION      apply migrations up to VERSION
  down               roll back the latest migration (development/test only)
  down-to VERSION    roll back to VERSION (development/test only)
  status             show applied and pending migrations
  version            print the current schema version`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	env := config.Environment(os.Getenv("APP_ENV"))
	if !env.IsDeployed() {
		if _, err := config.LoadDotEnv(".env"); err != nil {
			return err
		}
		env = config.Environment(os.Getenv("APP_ENV"))
	}

	log, err := logger.New(os.Stderr, logger.Options{Level: "info", Format: "text", Service: "migrate", Env: string(env)})
	if err != nil {
		return err
	}

	lockTimeout := 10 * time.Second
	if v := os.Getenv("MIGRATE_LOCK_TIMEOUT"); v != "" {
		if lockTimeout, err = time.ParseDuration(v); err != nil {
			return fmt.Errorf("MIGRATE_LOCK_TIMEOUT: %w", err)
		}
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "down", "down-to":
		if env.IsDeployed() {
			return fmt.Errorf("%s is disabled in %s: ship a forward migration instead", cmd, env)
		}
	}

	r, err := migrate.Open(migrate.Options{
		DatabaseURL: os.Getenv("MIGRATE_DATABASE_URL"),
		AppRole:     os.Getenv(migrate.AppRoleEnv),
		Logger:      log,
		LockTimeout: lockTimeout,
	})
	if err != nil {
		return err
	}
	defer r.Close() //nolint:errcheck // closing the migration provider on exit

	switch cmd {
	case "up":
		res, err := r.Up(ctx)
		report(log, len(res))
		return err
	case "up-by-one":
		_, err := r.UpByOne(ctx)
		return err
	case "up-to":
		v, err := versionArg(rest)
		if err != nil {
			return err
		}
		res, err := r.UpTo(ctx, v)
		report(log, len(res))
		return err
	case "down":
		_, err := r.Down(ctx)
		return err
	case "down-to":
		v, err := versionArg(rest)
		if err != nil {
			return err
		}
		_, err = r.DownTo(ctx, v)
		return err
	case "status":
		return status(ctx, r)
	case "version":
		v, err := r.GetDBVersion(ctx)
		if err != nil {
			return err
		}
		fmt.Println(v)
		return nil
	default:
		return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}
}

func versionArg(rest []string) (int64, error) {
	if len(rest) != 1 {
		return 0, errors.New("a VERSION argument is required")
	}
	v, err := strconv.ParseInt(rest[0], 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid version %q", rest[0])
	}
	return v, nil
}

func report(log *slog.Logger, applied int) {
	if applied == 0 {
		log.Info("no pending migrations")
		return
	}
	log.Info("migrations applied", slog.Int("count", applied))
}

func status(ctx context.Context, r *migrate.Runner) error {
	list, err := r.Status(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "VERSION\tSTATE\tAPPLIED AT\tFILE")
	for _, s := range list {
		at := "-"
		if !s.AppliedAt.IsZero() {
			at = s.AppliedAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", s.Source.Version, s.State, at, s.Source.Path)
	}
	return w.Flush()
}
