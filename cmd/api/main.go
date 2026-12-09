// Command api runs the HTTP API server.
//
// Stage 8: loads configuration and JWT keys, connects to PostgreSQL
// (required) and Redis (optional, reported). The router, middleware and
// graceful shutdown are wired in later stages (see docs/PLAN.md).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"backend/internal/auth"
	"backend/internal/platform/cache"
	"backend/internal/platform/config"
	"backend/internal/platform/database"
	"backend/internal/platform/logger"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx); err != nil {
		// Config and connection errors never contain secret values.
		fmt.Fprintln(os.Stderr, "api: startup failed:")
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	// Local development only: deployed environments set APP_ENV in the
	// process environment and never ship a .env file.
	if env := config.Environment(os.Getenv("APP_ENV")); !env.IsDeployed() {
		if _, err := config.LoadDotEnv(".env"); err != nil {
			return err
		}
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	log, err := logger.New(os.Stdout, logger.Options{
		Level:   cfg.Log.Level,
		Format:  cfg.Log.Format,
		Service: cfg.ServiceName,
		Env:     string(cfg.Env),
	})
	if err != nil {
		return err
	}
	slog.SetDefault(log)
	log.Info("configuration loaded", slog.Any("config", cfg))

	db, err := database.Open(ctx, cfg.Database, cfg.ServiceName)
	if err != nil {
		return err
	}
	defer db.Close()

	version, num, err := database.ServerVersion(ctx, db)
	if err != nil {
		return err
	}
	if num < database.MinServerVersionNum {
		return fmt.Errorf("database: PostgreSQL %s is not supported; 18.0 or newer is required", version)
	}
	log.Info("database connected", slog.String("server_version", version))

	rdb, err := cache.New(cfg.Redis, cfg.ServiceName)
	if err != nil {
		return err
	}
	defer rdb.Close()
	if err := cache.Ping(ctx, rdb, time.Second); err != nil {
		// Redis is not authoritative; the API degrades to PostgreSQL.
		log.Warn("redis unavailable; continuing without cache", slog.String("error", err.Error()))
	} else {
		log.Info("redis connected")
	}

	keys, ephemeral, err := auth.KeyringFromConfig(cfg.JWT.ActiveKID, cfg.JWT.PrivateKeyPath, cfg.JWT.PublicKeysDir)
	if err != nil {
		return err
	}
	if ephemeral {
		log.Warn("using an ephemeral JWT signing key: tokens will not survive a restart; run `go run ./cmd/admin jwt-keygen`")
	}
	tokens, err := auth.NewTokenService(keys, auth.TokenConfig{
		Issuer:          cfg.JWT.Issuer,
		AccessAudience:  cfg.JWT.AccessAudience,
		RefreshAudience: cfg.JWT.RefreshAudience,
		MFAAudience:     cfg.JWT.MFAAudience,
		AccessTTL:       cfg.JWT.AccessTTL,
		RefreshTTL:      cfg.JWT.RefreshTTL,
		MFAChallengeTTL: cfg.JWT.MFAChallengeTTL,
	})
	if err != nil {
		return err
	}
	_ = tokens // used by the auth handlers from Stage 10
	log.Info("jwt keys loaded", slog.String("active_kid", keys.ActiveKID()), slog.Any("accepted_kids", keys.KIDs()))

	log.Warn("HTTP server not implemented yet (Stage 8)")
	return nil
}
