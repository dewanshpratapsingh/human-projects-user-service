// Command api runs the HTTP API server.
//
// It loads configuration and JWT keys, connects to PostgreSQL
// (required) and Redis (optional, reported), and serves HTTP until
// SIGINT/SIGTERM, then shuts down gracefully.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"backend/internal/api"
	"backend/internal/auth"
	"backend/internal/maintenance"
	"backend/internal/mfa"
	"backend/internal/outbox"
	"backend/internal/platform/buildinfo"
	"backend/internal/platform/cache"
	"backend/internal/platform/config"
	"backend/internal/platform/database"
	"backend/internal/platform/httpserver"
	"backend/internal/platform/logger"
	"backend/internal/platform/metrics"
	"backend/internal/platform/telemetry"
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
	log.Info("configuration loaded", slog.String("version", buildinfo.Version), slog.String("commit", buildinfo.Commit), slog.Any("config", cfg))

	shutdownTracing, err := telemetry.Setup(ctx, cfg, cfg.ServiceName)
	if err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = shutdownTracing(sctx)
	}()
	m := metrics.New()

	db, err := database.Open(ctx, cfg.Database, cfg.ServiceName, &database.QueryTracer{Observe: m.DBQuery})
	if err != nil {
		return err
	}
	defer db.Close()
	m.RegisterPool(db)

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
	log.Info("jwt keys loaded", slog.String("active_kid", keys.ActiveKID()), slog.Any("accepted_kids", keys.KIDs()))
	if cfg.Cookie.CSRFSecret.Reveal() == "" {
		log.Warn("COOKIE_CSRF_SECRET not set: using a random one; web sessions need a new sign-in after restart")
	}

	var encKeys *mfa.Keyring
	if cfg.Encryption.KeysDir != "" {
		if encKeys, err = mfa.LoadKeyring(cfg.Encryption.KeysDir, cfg.Encryption.ActiveKeyVersion); err != nil {
			return err
		}
		log.Info("encryption keys loaded", slog.Int("active_version", encKeys.ActiveVersion()))
	} else {
		log.Warn("ENCRYPTION_KEYS_DIR not set: using an ephemeral key; MFA enrollments will not survive a restart; run `go run ./cmd/admin enc-keygen`")
	}

	var breach auth.BreachChecker
	if cfg.PasswordBreachCheck == "hibp" {
		breach = auth.NewHIBPChecker("")
	}

	// The worker must open what the API seals: use one keyring for both.
	handlerKeys := encKeys
	if handlerKeys == nil {
		if handlerKeys, err = mfa.GenerateKeyring(1); err != nil {
			return err
		}
	}

	handler, err := api.NewHandler(api.AppDeps{
		Config: cfg, DB: db, Redis: rdb, Log: log, Keys: keys, Breach: breach, EncryptionKeys: handlerKeys, Metrics: m,
	})
	if err != nil {
		return err
	}

	// Development convenience: deliver e-mail and clean up from this
	// process. Production may run cmd/worker instead (or as well).
	// Deferred in this order: cancel runs first, then the wait, so an early
	// return (e.g. the port is taken) still stops the goroutines.
	var wg sync.WaitGroup
	defer wg.Wait()
	bgCtx, cancelBg := context.WithCancel(ctx)
	defer cancelBg()
	if cfg.HTTP.MetricsPort != 0 {
		wg.Add(1)
		go func() { defer wg.Done(); httpserver.ServeMetrics(bgCtx, cfg.HTTP.MetricsPort, m.Handler(), log) }()
	}
	if cfg.Outbox.WorkerInAPI {
		if encKeys == nil {
			log.Warn("in-process outbox worker uses the ephemeral key: set ENCRYPTION_KEYS_DIR so cmd/worker can decrypt too")
		}
		sender, err := outbox.SenderFromConfig(cfg.Mail)
		if err != nil {
			return err
		}
		if sender == nil {
			log.Warn("MAIL_PROVIDER=none: e-mail stays in the outbox")
		} else {
			w := outbox.NewWorker(db, handlerKeys, sender, outbox.WorkerConfigFrom(cfg), log).WithMetrics(m)
			wg.Add(1)
			go func() { defer wg.Done(); _ = w.Run(bgCtx) }()
		}
		wg.Add(1)
		go func() { defer wg.Done(); maintenance.Run(bgCtx, db, time.Hour, log) }()
	}

	srv := httpserver.New(cfg.HTTP, handler, log)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", srv.Addr, err)
	}
	return httpserver.Serve(ctx, srv, ln, cfg.HTTP, log)
}
