// Command worker delivers outbox e-mail and runs periodic clean-up.
//
// Run one or more replicas next to the API (set OUTBOX_WORKER_IN_API=false
// on the API then, or keep both: workers coordinate through
// FOR UPDATE SKIP LOCKED leases). It stops gracefully on SIGINT/SIGTERM.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"backend/internal/maintenance"
	"backend/internal/mfa"
	"backend/internal/outbox"
	"backend/internal/platform/buildinfo"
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
		fmt.Fprintln(os.Stderr, "worker: startup failed:")
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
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
		Level: cfg.Log.Level, Format: cfg.Log.Format, Service: cfg.ServiceName + "-worker", Env: string(cfg.Env),
	})
	if err != nil {
		return err
	}
	slog.SetDefault(log)
	log.Info("starting", slog.String("version", buildinfo.Version), slog.String("commit", buildinfo.Commit))

	shutdownTracing, err := telemetry.Setup(ctx, cfg, cfg.ServiceName+"-worker")
	if err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = shutdownTracing(sctx)
	}()
	m := metrics.New()

	db, err := database.Open(ctx, cfg.Database, cfg.ServiceName+"-worker", &database.QueryTracer{Observe: m.DBQuery})
	if err != nil {
		return err
	}
	defer db.Close()
	m.RegisterPool(db)

	if cfg.Encryption.KeysDir == "" {
		return errors.New("ENCRYPTION_KEYS_DIR is required: the worker must decrypt payloads sealed by the API")
	}
	keys, err := mfa.LoadKeyring(cfg.Encryption.KeysDir, cfg.Encryption.ActiveKeyVersion)
	if err != nil {
		return err
	}
	sender, err := outbox.SenderFromConfig(cfg.Mail)
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	if cfg.HTTP.MetricsPort != 0 {
		wg.Add(1)
		go func() { defer wg.Done(); httpserver.ServeMetrics(ctx, cfg.HTTP.MetricsPort, m.Handler(), log) }()
	}
	if sender == nil {
		log.Warn("MAIL_PROVIDER=none: e-mail stays in the outbox until a provider is configured")
	} else {
		w := outbox.NewWorker(db, keys, sender, outbox.WorkerConfigFrom(cfg), log).WithMetrics(m)
		wg.Add(1)
		go func() { defer wg.Done(); _ = w.Run(ctx) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); maintenance.Run(ctx, db, time.Hour, log) }()

	log.Info("worker running", slog.String("mail_provider", cfg.Mail.Provider))
	<-ctx.Done()
	wg.Wait()
	log.Info("worker stopped")
	return nil
}
