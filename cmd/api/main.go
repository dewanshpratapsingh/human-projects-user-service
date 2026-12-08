// Command api runs the HTTP API server.
//
// Stage 2: loads and validates configuration and sets up logging. The
// database, router and graceful shutdown are wired in later stages
// (see docs/PLAN.md).
package main

import (
	"fmt"
	"log/slog"
	"os"

	"backend/internal/platform/config"
	"backend/internal/platform/logger"
)

func main() {
	if err := run(); err != nil {
		// Config errors never contain secret values (see config.Validate).
		fmt.Fprintln(os.Stderr, "api: startup failed:")
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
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
	log.Warn("HTTP server not implemented yet (Stage 2)")
	return nil
}
