package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"backend/internal/auth"
	"backend/internal/platform/config"
	"backend/internal/user"
)

// AppDeps are the process-level resources the application is built from.
// cmd/api and the end-to-end tests use the same constructor.
type AppDeps struct {
	Config *config.Config
	DB     *pgxpool.Pool
	Redis  *redis.Client
	Log    *slog.Logger
	Keys   *auth.Keyring
	Breach auth.BreachChecker // nil disables screening
}

// NewHandler wires every service and returns the root HTTP handler.
func NewHandler(d AppDeps) (http.Handler, error) {
	if d.Config == nil || d.DB == nil || d.Log == nil || d.Keys == nil {
		return nil, errors.New("api: config, db, log and keys are required")
	}
	cfg := d.Config

	tokens, err := auth.NewTokenService(d.Keys, auth.TokenConfig{
		Issuer:          cfg.JWT.Issuer,
		AccessAudience:  cfg.JWT.AccessAudience,
		RefreshAudience: cfg.JWT.RefreshAudience,
		MFAAudience:     cfg.JWT.MFAAudience,
		AccessTTL:       cfg.JWT.AccessTTL,
		RefreshTTL:      cfg.JWT.RefreshTTL,
		MFAChallengeTTL: cfg.JWT.MFAChallengeTTL,
	})
	if err != nil {
		return nil, err
	}
	hasher, err := auth.NewHasher(cfg.Password.MemoryKiB, cfg.Password.Iterations, cfg.Password.Parallelism, cfg.Password.MaxConcurrent)
	if err != nil {
		return nil, err
	}
	csrf, err := auth.NewCSRF([]byte(cfg.Cookie.CSRFSecret.Reveal()))
	if err != nil {
		return nil, err
	}

	users := user.NewService(d.DB)
	sessions := auth.NewSessions(d.DB, tokens)
	authSvc := auth.NewService(d.DB, users, hasher, sessions, tokens, d.Breach, d.Log)
	authHandler := auth.NewHandler(authSvc, csrf,
		auth.CookieSettings{Domain: cfg.Cookie.Domain, Secure: cfg.Cookie.Secure},
		cfg.HTTP.CORSAllowedOrigins, cfg.HTTP.MaxRequestBodyBytes)

	return NewRouter(Deps{
		Log: d.Log, DB: d.DB, Redis: d.Redis, Tokens: tokens,
		Auth: authHandler, MaxBodyBytes: cfg.HTTP.MaxRequestBodyBytes,
	}), nil
}
