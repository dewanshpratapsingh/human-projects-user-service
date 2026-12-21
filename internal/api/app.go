package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"backend/internal/account"
	"backend/internal/admin"
	"backend/internal/auth"
	"backend/internal/mail"
	"backend/internal/mfa"
	"backend/internal/middleware"
	"backend/internal/outbox"
	"backend/internal/platform/config"
	"backend/internal/platform/metrics"
	"backend/internal/platform/ratelimit"
	"backend/internal/rbac"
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
	// EncryptionKeys seal TOTP secrets. nil: a random key (development and
	// tests only; config validation requires real keys when deployed).
	EncryptionKeys *mfa.Keyring
	Mailer         mail.Mailer      // nil: the transactional outbox (production)
	Clock          func() time.Time // nil: time.Now (TOTP time-steps)
	Metrics        *metrics.Metrics // nil: no metrics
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
	encKeys := d.EncryptionKeys
	if encKeys == nil {
		if encKeys, err = mfa.GenerateKeyring(1); err != nil {
			return nil, err
		}
	}
	mailer := d.Mailer
	if mailer == nil {
		mailer = outbox.NewMailer(encKeys)
	}
	authSvc.WithMailer(mailer)
	var codeThrottle mfa.Throttle

	rl := cfg.RateLimit
	var limiter *ratelimit.Fallback
	if rl.Enabled {
		var primary ratelimit.Limiter
		if d.Redis != nil {
			primary = ratelimit.NewRedis(d.Redis, cfg.ServiceName)
		}
		limiter = ratelimit.NewFallback(primary, ratelimit.NewLocal(rl.LocalMaxKeys), d.Log)
		throttle := signinThrottle{l: limiter, limit: ratelimit.PerMinute(rl.SigninAccountPerMinute)}
		authSvc.WithSigninThrottle(throttle)
		codeThrottle = throttle
	}
	mfaSvc := mfa.NewService(d.DB, encKeys, cfg.MFAIssuer, d.Clock, codeThrottle)
	authSvc.WithSecondFactor(mfaSvc, mfa.ErrInvalidCode)
	authHandler := auth.NewHandler(authSvc, csrf,
		auth.CookieSettings{Domain: cfg.Cookie.Domain, Secure: cfg.Cookie.Secure},
		cfg.HTTP.CORSAllowedOrigins, cfg.HTTP.MaxRequestBodyBytes)
	authHandler.WithMetrics(d.Metrics)

	return NewRouter(Deps{
		Log: d.Log, DB: d.DB, Redis: d.Redis, Tokens: tokens,
		Scopes:  rbac.NewScopeResolver(d.DB, d.Redis, d.Log, rbac.ResolverOptions{Metrics: d.Metrics}),
		Metrics: d.Metrics,
		Auth:    authHandler, MaxBodyBytes: cfg.HTTP.MaxRequestBodyBytes,
		Account:        account.NewHandler(users, authSvc, mfaSvc, authHandler.ClearCookies, cfg.HTTP.MaxRequestBodyBytes),
		AdminUsers:     admin.NewUsers(users, cfg.HTTP.MaxRequestBodyBytes),
		AdminRoles:     admin.NewRoles(rbac.NewRoles(d.DB), users, cfg.HTTP.MaxRequestBodyBytes),
		AdminAudit:     admin.NewAudit(d.DB),
		TrustedProxies: cfg.HTTP.TrustedProxies, CORSOrigins: cfg.HTTP.CORSAllowedOrigins,
		HSTS: cfg.Env.IsDeployed(), Limiter: limiter,
		GlobalLimit: middleware.RateLimitPolicy{
			Name: "global", Limit: ratelimit.PerMinute(rl.GlobalPerMinute), Key: middleware.KeyByClientIP,
			Metrics: d.Metrics,
		},
		AuthLimit: middleware.RateLimitPolicy{
			Name: "auth", Limit: ratelimit.PerMinute(rl.AuthPerMinute), Key: middleware.KeyByClientIP,
			FailClosed: true, Emergency: ratelimit.PerMinute(rl.AuthEmergencyPerMinute),
			Metrics: d.Metrics,
		},
	})
}

// signinThrottle limits sign-in attempts per normalized e-mail. The key is
// a hash so addresses never appear in Redis.
type signinThrottle struct {
	l     *ratelimit.Fallback
	limit ratelimit.Limit
}

func (t signinThrottle) AllowSignin(ctx context.Context, email string) error {
	// Lookups are case-insensitive (citext), so the key must be too.
	sum := sha256.Sum256([]byte(strings.ToLower(email)))
	res, err := t.l.Allow(ctx, "rl:signin_account:"+hex.EncodeToString(sum[:16]), t.limit)
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return &auth.ThrottledError{Unavailable: true} // fail closed
	case !res.Allowed:
		return &auth.ThrottledError{RetryAfter: res.RetryAfter}
	}
	return nil
}
