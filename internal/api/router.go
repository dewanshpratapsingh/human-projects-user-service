// Package api assembles the HTTP router: middleware chain, health
// endpoints and every module's routes.
package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"backend/internal/account"
	"backend/internal/admin"
	"backend/internal/auth"
	"backend/internal/idempotency"
	"backend/internal/middleware"
	"backend/internal/platform/cache"
	"backend/internal/platform/httpx"
	"backend/internal/platform/metrics"
	"backend/internal/platform/ratelimit"
	"backend/internal/rbac"
)

// Deps are the router's collaborators.
type Deps struct {
	Log            *slog.Logger
	DB             *pgxpool.Pool
	Redis          *redis.Client // optional dependency
	Tokens         *auth.TokenService
	Scopes         *rbac.ScopeResolver
	Auth           *auth.Handler
	Account        *account.Handler
	AdminUsers     *admin.Users
	AdminRoles     *admin.Roles
	AdminAudit     *admin.Audit
	MaxBodyBytes   int64
	TrustedProxies []string
	CORSOrigins    []string
	HSTS           bool
	Limiter        *ratelimit.Fallback // nil = rate limiting disabled
	GlobalLimit    middleware.RateLimitPolicy
	AuthLimit      middleware.RateLimitPolicy
	Metrics        *metrics.Metrics // nil: no metrics
}

// NewRouter returns the root handler.
//
// Middleware order (outermost first):
//
//	request id -> client ip -> recover -> access log -> metrics -> tracing ->
//	security headers -> CORS -> body limit -> rate limit -> [authn -> authz per route]
//
// Health endpoints are exempt from the global limit so probes never get 429;
// unmatched paths are limited (scanners).
func NewRouter(d Deps) (http.Handler, error) {
	clientIP, err := middleware.ClientIP(d.TrustedProxies)
	if err != nil {
		return nil, err
	}
	cors, err := middleware.CORS(d.CORSOrigins)
	if err != nil {
		return nil, err
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID(d.Log))
	r.Use(clientIP)
	r.Use(middleware.Recover)
	r.Use(middleware.AccessLog)
	r.Use(middleware.Metrics(d.Metrics))
	r.Use(middleware.Tracing)
	r.Use(middleware.SecurityHeaders(d.HSTS))
	r.Use(cors)
	r.Use(middleware.BodyLimit(d.MaxBodyBytes))
	r.Use(middleware.RateLimit(d.Limiter, exceptHealth(d.GlobalLimit)))
	r.NotFound(httpx.NotFound)
	r.MethodNotAllowed(httpx.MethodNotAllowed)

	h := health{db: d.DB, redis: d.Redis}
	r.Get("/healthz", h.live)
	r.Get("/readyz", h.ready)

	guard := middleware.NewGuard(middleware.Authenticate(d.Tokens, d.DB), rbac.NewAuthorizer(d.DB, d.Scopes)).WithMetrics(d.Metrics)
	idem := func(op string) func(http.Handler) http.Handler { return idempotency.Middleware(d.DB, op) }
	d.Auth.Routes(r, guard, middleware.RateLimit(d.Limiter, d.AuthLimit), idem)
	d.Account.Routes(r, guard)
	d.AdminUsers.Routes(r, guard)
	d.AdminRoles.Routes(r, guard)
	d.AdminAudit.Routes(r, guard)
	return r, nil
}

type health struct {
	db    *pgxpool.Pool
	redis *redis.Client
}

type healthResponse struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks,omitempty"`
}

// live: the process is up. No dependency checks, so a database outage
// never makes the orchestrator restart healthy pods.
func (h health) live(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}

// ready: PostgreSQL is required; Redis is reported but not gating, because
// the API degrades to PostgreSQL without it.
func (h health) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := map[string]string{"postgres": "ok", "redis": "ok"}
	status, code := "ok", http.StatusOK

	if err := h.db.Ping(ctx); err != nil {
		checks["postgres"] = "unavailable"
		status, code = "unavailable", http.StatusServiceUnavailable
	}
	if h.redis == nil || cache.Ping(ctx, h.redis, time.Second) != nil {
		checks["redis"] = "unavailable"
		if code == http.StatusOK {
			status = "degraded"
		}
	}
	httpx.WriteJSON(w, code, healthResponse{Status: status, Checks: checks})
}

// exceptHealth exempts the probe endpoints from p.
func exceptHealth(p middleware.RateLimitPolicy) middleware.RateLimitPolicy {
	key := p.Key
	p.Key = func(r *http.Request) string {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || key == nil {
			return ""
		}
		return key(r)
	}
	return p
}
