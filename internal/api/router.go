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

	"backend/internal/auth"
	"backend/internal/middleware"
	"backend/internal/platform/cache"
	"backend/internal/platform/httpx"
)

// Deps are the router's collaborators.
type Deps struct {
	Log          *slog.Logger
	DB           *pgxpool.Pool
	Redis        *redis.Client // optional dependency
	Tokens       *auth.TokenService
	Auth         *auth.Handler
	MaxBodyBytes int64
}

// NewRouter returns the root handler.
//
// Middleware order (outermost first). Stage 11 inserts client IP, logging,
// tracing, security headers, CORS and rate limiting at the marked point.
//
//	request id -> recover -> [stage 11] -> body limit -> routes (-> authn per route)
func NewRouter(d Deps) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID(d.Log))
	r.Use(middleware.Recover)
	r.Use(middleware.BodyLimit(d.MaxBodyBytes))
	r.NotFound(httpx.NotFound)
	r.MethodNotAllowed(httpx.MethodNotAllowed)

	h := health{db: d.DB, redis: d.Redis}
	r.Get("/healthz", h.live)
	r.Get("/readyz", h.ready)

	authn := middleware.Authenticate(d.Tokens, d.DB)
	d.Auth.Routes(r, authn)
	return r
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
