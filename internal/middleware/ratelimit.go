package middleware

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
	"backend/internal/platform/metrics"
	"backend/internal/platform/ratelimit"
)

// RateLimitPolicy is one limit applied to a group of routes.
type RateLimitPolicy struct {
	Name  string
	Limit ratelimit.Limit
	// Key identifies the caller; "" skips limiting for the request.
	Key func(*http.Request) string
	// FailClosed rejects requests (503) when the limiter cannot decide:
	// used for authentication endpoints, where unlimited guessing is worse
	// than a short outage.
	FailClosed bool
	// Emergency is a per-instance budget for the whole policy, enforced
	// only while Redis is unavailable (FailClosed policies). Zero = none.
	Emergency ratelimit.Limit
	// Metrics receives decisions (optional).
	Metrics *metrics.Metrics
}

// KeyByClientIP keys by client address; IPv6 clients by their /64,
// because one subscriber usually controls a whole /64.
func KeyByClientIP(r *http.Request) string {
	ip := httpx.ClientIP(r)
	if !ip.IsValid() {
		return ""
	}
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// RateLimit enforces p. A nil limiter (RATE_LIMIT_ENABLED=false) is a no-op.
func RateLimit(l *ratelimit.Fallback, p RateLimitPolicy) func(http.Handler) http.Handler {
	if l == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := p.Key(r)
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}
			ctx := r.Context()
			res, err := l.Allow(ctx, "rl:"+p.Name+":"+key, p.Limit)
			if err == nil && res.Allowed && res.Degraded && p.FailClosed && p.Emergency.Valid() {
				var em ratelimit.Result
				em, err = l.AllowLocal(ctx, "rl-emergency:"+p.Name, p.Emergency)
				if err == nil && !em.Allowed {
					err = ratelimit.ErrExhausted
				}
			}
			if err != nil {
				if ctx.Err() != nil {
					return // client went away
				}
				if !errors.Is(err, ratelimit.ErrExhausted) {
					logger.FromContext(ctx).Error("rate limiter failed", slog.String("policy", p.Name), slog.String("error", err.Error()))
				}
				if p.FailClosed {
					p.Metrics.RateLimit(p.Name, "failed_closed")
					w.Header().Set("Retry-After", "30")
					httpx.WriteProblem(w, r, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable,
						"Service temporarily unavailable", "")
					return
				}
				p.Metrics.RateLimit(p.Name, "failed_open")
				next.ServeHTTP(w, r)
				return
			}

			h := w.Header()
			h.Set("RateLimit-Limit", strconv.Itoa(res.Limit))
			h.Set("RateLimit-Remaining", strconv.Itoa(max(res.Remaining, 0)))
			h.Set("RateLimit-Reset", strconv.Itoa(ceilSeconds(res.ResetAfter)))
			if !res.Allowed {
				h.Set("Retry-After", strconv.Itoa(max(ceilSeconds(res.RetryAfter), 1)))
				p.Metrics.RateLimit(p.Name, "limited")
				httpx.WriteProblem(w, r, http.StatusTooManyRequests, httpx.CodeRateLimited, "Too many requests", "")
				return
			}
			if res.Degraded {
				p.Metrics.RateLimit(p.Name, "degraded")
			} else {
				p.Metrics.RateLimit(p.Name, "allowed")
			}
			next.ServeHTTP(w, r)
		})
	}
}

func ceilSeconds(d time.Duration) int { return int(math.Ceil(d.Seconds())) }
