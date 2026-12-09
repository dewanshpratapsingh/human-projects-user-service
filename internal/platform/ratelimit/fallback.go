package ratelimit

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

const (
	// primaryTimeout bounds how long a request waits on Redis.
	primaryTimeout = 100 * time.Millisecond
	// cooldown skips Redis after a failure so an outage does not add
	// primaryTimeout to every request.
	cooldown = 2 * time.Second
)

// Fallback uses the distributed limiter and, while it fails, the local
// one. Results from the local limiter are marked Degraded so callers can
// apply stricter policies (auth endpoints fail closed).
type Fallback struct {
	primary   Limiter // nil = local only
	local     *Local
	log       *slog.Logger
	skipUntil atomic.Int64 // unix nanos
	now       func() time.Time
}

// NewFallback combines a distributed primary (may be nil) with a local limiter.
func NewFallback(primary Limiter, local *Local, log *slog.Logger) *Fallback {
	return &Fallback{primary: primary, local: local, log: log, now: time.Now}
}

// Allow implements Limiter. ErrExhausted is returned only from the local path.
func (f *Fallback) Allow(ctx context.Context, key string, l Limit) (Result, error) {
	if f.primary != nil && f.now().UnixNano() >= f.skipUntil.Load() {
		pctx, cancel := context.WithTimeout(ctx, primaryTimeout)
		res, err := f.primary.Allow(pctx, key, l)
		cancel()
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		if err := checkLimit(l); err != nil {
			return Result{}, err
		}
		// Log once per cooldown window, not once per request.
		if f.skipUntil.Swap(f.now().Add(cooldown).UnixNano()) < f.now().UnixNano() {
			f.log.WarnContext(ctx, "rate limiter: redis unavailable, using local limiter", slog.String("error", err.Error()))
		}
	}
	return f.AllowLocal(ctx, key, l)
}

// AllowLocal decides with the local limiter only (per-instance budgets).
func (f *Fallback) AllowLocal(ctx context.Context, key string, l Limit) (Result, error) {
	res, err := f.local.Allow(ctx, key, l)
	res.Degraded = f.primary != nil
	return res, err
}
