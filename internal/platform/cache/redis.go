// Package cache owns the Redis client. Redis is never authoritative: it
// holds the versioned authorization cache and distributed rate-limit
// counters, and the API keeps serving (from PostgreSQL) when it is down.
package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"backend/internal/platform/config"
)

// Client timeouts are short on purpose: a slow cache must not slow requests.
const (
	dialTimeout  = 2 * time.Second
	readTimeout  = 500 * time.Millisecond
	writeTimeout = 500 * time.Millisecond
	poolTimeout  = time.Second
)

// New builds a client from cfg. It does not contact Redis, so the API can
// start while Redis is unavailable; use Ping to check health.
func New(cfg config.RedisConfig, appName string) (*redis.Client, error) {
	opt, err := redis.ParseURL(cfg.URL.Reveal())
	if err != nil {
		// Not wrapped: parse errors can echo the URL, which may hold a password.
		return nil, errors.New("cache: REDIS_URL could not be parsed")
	}
	opt.ClientName = appName
	opt.DialTimeout = dialTimeout
	opt.ReadTimeout = readTimeout
	opt.WriteTimeout = writeTimeout
	opt.PoolTimeout = poolTimeout
	opt.MaxRetries = 1
	return redis.NewClient(opt), nil
}

// Ping checks connectivity with a bounded wait.
func Ping(ctx context.Context, c *redis.Client, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := c.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("cache: ping: %w", err)
	}
	return nil
}
