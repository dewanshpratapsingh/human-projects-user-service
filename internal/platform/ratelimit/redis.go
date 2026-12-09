package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// gcraScript runs GCRA atomically in Redis using the server clock, so
// instances with skewed clocks share one consistent budget. Times are in
// microseconds. Returns {allowed, remaining, retry_after_us, reset_after_us}.
var gcraScript = redis.NewScript(`
local emission  = tonumber(ARGV[1])
local tolerance = tonumber(ARGV[2])
local t   = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])
local tat = tonumber(redis.call('GET', KEYS[1]) or now)
if tat < now then tat = now end
local new_tat  = tat + emission
local allow_at = new_tat - tolerance
if now < allow_at then
  return {0, 0, allow_at - now, tat - now}
end
redis.call('SET', KEYS[1], new_tat, 'PX', math.ceil((new_tat - now) / 1000))
return {1, math.floor((tolerance - (new_tat - now)) / emission), 0, new_tat - now}
`)

// Redis is the distributed limiter shared by every API instance.
type Redis struct {
	rdb    *redis.Client
	prefix string
}

// NewRedis returns a limiter storing keys as prefix:key.
func NewRedis(rdb *redis.Client, prefix string) *Redis { return &Redis{rdb: rdb, prefix: prefix} }

// Allow implements Limiter.
func (r *Redis) Allow(ctx context.Context, key string, l Limit) (Result, error) {
	if err := checkLimit(l); err != nil {
		return Result{}, err
	}
	vals, err := gcraScript.Run(ctx, r.rdb, []string{r.prefix + ":" + key},
		l.emission().Microseconds(), l.tolerance().Microseconds()).Int64Slice()
	if err != nil {
		return Result{}, fmt.Errorf("ratelimit: redis: %w", err)
	}
	if len(vals) != 4 {
		return Result{}, fmt.Errorf("ratelimit: redis: unexpected reply length %d", len(vals))
	}
	return Result{
		Allowed:    vals[0] == 1,
		Limit:      l.Burst,
		Remaining:  int(vals[1]),
		RetryAfter: time.Duration(vals[2]) * time.Microsecond,
		ResetAfter: time.Duration(vals[3]) * time.Microsecond,
	}, nil
}
