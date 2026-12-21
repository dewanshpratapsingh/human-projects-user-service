package ratelimit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"backend/internal/platform/ratelimit"
	"backend/internal/platform/testenv"
)

func TestLocalGCRA(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := ratelimit.NewLocal(10)
	l.SetClock(func() time.Time { return now })
	lim := ratelimit.Limit{Rate: 3, Period: time.Minute, Burst: 3}

	for i := range 3 {
		r, err := l.Allow(context.Background(), "k", lim)
		if err != nil || !r.Allowed || r.Remaining != 2-i {
			t.Fatalf("burst %d: %+v %v", i, r, err)
		}
	}
	r, _ := l.Allow(context.Background(), "k", lim)
	if r.Allowed || r.RetryAfter != 20*time.Second {
		t.Fatalf("over limit: %+v", r)
	}
	now = now.Add(20 * time.Second) // one emission interval
	if r, _ := l.Allow(context.Background(), "k", lim); !r.Allowed || r.Remaining != 0 {
		t.Fatalf("after refill: %+v", r)
	}
	if r, _ := l.Allow(context.Background(), "k", lim); r.Allowed {
		t.Fatal("refilled more than one token")
	}
}

func TestLocalIsBounded(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := ratelimit.NewLocal(2)
	l.SetClock(func() time.Time { return now })
	lim := ratelimit.PerMinute(10)
	l.Allow(context.Background(), "a", lim)
	l.Allow(context.Background(), "b", lim)
	if _, err := l.Allow(context.Background(), "c", lim); !errors.Is(err, ratelimit.ErrExhausted) {
		t.Fatalf("want ErrExhausted, got %v", err)
	}
	// Existing keys keep working; expired keys are swept to make room.
	if _, err := l.Allow(context.Background(), "a", lim); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := l.Allow(context.Background(), "c", lim); err != nil {
		t.Fatalf("expired keys not swept: %v", err)
	}
}

func TestInvalidLimitIsRejected(t *testing.T) {
	l := ratelimit.NewLocal(10)
	if _, err := l.Allow(context.Background(), "k", ratelimit.Limit{}); err == nil {
		t.Fatal("zero limit accepted")
	}
}

// Two API instances share one Redis budget.
func TestRedisLimiterIsDistributed(t *testing.T) {
	opt, err := redis.ParseURL(testenv.RedisURL(t))
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })
	prefix := "test-" + uuid.NewString()[:8]
	a, b := ratelimit.NewRedis(rdb, prefix), ratelimit.NewRedis(rdb, prefix)
	t.Cleanup(func() {
		keys, _ := rdb.Keys(context.Background(), prefix+":*").Result()
		if len(keys) > 0 {
			rdb.Del(context.Background(), keys...)
		}
	})

	lim := ratelimit.PerMinute(4)
	ctx := context.Background()
	for i := range 4 {
		l := a
		if i%2 == 1 {
			l = b
		}
		r, err := l.Allow(ctx, "ip:203.0.113.1", lim)
		if err != nil || !r.Allowed || r.Remaining != 3-i {
			t.Fatalf("request %d: %+v %v", i, r, err)
		}
	}
	r, err := b.Allow(ctx, "ip:203.0.113.1", lim)
	if err != nil || r.Allowed || r.RetryAfter <= 0 || r.RetryAfter > 15*time.Second {
		t.Fatalf("5th request: %+v %v", r, err)
	}
	ttl, err := rdb.PTTL(ctx, prefix+":ip:203.0.113.1").Result()
	if err != nil || ttl <= 0 || ttl > time.Minute {
		t.Fatalf("key must expire: ttl=%v err=%v", ttl, err)
	}
}
