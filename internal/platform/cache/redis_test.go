package cache

import (
	"context"
	"strings"
	"testing"
	"time"

	"backend/internal/platform/config"
	"backend/internal/platform/testenv"
)

func TestNewRejectsBadURLWithoutLeaking(t *testing.T) {
	_, err := New(config.RedisConfig{URL: "http://:leaky-password@host"}, "test")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "leaky-password") {
		t.Fatalf("error leaks password: %v", err)
	}
}

func TestPingUnreachableFailsFast(t *testing.T) {
	c, err := New(config.RedisConfig{URL: "redis://127.0.0.1:1/0"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if err := Ping(context.Background(), c, 300*time.Millisecond); err == nil {
		t.Fatal("expected ping to fail")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("ping took %v; should fail fast", time.Since(start))
	}
}

func TestLiveRoundTrip(t *testing.T) {
	c, err := New(config.RedisConfig{URL: config.Secret(testenv.RedisURL(t))}, "backend-test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	if err := Ping(ctx, c, time.Second); err != nil {
		t.Fatal(err)
	}
	key := "test:cache:" + t.Name()
	if err := c.Set(ctx, key, "v", 5*time.Second).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Del(context.Background(), key) })
	got, err := c.Get(ctx, key).Result()
	if err != nil || got != "v" {
		t.Fatalf("get = %q, %v", got, err)
	}
	ttl, err := c.TTL(ctx, key).Result()
	if err != nil || ttl <= 0 || ttl > 5*time.Second {
		t.Fatalf("ttl = %v, %v", ttl, err)
	}
}
