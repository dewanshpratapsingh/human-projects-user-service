package middleware_test

// Security tests for the request pipeline, written before the middleware.
// No live services: rate limiting uses the in-process limiter.

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"backend/internal/middleware"
	"backend/internal/platform/httpx"
	"backend/internal/platform/ratelimit"
)

func ok(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

// ---------------------------------------------------------------- client IP

func TestClientIPTrustedProxies(t *testing.T) {
	mw, err := middleware.ClientIP([]string{"10.0.0.0/8", "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	var got netip.Addr
	h := mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = httpx.ClientIP(r) }))

	cases := []struct {
		name, peer string
		xff        []string
		want       string
	}{
		{"direct client, no header", "203.0.113.5:1234", nil, "203.0.113.5"},
		{"untrusted peer cannot spoof", "203.0.113.5:1234", []string{"1.2.3.4"}, "203.0.113.5"},
		{"one trusted proxy", "10.1.1.1:80", []string{"198.51.100.7"}, "198.51.100.7"},
		{"client-prepended spoof is ignored", "10.1.1.1:80", []string{"1.2.3.4, 198.51.100.7"}, "198.51.100.7"},
		{"chain of trusted proxies", "10.1.1.1:80", []string{"198.51.100.7, 192.0.2.1, 10.2.2.2"}, "198.51.100.7"},
		{"multiple header lines are joined", "10.1.1.1:80", []string{"1.2.3.4", "198.51.100.7"}, "198.51.100.7"},
		{"garbage stops the walk at the last trusted hop", "10.1.1.1:80", []string{"198.51.100.7, not-an-ip"}, "10.1.1.1"},
		{"all hops trusted", "10.1.1.1:80", []string{"10.3.3.3"}, "10.3.3.3"},
		{"ipv4-mapped ipv6 peer", "[::ffff:203.0.113.9]:1", nil, "203.0.113.9"},
		{"ipv6 with zone is stripped", "10.1.1.1:80", []string{"fe80::1%eth0"}, "fe80::1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.peer
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if got.String() != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
	if _, err := middleware.ClientIP([]string{"nonsense"}); err == nil {
		t.Fatal("invalid proxy accepted")
	}
}

// ---------------------------------------------------------------- headers

func TestSecurityHeaders(t *testing.T) {
	for _, hsts := range []bool{false, true} {
		rec := httptest.NewRecorder()
		middleware.SecurityHeaders(hsts)(http.HandlerFunc(ok)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		h := rec.Header()
		for k, want := range map[string]string{
			"X-Content-Type-Options":  "nosniff",
			"X-Frame-Options":         "DENY",
			"Referrer-Policy":         "no-referrer",
			"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
			"Cache-Control":           "no-store",
		} {
			if h.Get(k) != want {
				t.Errorf("%s = %q, want %q", k, h.Get(k), want)
			}
		}
		if got := h.Get("Strict-Transport-Security") != ""; got != hsts {
			t.Errorf("HSTS present = %v, want %v", got, hsts)
		}
	}
}

// ---------------------------------------------------------------- CORS

func TestCORS(t *testing.T) {
	cors, err := middleware.CORS([]string{"https://app.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	h := cors(http.HandlerFunc(ok))
	do := func(method, origin string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/v1/auth/refresh", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	rec := do(http.MethodPost, "https://app.example.test", nil)
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.test" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("allowed origin not echoed: %v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
		t.Fatal("Vary: Origin missing")
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Expose-Headers"), "X-Request-Id") {
		t.Fatal("expose headers missing")
	}

	for _, bad := range []string{"https://evil.example", "https://app.example.test.evil.example", "null", "http://app.example.test"} {
		rec := do(http.MethodPost, bad, nil)
		if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("%s got CORS headers", bad)
		}
		if rec.Code != http.StatusNoContent {
			t.Fatalf("non-preflight request from %s must still reach the handler", bad)
		}
	}

	pre := map[string]string{"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type, x-csrf-token"}
	rec = do(http.MethodOptions, "https://app.example.test", pre)
	if rec.Code != http.StatusNoContent || !strings.Contains(rec.Header().Get("Access-Control-Allow-Methods"), "POST") ||
		!strings.Contains(strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers")), "x-csrf-token") ||
		rec.Header().Get("Access-Control-Max-Age") == "" {
		t.Fatalf("preflight: %d %v", rec.Code, rec.Header())
	}
	rec = do(http.MethodOptions, "https://evil.example", pre)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("rejected preflight: %d %v", rec.Code, rec.Header())
	}
	// A plain OPTIONS without preflight headers is not swallowed.
	if rec := do(http.MethodOptions, "https://app.example.test", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("plain OPTIONS: %d", rec.Code)
	}

	if _, err := middleware.CORS([]string{"*"}); err == nil {
		t.Fatal("wildcard origin accepted")
	}
}

// ---------------------------------------------------------------- logging

func TestAccessLogRedactsAndRecordsPanics(t *testing.T) {
	var buf bytes.Buffer
	base := slog.New(slog.NewJSONHandler(&buf, nil))
	h := middleware.RequestID(base)(middleware.Recover(middleware.AccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			panic("kaboom")
		}
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("short"))
	}))))

	r := httptest.NewRequest(http.MethodGet, "/v1/x?token=supersecretvalue&email=a@b.c", nil)
	r.Header.Set("Authorization", "Bearer supersecretbearer")
	r.Header.Set("Cookie", "__Secure-refresh_token=supersecretcookie")
	h.ServeHTTP(httptest.NewRecorder(), r)
	out := buf.String()
	for _, secret := range []string{"supersecretvalue", "supersecretbearer", "supersecretcookie", "a@b.c"} {
		if strings.Contains(out, secret) {
			t.Fatalf("access log leaked %q: %s", secret, out)
		}
	}
	for _, want := range []string{`"status":418`, `"path":"/v1/x"`, `"request_id"`, `"duration_ms"`, `"bytes":5`} {
		if !strings.Contains(out, want) {
			t.Fatalf("access log missing %s: %s", want, out)
		}
	}

	buf.Reset()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(buf.String(), `"status":500`) {
		t.Fatalf("panic not logged as 500: %d %s", rec.Code, buf.String())
	}
}

// ---------------------------------------------------------------- rate limiting

type failingLimiter struct{}

func (failingLimiter) Allow(context.Context, string, ratelimit.Limit) (ratelimit.Result, error) {
	return ratelimit.Result{}, errors.New("redis down")
}

func limiterFor(t *testing.T, primary ratelimit.Limiter, maxKeys int) *ratelimit.Fallback {
	t.Helper()
	return ratelimit.NewFallback(primary, ratelimit.NewLocal(maxKeys), slog.New(slog.DiscardHandler))
}

func hit(h http.Handler, ip string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/auth/signin", nil)
	r.RemoteAddr = ip + ":1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestRateLimitPerClientIP(t *testing.T) {
	p := middleware.RateLimitPolicy{Name: "auth", Limit: ratelimit.PerMinute(3), Key: middleware.KeyByClientIP}
	h := middleware.RateLimit(limiterFor(t, nil, 100), p)(http.HandlerFunc(ok))
	for i := range 3 {
		if rec := hit(h, "203.0.113.1"); rec.Code != http.StatusNoContent || rec.Header().Get("RateLimit-Limit") != "3" {
			t.Fatalf("request %d: %d %v", i, rec.Code, rec.Header())
		}
	}
	rec := hit(h, "203.0.113.1")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" ||
		!strings.Contains(rec.Body.String(), `"code":"RATE_LIMITED"`) {
		t.Fatalf("4th request: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if rec := hit(h, "203.0.113.2"); rec.Code != http.StatusNoContent {
		t.Fatalf("other client limited: %d", rec.Code)
	}
	// IPv6 clients are keyed by /64, so rotating the interface id does not help.
	for i := range 3 {
		hit(h, "[2001:db8:1:2::"+string(rune('a'+i))+"]")
	}
	if rec := hit(h, "[2001:db8:1:2::ffff]"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("ipv6 /64 not shared: %d", rec.Code)
	}
}

func TestRateLimitFallsBackToLocalWhenRedisFails(t *testing.T) {
	p := middleware.RateLimitPolicy{Name: "api", Limit: ratelimit.PerMinute(2), Key: middleware.KeyByClientIP}
	h := middleware.RateLimit(limiterFor(t, failingLimiter{}, 100), p)(http.HandlerFunc(ok))
	hit(h, "203.0.113.1")
	hit(h, "203.0.113.1")
	if rec := hit(h, "203.0.113.1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("local fallback did not limit: %d", rec.Code)
	}
}

func TestAuthPoliciesFailClosedWhenFallbackExhausted(t *testing.T) {
	lim := limiterFor(t, failingLimiter{}, 2) // room for two clients only
	auth := middleware.RateLimitPolicy{Name: "auth", Limit: ratelimit.PerMinute(100), Key: middleware.KeyByClientIP,
		FailClosed: true, Emergency: ratelimit.PerMinute(1000)}
	api := middleware.RateLimitPolicy{Name: "api", Limit: ratelimit.PerMinute(100), Key: middleware.KeyByClientIP}
	ha := middleware.RateLimit(lim, auth)(http.HandlerFunc(ok))
	hp := middleware.RateLimit(lim, api)(http.HandlerFunc(ok))

	hit(ha, "203.0.113.1") // + emergency bucket = table full
	if rec := hit(ha, "203.0.113.2"); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("auth with exhausted fallback: %d", rec.Code)
	}
	if rec := hit(hp, "203.0.113.3"); rec.Code != http.StatusNoContent {
		t.Fatalf("non-auth policy must fail open: %d", rec.Code)
	}

	// Emergency per-instance budget for auth while Redis is down.
	lim = limiterFor(t, failingLimiter{}, 1000)
	auth.Emergency = ratelimit.PerMinute(2)
	ha = middleware.RateLimit(lim, auth)(http.HandlerFunc(ok))
	hit(ha, "203.0.113.1")
	hit(ha, "203.0.113.2")
	if rec := hit(ha, "203.0.113.3"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("emergency budget not enforced: %d", rec.Code)
	}
}

func TestRateLimitDisabledIsNoop(t *testing.T) {
	p := middleware.RateLimitPolicy{Name: "x", Limit: ratelimit.PerMinute(1), Key: middleware.KeyByClientIP}
	h := middleware.RateLimit(nil, p)(http.HandlerFunc(ok))
	for range 5 {
		if rec := hit(h, "203.0.113.1"); rec.Code != http.StatusNoContent {
			t.Fatal("disabled limiter limited")
		}
	}
}
