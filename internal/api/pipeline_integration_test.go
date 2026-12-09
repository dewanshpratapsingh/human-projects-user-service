package api_test

// The assembled middleware chain over real HTTP: headers, CORS, client IP
// and rate limiting (in-process limiter; the Redis limiter is covered in
// internal/platform/ratelimit).

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"

	"backend/internal/rbac"
)

func TestPipelineHeadersAndCORS(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/healthz", nil, nil)
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Cache-Control":          "no-store",
	} {
		if r.header.Get(k) != want {
			t.Errorf("%s = %q", k, r.header.Get(k))
		}
	}
	if r.header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS outside deployed environments")
	}
	if r.header.Get("X-Request-Id") == "" {
		t.Error("request id missing")
	}

	pre := map[string]string{"Origin": origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type,x-csrf-token"}
	r = e.do("OPTIONS", "/v1/auth/refresh", nil, pre)
	if r.status != http.StatusNoContent || r.header.Get("Access-Control-Allow-Origin") != origin ||
		r.header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("preflight: %d %v", r.status, r.header)
	}
	pre["Origin"] = "https://evil.example"
	if r = e.do("OPTIONS", "/v1/auth/refresh", nil, pre); r.header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("disallowed origin got CORS headers")
	}
	// Errors carry CORS and security headers too (they come from outer middleware).
	r = e.do("GET", "/v1/nope", nil, map[string]string{"Origin": origin})
	if r.status != http.StatusNotFound || r.header.Get("Access-Control-Allow-Origin") != origin || r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("404 headers: %v", r.header)
	}
}

func TestAuthRateLimitPerIPIgnoresSpoofedForwardedFor(t *testing.T) {
	e := newEnvWith(t, map[string]string{"RATE_LIMIT_AUTH_PER_MINUTE": "3"}) // no trusted proxies
	for i := range 3 {
		r := e.do("POST", "/v1/auth/signin", map[string]string{"email": e.email("x"), "password": "whatever-123", "client_type": "mobile"},
			map[string]string{"X-Forwarded-For": "198.51.100." + strconv.Itoa(i)})
		expect(t, r, http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
	}
	r := e.do("POST", "/v1/auth/signup", map[string]string{"email": e.email("y"), "password": "whatever-123", "full_name": "Y"},
		map[string]string{"X-Forwarded-For": "198.51.100.99"})
	expect(t, r, http.StatusTooManyRequests, "RATE_LIMITED")
	if r.header.Get("Retry-After") == "" || r.header.Get("RateLimit-Remaining") != "0" {
		t.Fatalf("headers: %v", r.header)
	}
	// Authenticated endpoints are not subject to the auth limit.
	expect(t, e.do("POST", "/v1/auth/logout", nil, nil), http.StatusUnauthorized, "AUTH_TOKEN_MISSING")
}

func TestSigninThrottlePerAccountAcrossIPs(t *testing.T) {
	e := newEnvWith(t, map[string]string{
		"RATE_LIMIT_AUTH_PER_MINUTE":           "100",
		"RATE_LIMIT_SIGNIN_ACCOUNT_PER_MINUTE": "2",
		"HTTP_TRUSTED_PROXIES":                 "127.0.0.1,::1",
	})
	expect(t, e.signup("acct", "right-password-1"), http.StatusAccepted, "")
	from := func(i int) map[string]string {
		return map[string]string{"X-Forwarded-For": "203.0.113." + strconv.Itoa(i)}
	}
	body := func(local string) map[string]string {
		return map[string]string{"email": e.email(local), "password": "wrong-password-1", "client_type": "mobile"}
	}

	// Existing and unknown accounts are throttled identically (no enumeration).
	for _, local := range []string{"acct", "nobody"} {
		expect(t, e.do("POST", "/v1/auth/signin", body(local), from(1)), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
		expect(t, e.do("POST", "/v1/auth/signin", body(local), from(2)), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
		r := e.do("POST", "/v1/auth/signin", body(local), from(3))
		expect(t, r, http.StatusTooManyRequests, "RATE_LIMITED")
		if s, _ := strconv.Atoi(r.header.Get("Retry-After")); s < 1 || s > 60 {
			t.Fatalf("Retry-After = %q", r.header.Get("Retry-After"))
		}
	}
	// The key is the normalized address: case changes do not reset it.
	b := body("acct")
	b["email"] = "ACCT@" + e.domain
	expect(t, e.do("POST", "/v1/auth/signin", b, from(4)), http.StatusTooManyRequests, "RATE_LIMITED")
	// Other accounts are unaffected.
	expect(t, e.signin("other", "wrong-password-1", "mobile"), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
}

func TestHealthIsNotRateLimited(t *testing.T) {
	e := newEnvWith(t, map[string]string{"RATE_LIMIT_GLOBAL_PER_MINUTE": "1"})
	for range 5 {
		if r := e.do("GET", "/healthz", nil, nil); r.status != http.StatusOK {
			t.Fatalf("healthz limited: %d", r.status)
		}
	}
	expect(t, e.do("GET", "/v1/nope", nil, nil), http.StatusNotFound, "NOT_FOUND")
	expect(t, e.do("GET", "/v1/nope", nil, nil), http.StatusTooManyRequests, "RATE_LIMITED")
}

// Every route the application serves has an authorization policy at the
// same method and path (routes are mounted from their policies).
func TestEveryRouteHasAPolicy(t *testing.T) {
	h := newEnv(t).handler
	byRoute := map[string]string{}
	for _, p := range rbac.Policies() {
		byRoute[p.Method+" "+p.Path] = p.Operation
	}
	n := 0
	err := chi.Walk(h.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		n++
		if _, ok := byRoute[method+" "+route]; !ok {
			t.Errorf("%s %s has no policy", method, route)
		}
		return nil
	})
	if err != nil || n < 7 {
		t.Fatalf("walked %d routes: %v", n, err)
	}
}
