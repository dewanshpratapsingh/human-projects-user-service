package api_test

// Stage 19: observability. Exit criteria: metric and trace assertions, and
// behaviour during Redis and PostgreSQL outages.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"backend/internal/api"
	"backend/internal/auth"
	"backend/internal/mfa"
	"backend/internal/platform/config"
	"backend/internal/platform/testenv"
)

// scrape returns the metrics exposition text.
func (e *env) scrape() string {
	e.t.Helper()
	rec := httptest.NewRecorder()
	e.metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != http.StatusOK {
		e.t.Fatalf("metrics: %d", rec.Code)
	}
	return rec.Body.String()
}

// metric returns the value of the series whose line starts with series.
func metric(text, series string) float64 {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, series+" ") {
			v, _ := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(l, series)), 64)
			return v
		}
	}
	return -1
}

var uuidRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func TestMetrics(t *testing.T) {
	e := newMFAEnv(t)
	s := e.account("met", "metrics-password-1") // signup + successful sign-in
	expect(t, e.signin("met", "wrong-password-9", "mobile"), http.StatusUnauthorized, "")
	expect(t, e.do("GET", "/v1/nope/"+e.email("met"), nil, nil), http.StatusNotFound, "")
	expect(t, e.do("GET", "/v1/admin/users", nil, bearer(s.str("access_token"))), http.StatusForbidden, "")
	expect(t, e.do("GET", "/v1/users/me", nil, bearer(s.str("access_token"))), http.StatusOK, "")
	expect(t, e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": "nope"}, nil), http.StatusUnauthorized, "")

	m := e.scrape()
	checks := map[string]func(float64) bool{
		`http_requests_total{method="POST",route="/v1/auth/signin",status_class="2xx"}`: func(v float64) bool { return v >= 1 },
		`http_requests_total{method="POST",route="/v1/auth/signin",status_class="4xx"}`: func(v float64) bool { return v == 1 },
		`http_requests_total{method="GET",route="unmatched",status_class="4xx"}`:        func(v float64) bool { return v == 1 },
		`http_request_duration_seconds_count{method="GET",route="/v1/users/me"}`:        func(v float64) bool { return v == 1 },
		`auth_signin_total{result="success"}`:                                           func(v float64) bool { return v == 1 },
		`auth_signin_total{result="invalid_credentials"}`:                               func(v float64) bool { return v == 1 },
		`auth_refresh_total{result="invalid"}`:                                          func(v float64) bool { return v == 1 },
		`authz_denied_total{reason="insufficient_scope"}`:                               func(v float64) bool { return v == 1 },
		`db_query_duration_seconds_count{query="GetAuthState"}`:                         func(v float64) bool { return v >= 2 },
		`db_pool_max_connections`:                                                       func(v float64) bool { return v > 0 },
		`ratelimit_decisions_total{decision="allowed",policy="auth"}`:                   func(v float64) bool { return v >= 3 },
		`http_requests_in_flight`:                                                       func(v float64) bool { return v == 0 },
	}
	for series, ok := range checks {
		if v := metric(m, series); !ok(v) {
			t.Errorf("%s = %v", series, v)
		}
	}
	// Bounded labels: no raw paths, e-mails, user ids or tokens.
	for _, leak := range []string{"/v1/nope", e.domain, s.str("access_token")[:20]} {
		if strings.Contains(m, leak) {
			t.Errorf("metrics contain %q", leak)
		}
	}
	if id := uuidRe.FindString(m); id != "" {
		t.Errorf("metrics contain an id: %s", id)
	}
	// The metrics endpoint is not served on the public API.
	expect(t, e.do("GET", "/metrics", nil, nil), http.StatusNotFound, "")
}

func TestTracing(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTracerProvider(prevTP); otel.SetTextMapPropagator(prevProp) })

	e := newMFAEnv(t)
	s := e.account("trc", "tracing-password-1")
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	r := e.do("GET", "/v1/users/me", nil, with(bearer(s.str("access_token")), "traceparent", "00-"+traceID+"-00f067aa0ba902b7-01"))
	expect(t, r, http.StatusOK, "")

	var server sdktrace.ReadOnlySpan
	dbSpans := map[string]bool{}
	for _, sp := range rec.Ended() {
		if sp.SpanContext().TraceID().String() != traceID {
			continue
		}
		if sp.Name() == "GET /v1/users/me" {
			server = sp
		}
		if strings.HasPrefix(sp.Name(), "db ") {
			dbSpans[sp.Name()] = true
			for _, a := range sp.Attributes() {
				v := a.Value.String()
				if strings.Contains(v, e.domain) || strings.Contains(v, "SELECT") || strings.Contains(v, "$1") {
					t.Errorf("db span %s attribute %s=%q leaks SQL or data", sp.Name(), a.Key, v)
				}
			}
		}
	}
	if server == nil {
		t.Fatalf("no server span continuing the incoming trace; spans: %d", len(rec.Ended()))
	}
	if server.Parent().SpanID().String() != "00f067aa0ba902b7" {
		t.Errorf("server span parent = %s", server.Parent().SpanID())
	}
	attrs := map[string]string{}
	for _, a := range server.Attributes() {
		attrs[string(a.Key)] = a.Value.String()
	}
	if attrs["http.route"] != "/v1/users/me" || attrs["http.response.status_code"] != "200" || attrs["request.id"] != r.header.Get("X-Request-Id") {
		t.Errorf("server span attributes: %v", attrs)
	}
	for _, want := range []string{"db GetAuthState", "db GetUserByID"} {
		if !dbSpans[want] {
			t.Errorf("missing span %q; have %v", want, dbSpans)
		}
	}
}

// Redis is not required: with it unreachable the API keeps serving (scope
// cache and rate limiter fall back) and reports itself degraded.
func TestRedisOutage(t *testing.T) {
	e := newEnvWith(t, map[string]string{"_REDIS": "dead", "RATE_LIMIT_AUTH_PER_MINUTE": "1000"})
	s := e.account("rdo", "redis-outage-pass-1")
	expect(t, e.do("GET", "/v1/users/me", nil, bearer(s.str("access_token"))), http.StatusOK, "")
	ready := e.do("GET", "/readyz", nil, nil)
	if ready.status != http.StatusOK || ready.str("status") != "degraded" {
		t.Fatalf("readyz: %d %s", ready.status, ready.raw)
	}
	m := e.scrape()
	if v := metric(m, `scope_cache_total{result="error"}`); v < 1 {
		t.Errorf("scope cache errors = %v", v)
	}
	if v := metric(m, `ratelimit_decisions_total{decision="degraded",policy="auth"}`); v < 1 {
		t.Errorf("degraded rate-limit decisions = %v", v)
	}
}

// PostgreSQL is required: with it unreachable the API answers 503 (never a
// 500 or an allow) and is not ready, but stays alive.
func TestPostgresOutage(t *testing.T) {
	testenv.LockSchema(t, false)
	cfg, err := config.LoadFrom(map[string]string{
		"DATABASE_URL":             "postgres://nobody:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=1",
		"REDIS_URL":                testenv.RedisURL(t),
		"PASSWORD_HASH_MEMORY_KIB": "19456", "PASSWORD_HASH_ITERATIONS": "2", "PASSWORD_HASH_PARALLELISM": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(context.Background(), cfg.Database.URL.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	keys, _ := auth.GenerateKeyring("pgdown")
	enc, _ := mfa.GenerateKeyring(1)
	h, err := api.NewHandler(api.AppDeps{Config: cfg, DB: pool, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Keys: keys, EncryptionKeys: enc})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	e := &env{t: t, srv: srv}

	if r := e.do("GET", "/healthz", nil, nil); r.status != http.StatusOK {
		t.Fatalf("healthz: %d", r.status)
	}
	if r := e.do("GET", "/readyz", nil, nil); r.status != http.StatusServiceUnavailable || r.str("status") != "unavailable" {
		t.Fatalf("readyz: %d %s", r.status, r.raw)
	}
	expect(t, e.do("POST", "/v1/auth/signup", map[string]string{"email": "a@example.test", "password": "outage-pass-123", "full_name": "A"}, nil),
		http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
	expect(t, e.do("POST", "/v1/auth/signin", map[string]string{"email": "a@example.test", "password": "outage-pass-123", "client_type": "mobile"}, nil),
		http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
}
