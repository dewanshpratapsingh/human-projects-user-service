package api_test

// End-to-end tests: the real router, middleware and services over HTTP,
// against PostgreSQL 18. No external calls: breach screening is faked.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"backend/internal/api"
	"backend/internal/auth"
	"backend/internal/mail"
	"backend/internal/mfa"
	"backend/internal/platform/config"
	"backend/internal/platform/database"
	"backend/internal/platform/metrics"
	"backend/internal/platform/testenv"
	"backend/internal/store"
)

const origin = "https://app.example.test"

type fakeBreach struct{}

func (fakeBreach) IsBreached(_ context.Context, p string) (bool, error) {
	return p == "breached-password-1", nil
}

type env struct {
	t       *testing.T
	srv     *httptest.Server
	pool    *pgxpool.Pool
	q       *store.Queries
	domain  string
	handler http.Handler

	cleanRolesOnce sync.Once
	mail           *mail.Capture
	clock          *testClock
	keys           *mfa.Keyring
	metrics        *metrics.Metrics
}

// testClock is the app's clock in tests (TOTP time-steps).
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *testClock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

func newEnv(t *testing.T) *env { t.Helper(); return newEnvWith(t, nil) }

// newEnvWith overrides configuration variables.
func newEnvWith(t *testing.T, extra map[string]string) *env {
	t.Helper()
	// "_SCHEMA_LOCK": "exclusive" runs the test with no other test package
	// using the database (for invariants that count every row).
	testenv.LockSchema(t, extra["_SCHEMA_LOCK"] == "exclusive")
	domain := testenv.UniqueDomain(t)
	testenv.CleanupUsers(t, domain)

	vars := map[string]string{
		"DATABASE_URL":                testenv.DatabaseURL(t),
		"REDIS_URL":                   testenv.RedisURL(t),
		"PASSWORD_HASH_MEMORY_KIB":    "19456", // OWASP minimum keeps tests fast
		"PASSWORD_HASH_ITERATIONS":    "2",
		"PASSWORD_HASH_PARALLELISM":   "1",
		"HTTP_CORS_ALLOWED_ORIGINS":   origin,
		"COOKIE_SECURE":               "true",
		"COOKIE_CSRF_SECRET":          strings.Repeat("c", 32),
		"HTTP_MAX_REQUEST_BODY_BYTES": "4096",
	}
	for k, v := range extra {
		if !strings.HasPrefix(k, "_") {
			vars[k] = v
		}
	}
	cfg, err := config.LoadFrom(vars)
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	pc, err := pgxpool.ParseConfig(cfg.Database.URL.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig.Tracer = &database.QueryTracer{Observe: m.DBQuery}
	pool, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	m.RegisterPool(pool)
	var rdb *redis.Client
	switch extra["_REDIS"] {
	case "dead":
		rdb = redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 50 * time.Millisecond, MaxRetries: -1})
		t.Cleanup(func() { _ = rdb.Close() })
	}
	keys, err := auth.GenerateKeyring("test")
	if err != nil {
		t.Fatal(err)
	}
	capture := &mail.Capture{}
	encKeys, err := mfa.GenerateKeyring(1)
	if err != nil {
		t.Fatal(err)
	}
	var mailer mail.Mailer = capture
	if extra["_MAILER"] == "outbox" {
		mailer = nil // the application's default: the outbox
	}
	clock := &testClock{now: time.Now()}
	h, err := api.NewHandler(api.AppDeps{
		Config: cfg, DB: pool, Log: testLogger(),
		Keys: keys, Breach: fakeBreach{},
		Mailer: mailer, Clock: clock.Now, EncryptionKeys: encKeys, Metrics: m, Redis: rdb,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, pool: pool, q: store.New(pool), domain: domain, handler: h, mail: capture, clock: clock, keys: encKeys, metrics: m}
}

func (e *env) email(local string) string { return local + "@" + e.domain }

type reply struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
	cookie map[string]*http.Cookie
}

func (e *env) do(method, path string, body any, headers map[string]string, cookies ...*http.Cookie) reply {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		buf, _ := json.Marshal(b)
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := reply{status: resp.StatusCode, header: resp.Header, raw: string(raw), cookie: map[string]*http.Cookie{}}
	_ = json.Unmarshal(raw, &out.body)
	for _, c := range resp.Cookies() {
		out.cookie[c.Name] = c
	}
	return out
}

func (r reply) str(k string) string { s, _ := r.body[k].(string); return s }

func expect(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d; body %s", r.status, status, r.raw)
	}
	if code != "" && r.str("code") != code {
		t.Fatalf("code = %q, want %q; body %s", r.str("code"), code, r.raw)
	}
	if status >= 400 {
		if ct := r.header.Get("Content-Type"); ct != "application/problem+json" {
			t.Fatalf("error content type = %q", ct)
		}
		if r.str("request_id") == "" || r.str("type") == "" {
			t.Fatalf("problem missing request_id/type: %s", r.raw)
		}
	}
}

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

func (e *env) signup(local, password string) reply {
	return e.do("POST", "/v1/auth/signup", map[string]string{
		"email": e.email(local), "password": password, "full_name": "E2E " + local,
	}, nil)
}

func (e *env) signin(local, password, client string) reply {
	return e.do("POST", "/v1/auth/signin", map[string]string{
		"email": e.email(local), "password": password, "client_type": client, "device_name": "e2e",
	}, nil)
}

// ---------------------------------------------------------------- tests

func TestSignupNoEnumeration(t *testing.T) {
	e := newEnv(t)
	expect(t, e.signup("dup", "correct-horse-1"), http.StatusAccepted, "")
	r := e.do("POST", "/v1/auth/signup", map[string]string{
		"email": "DUP@" + strings.ToUpper(e.domain), "password": "another-pass-2", "full_name": "Second",
	}, nil)
	expect(t, r, http.StatusAccepted, "") // same answer for an existing e-mail

	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM users WHERE email = $1", e.email("dup")).Scan(&n); err != nil || n != 1 {
		t.Fatalf("users with that e-mail = %d, %v", n, err)
	}
	// The original password still works: the second sign-up changed nothing.
	expect(t, e.signin("dup", "correct-horse-1", "mobile"), http.StatusOK, "")
}

func TestSignupValidationAndBodyHandling(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/v1/auth/signup", map[string]string{"email": "nope", "password": "Qz7#", "full_name": " "}, nil)
	expect(t, r, http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	errs, _ := r.body["errors"].([]any)
	if len(errs) != 3 {
		t.Fatalf("want 3 field errors, got %s", r.raw)
	}
	if strings.Contains(r.raw, "Qz7#") {
		t.Fatal("problem echoes the submitted password")
	}

	expect(t, e.signup("breach", "breached-password-1"), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.signup("asemail", "asemail@"+e.domain), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")

	expect(t, e.do("POST", "/v1/auth/signup", map[string]any{"email": e.email("x"), "password": "long-enough-1", "full_name": "X", "role": "admin"}, nil),
		http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.do("POST", "/v1/auth/signup", `{"email":`, nil), http.StatusBadRequest, "REQUEST_MALFORMED")
	expect(t, e.do("POST", "/v1/auth/signup", `{"email":"a@b.example"} {"x":1}`, nil), http.StatusBadRequest, "REQUEST_MALFORMED")
	expect(t, e.do("POST", "/v1/auth/signup", `{"email":1}`, nil), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.do("POST", "/v1/auth/signup", `{}`, map[string]string{"Content-Type": "text/plain"}), http.StatusUnsupportedMediaType, "")
	big := `{"email":"` + strings.Repeat("a", 5000) + `"}`
	expect(t, e.do("POST", "/v1/auth/signup", big, nil), http.StatusRequestEntityTooLarge, "REQUEST_BODY_TOO_LARGE")
}

func TestSigninFailuresAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	expect(t, e.signup("real", "right-password-1"), http.StatusAccepted, "")
	expect(t, e.signup("disabled", "right-password-1"), http.StatusAccepted, "")
	u, err := e.q.GetUserByEmail(context.Background(), e.email("disabled"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.q.UpdateUserStatus(context.Background(), store.UpdateUserStatusParams{ID: u.ID, Status: "disabled", ExpectedRowVersion: u.RowVersion}); err != nil {
		t.Fatal(err)
	}

	var bodies []string
	for _, r := range []reply{
		e.signin("real", "wrong-password-1", "web"),
		e.signin("nobody", "right-password-1", "web"),
		e.signin("disabled", "right-password-1", "web"),
	} {
		expect(t, r, http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
		bodies = append(bodies, r.str("title")+"|"+r.str("detail")+"|"+r.str("type"))
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatalf("failure responses differ: %v", bodies)
	}
	expect(t, e.signin("real", "right-password-1", "tv"), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
}

func TestMobileFlowAndImmediateLogout(t *testing.T) {
	e := newEnv(t)
	expect(t, e.signup("mob", "mobile-pass-1"), http.StatusAccepted, "")
	r := e.signin("mob", "mobile-pass-1", "mobile")
	expect(t, r, http.StatusOK, "")
	if r.str("refresh_token") == "" || r.str("status") != "authenticated" || r.str("token_type") != "Bearer" || len(r.cookie) != 0 {
		t.Fatalf("mobile sign-in response: %s cookies=%v", r.raw, r.cookie)
	}
	access, refresh := r.str("access_token"), r.str("refresh_token")

	r2 := e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": refresh}, nil)
	expect(t, r2, http.StatusOK, "")
	if r2.str("refresh_token") == refresh || r2.str("session_id") != r.str("session_id") {
		t.Fatal("refresh did not rotate within the session")
	}

	expect(t, e.do("POST", "/v1/auth/logout", nil, bearer(r2.str("access_token"))), http.StatusNoContent, "")
	// Immediate revocation: both the old and the new access tokens of the
	// session are refused on the very next request.
	for _, tok := range []string{access, r2.str("access_token")} {
		got := e.do("POST", "/v1/auth/logout", nil, bearer(tok))
		expect(t, got, http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
		if !strings.HasPrefix(got.header.Get("WWW-Authenticate"), "Bearer") {
			t.Fatal("missing WWW-Authenticate challenge")
		}
	}
	expect(t, e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": r2.str("refresh_token")}, nil),
		http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
}

func TestWebCookieFlowWithCSRF(t *testing.T) {
	e := newEnv(t)
	expect(t, e.signup("web", "web-pass-12"), http.StatusAccepted, "")
	r := e.signin("web", "web-pass-12", "web")
	expect(t, r, http.StatusOK, "")
	if r.str("refresh_token") != "" {
		t.Fatal("web clients must never receive the refresh token in the body")
	}
	rc, cc := r.cookie["__Secure-refresh_token"], r.cookie["__Host-csrf_token"]
	if rc == nil || cc == nil {
		t.Fatalf("cookies = %v", r.cookie)
	}
	if !rc.HttpOnly || !rc.Secure || rc.Path != "/v1/auth" || rc.SameSite != http.SameSiteLaxMode || rc.Domain != "" {
		t.Fatalf("refresh cookie attributes: %+v", rc)
	}
	if cc.HttpOnly || !cc.Secure || cc.Path != "/" {
		t.Fatalf("csrf cookie attributes: %+v", cc)
	}

	good := map[string]string{"Origin": origin, "X-CSRF-Token": cc.Value}
	expect(t, e.do("POST", "/v1/auth/refresh", nil, map[string]string{"X-CSRF-Token": cc.Value}, rc, cc), http.StatusForbidden, "AUTH_CSRF_INVALID")
	expect(t, e.do("POST", "/v1/auth/refresh", nil, map[string]string{"Origin": "https://evil.example", "X-CSRF-Token": cc.Value}, rc, cc), http.StatusForbidden, "AUTH_CSRF_INVALID")
	expect(t, e.do("POST", "/v1/auth/refresh", nil, map[string]string{"Origin": origin}, rc, cc), http.StatusForbidden, "AUTH_CSRF_INVALID")
	expect(t, e.do("POST", "/v1/auth/refresh", nil, good, rc), http.StatusForbidden, "AUTH_CSRF_INVALID") // no csrf cookie
	expect(t, e.do("POST", "/v1/auth/refresh", nil, nil), http.StatusUnauthorized, "AUTH_TOKEN_MISSING")

	r2 := e.do("POST", "/v1/auth/refresh", nil, good, rc, cc)
	expect(t, r2, http.StatusOK, "")
	rc2, cc2 := r2.cookie["__Secure-refresh_token"], r2.cookie["__Host-csrf_token"]
	if rc2 == nil || rc2.Value == rc.Value || cc2 == nil {
		t.Fatal("refresh did not rotate cookies")
	}

	// Replaying the old cookie is reuse: session revoked, cookies cleared.
	r3 := e.do("POST", "/v1/auth/refresh", nil, good, rc, cc)
	expect(t, r3, http.StatusUnauthorized, "AUTH_REFRESH_REUSED")
	if c := r3.cookie["__Secure-refresh_token"]; c == nil || c.MaxAge >= 0 {
		t.Fatalf("refresh cookie not cleared: %+v", c)
	}
	expect(t, e.do("POST", "/v1/auth/refresh", nil, map[string]string{"Origin": origin, "X-CSRF-Token": cc2.Value}, rc2, cc2),
		http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
}

func TestLogoutAllRevokesEverySession(t *testing.T) {
	e := newEnv(t)
	expect(t, e.signup("all", "all-pass-123"), http.StatusAccepted, "")
	a := e.signin("all", "all-pass-123", "mobile")
	b := e.signin("all", "all-pass-123", "web")
	expect(t, e.do("POST", "/v1/auth/logout-all", nil, bearer(a.str("access_token"))), http.StatusNoContent, "")
	for _, r := range []reply{a, b} {
		expect(t, e.do("POST", "/v1/auth/logout", nil, bearer(r.str("access_token"))), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	}
	// A fresh sign-in works.
	expect(t, e.signin("all", "all-pass-123", "mobile"), http.StatusOK, "")
}

func TestPasswordRehashOnSignin(t *testing.T) {
	e := newEnv(t)
	weak, err := auth.NewHasher(8192, 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := weak.Hash(context.Background(), "upgrade-me-123")
	u, err := e.q.CreateUser(context.Background(), store.CreateUserParams{
		ID: uuid.Must(uuid.NewV7()), Email: e.email("rehash"), PasswordHash: old, FullName: "Rehash",
	})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, e.signin("rehash", "upgrade-me-123", "mobile"), http.StatusOK, "")
	after, _ := e.q.GetUserByID(context.Background(), u.ID)
	if !strings.HasPrefix(after.PasswordHash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash not upgraded: %s", after.PasswordHash[:40])
	}
	expect(t, e.signin("rehash", "upgrade-me-123", "mobile"), http.StatusOK, "")
}

func TestAuthenticationErrors(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/v1/auth/logout", nil, nil)
	expect(t, r, http.StatusUnauthorized, "AUTH_TOKEN_MISSING")
	if r.header.Get("WWW-Authenticate") != `Bearer realm="api"` {
		t.Fatalf("challenge = %q", r.header.Get("WWW-Authenticate"))
	}
	expect(t, e.do("POST", "/v1/auth/logout", nil, bearer("garbage")), http.StatusUnauthorized, "AUTH_TOKEN_INVALID")
	expect(t, e.do("POST", "/v1/auth/logout", nil, map[string]string{"Authorization": "Basic Zm9vOmJhcg=="}), http.StatusUnauthorized, "AUTH_TOKEN_MISSING")
}

func TestRoutingHealthAndRequestIDs(t *testing.T) {
	e := newEnv(t)
	expect(t, e.do("GET", "/v1/nope", nil, nil), http.StatusNotFound, "NOT_FOUND")
	expect(t, e.do("GET", "/v1/auth/signin", nil, nil), http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")

	live := e.do("GET", "/healthz", nil, nil)
	if live.status != 200 || live.str("status") != "ok" {
		t.Fatalf("healthz: %s", live.raw)
	}
	ready := e.do("GET", "/readyz", nil, nil)
	checks, _ := ready.body["checks"].(map[string]any)
	if ready.status != 200 || checks["postgres"] != "ok" {
		t.Fatalf("readyz: %s", ready.raw)
	}

	id := uuid.Must(uuid.NewV7()).String()
	if got := e.do("GET", "/healthz", nil, map[string]string{"X-Request-Id": id}).header.Get("X-Request-Id"); got != id {
		t.Fatalf("valid request id not echoed: %q", got)
	}
	got := e.do("GET", "/healthz", nil, map[string]string{"X-Request-Id": "<script>"}).header.Get("X-Request-Id")
	if _, err := uuid.Parse(got); err != nil || got == "<script>" {
		t.Fatalf("invalid request id not replaced: %q", got)
	}
}

// testLogger discards server logs unless TEST_LOG is set, then prints
// warnings and errors to stderr (for diagnosing failures).
func testLogger() *slog.Logger {
	if os.Getenv("TEST_LOG") == "" {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}
