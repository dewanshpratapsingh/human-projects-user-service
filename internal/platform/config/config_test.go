package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"
)

const (
	devDBURL    = "postgres://app_user:hunter2-db@localhost:5432/backend?sslmode=disable"
	devRedisURL = "redis://:hunter2-redis@localhost:6379/0"
	prodDBURL   = "postgres://app_user:hunter2-db@db.internal:5432/backend?sslmode=verify-full"
	prodRedis   = "rediss://:hunter2-redis@cache.internal:6380/0"
)

func devVars() map[string]string {
	return map[string]string{
		"DATABASE_URL": devDBURL,
		"REDIS_URL":    devRedisURL,
	}
}

func prodVars() map[string]string {
	return map[string]string{
		"APP_ENV":                   "production",
		"DATABASE_URL":              prodDBURL,
		"REDIS_URL":                 prodRedis,
		"JWT_ACTIVE_KID":            "2026-12",
		"JWT_PRIVATE_KEY_PATH":      "/run/secrets/jwt/private.pem",
		"JWT_PUBLIC_KEYS_DIR":       "/run/secrets/jwt/public",
		"ENCRYPTION_KEYS_DIR":       "/run/secrets/enc",
		"COOKIE_CSRF_SECRET":        "0123456789abcdef0123456789abcdef-test",
		"HTTP_CORS_ALLOWED_ORIGINS": "https://app.example.com",
		"MAIL_PROVIDER":             "smtp",
		"MAIL_SMTP_HOST":            "smtp.example.com",
		"MAIL_FROM":                 "Example <no-reply@example.com>",
		"MAIL_LINK_BASE_URL":        "https://app.example.com",
	}
}

func with(base map[string]string, kv ...string) map[string]string {
	out := maps.Clone(base)
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

func without(base map[string]string, keys ...string) map[string]string {
	out := maps.Clone(base)
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := LoadFrom(devVars())
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"env", cfg.Env, EnvDevelopment},
		{"port", cfg.HTTP.Port, 8080},
		{"access ttl", cfg.JWT.AccessTTL, 10 * time.Minute},
		{"refresh ttl", cfg.JWT.RefreshTTL, 720 * time.Hour},
		{"access aud", cfg.JWT.AccessAudience, "api"},
		{"refresh aud", cfg.JWT.RefreshAudience, "refresh"},
		{"cookie secure", cfg.Cookie.Secure, true},
		{"rate limit", cfg.RateLimit.Enabled, true},
		{"max conns", cfg.Database.MaxConns, int32(20)},
		{"db url", cfg.Database.URL.Reveal(), devDBURL},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestLoadProductionValid(t *testing.T) {
	if _, err := LoadFrom(prodVars()); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
}

func TestLoadListParsing(t *testing.T) {
	cfg, err := LoadFrom(with(devVars(),
		"HTTP_CORS_ALLOWED_ORIGINS", "http://localhost:3000,https://app.example.com",
		"HTTP_TRUSTED_PROXIES", "10.0.0.0/8,192.168.1.10",
	))
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if len(cfg.HTTP.CORSAllowedOrigins) != 2 || len(cfg.HTTP.TrustedProxies) != 2 {
		t.Fatalf("lists not parsed: %+v %+v", cfg.HTTP.CORSAllowedOrigins, cfg.HTTP.TrustedProxies)
	}
}

func TestLoadRejects(t *testing.T) {
	tests := []struct {
		name    string
		vars    map[string]string
		wantMsg string
	}{
		{"missing database url", without(devVars(), "DATABASE_URL"), "DATABASE_URL"},
		{"missing redis url", without(devVars(), "REDIS_URL"), "REDIS_URL"},
		{"unknown env", with(devVars(), "APP_ENV", "prod"), "APP_ENV"},
		{"bad log level", with(devVars(), "LOG_LEVEL", "verbose"), "LOG_LEVEL"},
		{"bad port", with(devVars(), "HTTP_PORT", "70000"), "HTTP_PORT"},
		{"zero timeout", with(devVars(), "HTTP_IDLE_TIMEOUT", "0s"), "HTTP_IDLE_TIMEOUT"},
		{"wildcard cors", with(devVars(), "HTTP_CORS_ALLOWED_ORIGINS", "*"), "wildcard"},
		{"cors with path", with(devVars(), "HTTP_CORS_ALLOWED_ORIGINS", "https://a.com/x"), "scheme://host"},
		{"bad proxy", with(devVars(), "HTTP_TRUSTED_PROXIES", "not-an-ip"), "HTTP_TRUSTED_PROXIES"},
		{"wrong db scheme", with(devVars(), "DATABASE_URL", "mysql://u:p@h/db"), "DATABASE_URL"},
		{"min > max conns", with(devVars(), "DATABASE_MIN_CONNECTIONS", "50"), "DATABASE_MIN_CONNECTIONS"},
		{"access ttl too long", with(devVars(), "JWT_ACCESS_TTL", "1h"), "JWT_ACCESS_TTL"},
		{"refresh ttl too long", with(devVars(), "JWT_REFRESH_TTL", "1000h"), "JWT_REFRESH_TTL"},
		{"same audiences", with(devVars(), "JWT_REFRESH_AUDIENCE", "api"), "audiences"},
		{"argon2 memory too low", with(devVars(), "PASSWORD_HASH_MEMORY_KIB", "8192"), "PASSWORD_HASH_MEMORY_KIB"},
		{"argon2 one pass needs more memory", with(devVars(), "PASSWORD_HASH_ITERATIONS", "1", "PASSWORD_HASH_MEMORY_KIB", "19456"), "PASSWORD_HASH_ITERATIONS=1"},
		{"argon2 parallelism zero", with(devVars(), "PASSWORD_HASH_PARALLELISM", "0"), "PASSWORD_HASH_PARALLELISM"},
		{"argon2 memory budget", with(devVars(), "PASSWORD_HASH_MEMORY_KIB", "1048576", "PASSWORD_HASH_MAX_CONCURRENT", "8"), "4 GiB"},

		{"prod missing jwt keys", without(prodVars(), "JWT_PRIVATE_KEY_PATH"), "JWT_PRIVATE_KEY_PATH"},
		{"prod missing enc keys", without(prodVars(), "ENCRYPTION_KEYS_DIR"), "ENCRYPTION_KEYS_DIR"},
		{"prod insecure cookie", with(prodVars(), "COOKIE_SECURE", "false"), "COOKIE_SECURE"},
		{"prod rate limit off", with(prodVars(), "RATE_LIMIT_ENABLED", "false"), "RATE_LIMIT_ENABLED"},
		{"rate limit zero", with(devVars(), "RATE_LIMIT_AUTH_PER_MINUTE", "0"), "RATE_LIMIT_*_PER_MINUTE"},
		{"rate limit table too small", with(devVars(), "RATE_LIMIT_LOCAL_MAX_KEYS", "10"), "RATE_LIMIT_LOCAL_MAX_KEYS"},
		{"bad mail provider", with(devVars(), "MAIL_PROVIDER", "carrier-pigeon"), "MAIL_PROVIDER"},
		{"smtp without host", with(devVars(), "MAIL_PROVIDER", "smtp"), "MAIL_SMTP_HOST"},
		{"prod file mailer", with(prodVars(), "MAIL_PROVIDER", "file"), "MAIL_PROVIDER must be smtp"},
		{"lease shorter than send", with(devVars(), "OUTBOX_LEASE", "5s"), "OUTBOX_LEASE"},
		{"metrics on the api port", with(devVars(), "HTTP_METRICS_PORT", "8080"), "HTTP_METRICS_PORT"},
		{"bad sample ratio", with(devVars(), "OTEL_SAMPLE_RATIO", "2"), "OTEL_SAMPLE_RATIO"},
		{"otlp endpoint not a url", with(devVars(), "OTEL_EXPORTER_OTLP_ENDPOINT", "collector:4318"), "OTEL_EXPORTER_OTLP_ENDPOINT"},
		{"prod db without tls", with(prodVars(), "DATABASE_URL", devDBURL), "sslmode"},
		{"prod redis without tls", with(prodVars(), "REDIS_URL", devRedisURL), "rediss"},
		{"prod http origin", with(prodVars(), "HTTP_CORS_ALLOWED_ORIGINS", "http://app.example.com"), "https"},
		{"prod text logs", with(prodVars(), "LOG_FORMAT", "text"), "LOG_FORMAT"},
		{"prod missing csrf secret", without(prodVars(), "COOKIE_CSRF_SECRET"), "COOKIE_CSRF_SECRET"},
		{"prod breach check off", with(prodVars(), "PASSWORD_BREACH_CHECK", "off"), "PASSWORD_BREACH_CHECK"},
		{"unknown breach check", with(devVars(), "PASSWORD_BREACH_CHECK", "maybe"), "PASSWORD_BREACH_CHECK"},
		{"short csrf secret", with(devVars(), "COOKIE_CSRF_SECRET", "short"), "COOKIE_CSRF_SECRET"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadFrom(tt.vars)
			if err == nil {
				t.Fatalf("expected error mentioning %q, got nil", tt.wantMsg)
			}
			if !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("error %q does not mention %q", err, tt.wantMsg)
			}
			assertNoSecrets(t, err.Error())
		})
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	_, err := LoadFrom(with(devVars(), "HTTP_PORT", "0", "LOG_LEVEL", "loud", "JWT_ACCESS_TTL", "2h"))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"HTTP_PORT", "LOG_LEVEL", "JWT_ACCESS_TTL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("joined error missing %s: %v", want, err)
		}
	}
}

func TestSecretNeverLeaks(t *testing.T) {
	cfg, err := LoadFrom(devVars())
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	out.WriteString(fmt.Sprintf("%v %+v %#v %s", cfg, cfg, cfg, cfg.Database.URL))

	js, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(js)

	h := slog.NewJSONHandler(&out, nil)
	slog.New(h).Info("startup", "config", cfg, "db", cfg.Database.URL, "redis", cfg.Redis.URL)

	assertNoSecrets(t, out.String())
	if !strings.Contains(out.String(), redacted) {
		t.Error("expected redaction placeholder in output")
	}
}

func assertNoSecrets(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{"hunter2-db", "hunter2-redis"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked in: %s", secret, s)
		}
	}
}
