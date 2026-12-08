package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func newTestLogger(t *testing.T, level string) (*slog.Logger, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	l, err := New(&buf, Options{Level: level, Format: "json", Service: "svc", Env: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return l, &buf
}

func decode(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("invalid JSON log line %q: %v", buf.String(), err)
	}
	return m
}

func TestRedactsSensitiveKeys(t *testing.T) {
	l, buf := newTestLogger(t, "debug")
	l.Info("signin",
		"password", "p@ss-secret-1",
		"new_password", "p@ss-secret-2",
		"Authorization", "Bearer eyJ-secret-3",
		"refresh_token", "rt-secret-4",
		"accessToken", "at-secret-5",
		"mfa_code", "123456",
		"recovery-code", "rc-secret-6",
		"Cookie", "sid=secret-7",
		"database.url", "postgres://u:secret-8@h/db",
		slog.Group("req", slog.String("csrf_token", "secret-9"), slog.String("path", "/v1/auth/signin")),
		"user_id", "0193f6c8-0000-7000-8000-000000000001",
	)

	out := buf.String()
	for _, s := range []string{"p@ss-secret", "eyJ-secret", "rt-secret", "at-secret", "123456", "rc-secret", "secret-7", "secret-8", "secret-9"} {
		if strings.Contains(out, s) {
			t.Errorf("leaked %q in %s", s, out)
		}
	}
	m := decode(t, buf)
	if m["user_id"] != "0193f6c8-0000-7000-8000-000000000001" {
		t.Errorf("non-sensitive attribute was altered: %v", m["user_id"])
	}
	req, _ := m["req"].(map[string]any)
	if req["path"] != "/v1/auth/signin" {
		t.Errorf("group attribute lost: %v", m["req"])
	}
	if m["service"] != "svc" || m["env"] != "test" {
		t.Errorf("base attributes missing: %v", m)
	}
	if ts, _ := m["time"].(string); !strings.HasSuffix(ts, "Z") {
		t.Errorf("timestamp not UTC: %v", m["time"])
	}
}

func TestKeepsCredentialMetadata(t *testing.T) {
	for _, key := range []string{"token_version", "jwt_access_ttl", "token_type", "refresh_token_expires_at", "signing_kid", "user_id", "path"} {
		if IsSensitiveKey(key) {
			t.Errorf("%s should not be redacted", key)
		}
	}
	for _, key := range []string{"token", "password_hash", "x-csrf-token", "otp", "authorization"} {
		if !IsSensitiveKey(key) {
			t.Errorf("%s should be redacted", key)
		}
	}
}

func TestMasksEmail(t *testing.T) {
	l, buf := newTestLogger(t, "info")
	l.Info("signup", "email", "jane.doe@example.com")
	m := decode(t, buf)
	if m["email"] != "j***@example.com" {
		t.Errorf("email = %v", m["email"])
	}
}

func TestMaskEmail(t *testing.T) {
	tests := map[string]string{
		"jane@example.com": "j***@example.com",
		"ä@example.com":    "ä***@example.com",
		"no-at-sign":       Redacted,
		"@example.com":     Redacted,
		"user@":            Redacted,
		"":                 Redacted,
	}
	for in, want := range tests {
		if got := MaskEmail(in); got != want {
			t.Errorf("MaskEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLevelFiltering(t *testing.T) {
	l, buf := newTestLogger(t, "warn")
	l.Info("hidden")
	if buf.Len() != 0 {
		t.Fatalf("info logged at warn level: %s", buf.String())
	}
	l.Warn("shown")
	if !strings.Contains(buf.String(), "shown") {
		t.Fatal("warn not logged")
	}
}

func TestNewRejectsBadOptions(t *testing.T) {
	if _, err := New(&bytes.Buffer{}, Options{Level: "loud"}); err == nil {
		t.Error("expected error for unknown level")
	}
	if _, err := New(&bytes.Buffer{}, Options{Format: "xml"}); err == nil {
		t.Error("expected error for unknown format")
	}
}

func TestContextRoundTrip(t *testing.T) {
	l, _ := newTestLogger(t, "info")
	ctx := WithContext(context.Background(), l)
	if FromContext(ctx) != l {
		t.Error("logger not returned from context")
	}
	if FromContext(context.Background()) != slog.Default() {
		t.Error("expected default logger fallback")
	}
}
