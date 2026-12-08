// Package logger builds the process-wide structured logger.
//
// Every record passes through a redaction step: attributes whose key names
// a credential (password, token, secret, authorization, cookie, ...) are
// replaced with a placeholder, and e-mail addresses are masked. This is a
// safety net, not a licence to log sensitive data — never log raw request
// bodies, headers or structs that may contain credentials.
package logger

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// Redacted replaces sensitive attribute values.
const Redacted = "[REDACTED]"

// Options configures New.
type Options struct {
	Level   string // debug | info | warn | error
	Format  string // json | text
	Service string
	Env     string
}

// New returns a logger writing to w with redaction applied to every record.
func New(w io.Writer, opts Options) (*slog.Logger, error) {
	level, err := ParseLevel(opts.Level)
	if err != nil {
		return nil, err
	}
	hopts := &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: redactAttr,
	}

	var h slog.Handler
	switch strings.ToLower(opts.Format) {
	case "", "json":
		h = slog.NewJSONHandler(w, hopts)
	case "text":
		h = slog.NewTextHandler(w, hopts)
	default:
		return nil, fmt.Errorf("logger: unknown format %q", opts.Format)
	}

	l := slog.New(h)
	if opts.Service != "" {
		l = l.With(slog.String("service", opts.Service))
	}
	if opts.Env != "" {
		l = l.With(slog.String("env", opts.Env))
	}
	return l, nil
}

// ParseLevel converts a level name to slog.Level.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("logger: unknown level %q", s)
	}
}

type ctxKey struct{}

// WithContext returns a copy of ctx carrying l.
func WithContext(ctx context.Context, l *slog.Logger) context.Context {
	return context.WithValue(ctx, ctxKey{}, l)
}

// FromContext returns the logger stored in ctx, or slog.Default().
func FromContext(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(ctxKey{}).(*slog.Logger); ok && l != nil {
		return l
	}
	return slog.Default()
}

// sensitiveKeyParts: an attribute whose normalized key contains any of these
// is redacted. Normalization lowercases and strips '_', '-' and '.'.
var sensitiveKeyParts = []string{
	"password",
	"passwd",
	"secret",
	"token", // access_token, refresh_token, mfa_token, csrf_token, id_token
	"jwt",
	"authorization",
	"cookie",
	"apikey",
	"privatekey",
	"recoverycode",
	"otp",
	"totp",
	"mfacode",
	"dsn",
	"databaseurl",
	"redisurl",
	"connstring",
	"connectionstring",
}

// emailKeys are masked rather than fully redacted, so logs stay useful.
var emailKeys = map[string]bool{"email": true, "emailaddress": true, "recipient": true}

func normalizeKey(k string) string {
	k = strings.ToLower(k)
	return strings.NewReplacer("_", "", "-", "", ".", "").Replace(k)
}

// metadataSuffixes mark keys that describe a credential without containing
// it (token_version, jwt_access_ttl, token_type, refresh_token_expires_at).
var metadataSuffixes = []string{"ttl", "version", "type", "expiresat", "count", "kid"}

// IsSensitiveKey reports whether an attribute key names sensitive data.
func IsSensitiveKey(key string) bool {
	n := normalizeKey(key)
	for _, suffix := range metadataSuffixes {
		if strings.HasSuffix(n, suffix) {
			return false
		}
	}
	for _, part := range sensitiveKeyParts {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

func redactAttr(groups []string, a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindGroup {
		return a
	}
	if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
		return slog.Time(a.Key, a.Value.Time().UTC())
	}
	if IsSensitiveKey(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	if emailKeys[normalizeKey(a.Key)] {
		if a.Value.Kind() == slog.KindString {
			return slog.String(a.Key, MaskEmail(a.Value.String()))
		}
		return slog.String(a.Key, Redacted)
	}
	return a
}

// MaskEmail keeps the first character of the local part and the domain:
// "jane.doe@example.com" -> "j***@example.com". Inputs that are not an
// address are fully redacted.
func MaskEmail(s string) string {
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at == len(s)-1 {
		return Redacted
	}
	r := []rune(s[:at])
	return string(r[0]) + "***" + s[at:]
}
