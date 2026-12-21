// Package config loads and validates process configuration from environment
// variables. Configuration is parsed once at startup; any problem fails
// startup with a message that never contains secret values.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

// Environment is the deployment environment the process runs in.
type Environment string

// Supported environments.
const (
	EnvDevelopment Environment = "development"
	EnvTest        Environment = "test"
	EnvStaging     Environment = "staging"
	EnvProduction  Environment = "production"
)

// IsDeployed reports whether the environment is a shared, deployed one where
// production-grade security requirements are enforced.
func (e Environment) IsDeployed() bool {
	return e == EnvStaging || e == EnvProduction
}

// Config is the complete, validated process configuration.
type Config struct {
	Env         Environment `env:"APP_ENV" envDefault:"development"`
	ServiceName string      `env:"SERVICE_NAME" envDefault:"backend-api"`

	// PasswordBreachCheck screens new passwords: "hibp" (Have I Been Pwned
	// range API, k-anonymity, fails open when unreachable) or "off".
	PasswordBreachCheck string `env:"PASSWORD_BREACH_CHECK" envDefault:"hibp"`

	// MFAIssuer names the account in authenticator apps.
	MFAIssuer string `env:"MFA_ISSUER" envDefault:"Backend"`

	Log        LogConfig        `envPrefix:"LOG_"`
	HTTP       HTTPConfig       `envPrefix:"HTTP_"`
	Database   DatabaseConfig   `envPrefix:"DATABASE_"`
	Redis      RedisConfig      `envPrefix:"REDIS_"`
	JWT        JWTConfig        `envPrefix:"JWT_"`
	Password   PasswordConfig   `envPrefix:"PASSWORD_HASH_"`
	Encryption EncryptionConfig `envPrefix:"ENCRYPTION_"`
	Cookie     CookieConfig     `envPrefix:"COOKIE_"`
	RateLimit  RateLimitConfig  `envPrefix:"RATE_LIMIT_"`
	OTel       OTelConfig       `envPrefix:"OTEL_"`
	Mail       MailConfig       `envPrefix:"MAIL_"`
	Outbox     OutboxConfig     `envPrefix:"OUTBOX_"`
}

// LogConfig controls structured logging.
type LogConfig struct {
	Level  string `env:"LEVEL" envDefault:"info"`
	Format string `env:"FORMAT" envDefault:"json"`
}

// HTTPConfig controls the HTTP server.
type HTTPConfig struct {
	Port                int           `env:"PORT" envDefault:"8080"`
	ReadHeaderTimeout   time.Duration `env:"READ_HEADER_TIMEOUT" envDefault:"5s"`
	ReadTimeout         time.Duration `env:"READ_TIMEOUT" envDefault:"15s"`
	WriteTimeout        time.Duration `env:"WRITE_TIMEOUT" envDefault:"30s"`
	IdleTimeout         time.Duration `env:"IDLE_TIMEOUT" envDefault:"60s"`
	ShutdownTimeout     time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"20s"`
	MaxHeaderBytes      int           `env:"MAX_HEADER_BYTES" envDefault:"65536"`
	MaxRequestBodyBytes int64         `env:"MAX_REQUEST_BODY_BYTES" envDefault:"1048576"`
	// MetricsPort serves /metrics on a separate, internal listener (never
	// the public port). 0 disables it.
	MetricsPort        int      `env:"METRICS_PORT" envDefault:"9090"`
	CORSAllowedOrigins []string `env:"CORS_ALLOWED_ORIGINS" envSeparator:","`
	TrustedProxies     []string `env:"TRUSTED_PROXIES" envSeparator:","`
}

// DatabaseConfig controls the PostgreSQL pool used by the API (app role).
type DatabaseConfig struct {
	URL             Secret        `env:"URL,required"`
	MaxConns        int32         `env:"MAX_CONNECTIONS" envDefault:"20"`
	MinConns        int32         `env:"MIN_CONNECTIONS" envDefault:"2"`
	MaxConnLifetime time.Duration `env:"MAX_CONN_LIFETIME" envDefault:"1h"`
	MaxConnIdleTime time.Duration `env:"MAX_CONN_IDLE_TIME" envDefault:"15m"`
	ConnectTimeout  time.Duration `env:"CONNECT_TIMEOUT" envDefault:"5s"`
	// Server-side session limits applied to every pooled connection.
	StatementTimeout       time.Duration `env:"STATEMENT_TIMEOUT" envDefault:"30s"`
	LockTimeout            time.Duration `env:"LOCK_TIMEOUT" envDefault:"5s"`
	IdleInTxSessionTimeout time.Duration `env:"IDLE_IN_TX_SESSION_TIMEOUT" envDefault:"60s"`
}

// RedisConfig controls the Redis client (cache and rate limiting).
type RedisConfig struct {
	URL Secret `env:"URL,required"`
}

// JWTConfig controls token issuing and verification.
type JWTConfig struct {
	Issuer          string        `env:"ISSUER" envDefault:"backend-api"`
	AccessAudience  string        `env:"ACCESS_AUDIENCE" envDefault:"api"`
	RefreshAudience string        `env:"REFRESH_AUDIENCE" envDefault:"refresh"`
	MFAAudience     string        `env:"MFA_AUDIENCE" envDefault:"mfa"`
	AccessTTL       time.Duration `env:"ACCESS_TTL" envDefault:"10m"`
	RefreshTTL      time.Duration `env:"REFRESH_TTL" envDefault:"720h"`
	MFAChallengeTTL time.Duration `env:"MFA_CHALLENGE_TTL" envDefault:"5m"`
	ActiveKID       string        `env:"ACTIVE_KID"`
	PrivateKeyPath  string        `env:"PRIVATE_KEY_PATH"`
	PublicKeysDir   string        `env:"PUBLIC_KEYS_DIR"`
}

// PasswordConfig sets Argon2id cost. Defaults follow RFC 9106's second
// recommended option scaled for a web server (64 MiB, 3 passes); benchmark
// on production hardware with `go run ./cmd/admin argon2-bench` and tune.
// Changing these is safe: existing hashes verify with their own stored
// parameters and are upgraded at the next successful sign-in.
type PasswordConfig struct {
	MemoryKiB   uint32 `env:"MEMORY_KIB" envDefault:"65536"`
	Iterations  uint32 `env:"ITERATIONS" envDefault:"3"`
	Parallelism uint8  `env:"PARALLELISM" envDefault:"2"`
	// MaxConcurrent bounds simultaneous hashes so a sign-in burst cannot
	// exhaust memory (peak ≈ MemoryKiB × MaxConcurrent).
	MaxConcurrent int `env:"MAX_CONCURRENT" envDefault:"4"`
}

// EncryptionConfig controls application-level AES-GCM encryption
// (MFA secrets, outbox payloads). Keys live outside the database.
type EncryptionConfig struct {
	ActiveKeyVersion int    `env:"ACTIVE_KEY_VERSION" envDefault:"1"`
	KeysDir          string `env:"KEYS_DIR"`
}

// CookieConfig controls the web refresh-token and CSRF cookies.
type CookieConfig struct {
	// Domain empty = host-only cookies (recommended).
	Domain string `env:"DOMAIN"`
	Secure bool   `env:"SECURE" envDefault:"true"`
	// CSRFSecret signs the double-submit CSRF token (at least 32 bytes).
	// Required in staging and production; development uses a random one.
	CSRFSecret Secret `env:"CSRF_SECRET"`
}

// RateLimitConfig controls rate limiting (GCRA; Redis shared across
// instances, bounded in-process fallback while Redis is down). Limits are
// requests per minute with an equal burst.
type RateLimitConfig struct {
	Enabled bool `env:"ENABLED" envDefault:"true"`
	// GlobalPerMinute applies to every request, per client IP (/64 for IPv6).
	GlobalPerMinute int `env:"GLOBAL_PER_MINUTE" envDefault:"600"`
	// AuthPerMinute applies to signup, signin and refresh, per client IP.
	AuthPerMinute int `env:"AUTH_PER_MINUTE" envDefault:"20"`
	// SigninAccountPerMinute applies to sign-in attempts per e-mail address,
	// whatever the source IP (slows distributed guessing without lockout).
	SigninAccountPerMinute int `env:"SIGNIN_ACCOUNT_PER_MINUTE" envDefault:"10"`
	// AuthEmergencyPerMinute caps all auth requests per instance while
	// Redis is unavailable; beyond it auth endpoints fail closed.
	AuthEmergencyPerMinute int `env:"AUTH_EMERGENCY_PER_MINUTE" envDefault:"300"`
	// LocalMaxKeys bounds the in-process limiter's memory.
	LocalMaxKeys int `env:"LOCAL_MAX_KEYS" envDefault:"100000"`
}

// MailConfig controls e-mail delivery by the outbox worker.
type MailConfig struct {
	// Provider: smtp (production), file (development: .eml files in
	// FileDir, which contain live tokens) or none (rows wait in the outbox).
	Provider string `env:"PROVIDER" envDefault:"file"`
	From     string `env:"FROM" envDefault:"Backend <no-reply@localhost>"`
	FileDir  string `env:"FILE_DIR" envDefault:"tmp/mail"`
	// LinkBaseURL is the web application that opens verification and
	// reset links (it calls the API with the token).
	LinkBaseURL  string        `env:"LINK_BASE_URL" envDefault:"http://localhost:3000"`
	SMTPHost     string        `env:"SMTP_HOST"`
	SMTPPort     string        `env:"SMTP_PORT" envDefault:"587"`
	SMTPUsername string        `env:"SMTP_USERNAME"`
	SMTPPassword Secret        `env:"SMTP_PASSWORD"`
	SMTPTLS      string        `env:"SMTP_TLS" envDefault:"starttls"`
	SendTimeout  time.Duration `env:"SEND_TIMEOUT" envDefault:"15s"`
}

// OutboxConfig controls the delivery worker.
type OutboxConfig struct {
	// WorkerInAPI runs a worker inside the API process. Production can run
	// cmd/worker instead (or both: workers coordinate with SKIP LOCKED).
	WorkerInAPI  bool          `env:"WORKER_IN_API" envDefault:"true"`
	BatchSize    int           `env:"BATCH_SIZE" envDefault:"20"`
	Lease        time.Duration `env:"LEASE" envDefault:"2m"`
	MaxAttempts  int           `env:"MAX_ATTEMPTS" envDefault:"8"`
	BackoffBase  time.Duration `env:"BACKOFF_BASE" envDefault:"30s"`
	BackoffMax   time.Duration `env:"BACKOFF_MAX" envDefault:"1h"`
	PollInterval time.Duration `env:"POLL_INTERVAL" envDefault:"2s"`
}

// OTelConfig controls OpenTelemetry export.
type OTelConfig struct {
	ExporterEndpoint string `env:"EXPORTER_OTLP_ENDPOINT"`
	// SampleRatio of new traces exported (requests carrying a sampled
	// traceparent are always followed).
	SampleRatio float64 `env:"SAMPLE_RATIO" envDefault:"0.1"`
}

// Load reads configuration from the process environment and validates it.
func Load() (*Config, error) {
	return load(env.Options{})
}

// LoadFrom reads configuration from the given variables instead of the
// process environment. Intended for tests.
func LoadFrom(vars map[string]string) (*Config, error) {
	return load(env.Options{Environment: vars})
}

func load(opts env.Options) (*Config, error) {
	var cfg Config
	if err := env.ParseWithOptions(&cfg, opts); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks every setting and returns all problems at once.
// Messages name the variable, never its value when it may be secret.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	switch c.Env {
	case EnvDevelopment, EnvTest, EnvStaging, EnvProduction:
	default:
		add("APP_ENV must be one of development, test, staging, production")
	}
	if strings.TrimSpace(c.ServiceName) == "" {
		add("SERVICE_NAME must not be empty")
	}

	switch c.PasswordBreachCheck {
	case "hibp", "off":
	default:
		add("PASSWORD_BREACH_CHECK must be hibp or off")
	}
	if s := c.Cookie.CSRFSecret.Reveal(); s != "" && len(s) < 32 {
		add("COOKIE_CSRF_SECRET must be at least 32 bytes")
	}

	// Logging.
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, strings.ToLower(c.Log.Level)) {
		add("LOG_LEVEL must be one of debug, info, warn, error")
	}
	if !slices.Contains([]string{"json", "text"}, strings.ToLower(c.Log.Format)) {
		add("LOG_FORMAT must be json or text")
	}
	if c.Env.IsDeployed() && strings.EqualFold(c.Log.Format, "text") {
		add("LOG_FORMAT must be json in %s", c.Env)
	}

	// HTTP.
	if c.HTTP.Port < 1 || c.HTTP.Port > 65535 {
		add("HTTP_PORT must be between 1 and 65535")
	}
	if c.HTTP.MetricsPort < 0 || c.HTTP.MetricsPort > 65535 || (c.HTTP.MetricsPort != 0 && c.HTTP.MetricsPort == c.HTTP.Port) {
		add("HTTP_METRICS_PORT must be 0 (off) or a port other than HTTP_PORT")
	}
	if c.OTel.SampleRatio < 0 || c.OTel.SampleRatio > 1 {
		add("OTEL_SAMPLE_RATIO must be between 0 and 1")
	}
	if e := c.OTel.ExporterEndpoint; e != "" && !strings.HasPrefix(e, "http://") && !strings.HasPrefix(e, "https://") {
		add("OTEL_EXPORTER_OTLP_ENDPOINT must be an http(s) URL")
	}
	for name, d := range map[string]time.Duration{
		"HTTP_READ_HEADER_TIMEOUT": c.HTTP.ReadHeaderTimeout,
		"HTTP_READ_TIMEOUT":        c.HTTP.ReadTimeout,
		"HTTP_WRITE_TIMEOUT":       c.HTTP.WriteTimeout,
		"HTTP_IDLE_TIMEOUT":        c.HTTP.IdleTimeout,
		"HTTP_SHUTDOWN_TIMEOUT":    c.HTTP.ShutdownTimeout,
	} {
		if d <= 0 {
			add("%s must be greater than zero", name)
		}
	}
	if c.HTTP.ReadHeaderTimeout > c.HTTP.ReadTimeout {
		add("HTTP_READ_HEADER_TIMEOUT must not exceed HTTP_READ_TIMEOUT")
	}
	if c.HTTP.MaxHeaderBytes < 4096 || c.HTTP.MaxHeaderBytes > 1<<20 {
		add("HTTP_MAX_HEADER_BYTES must be between 4096 and 1048576")
	}
	if c.HTTP.MaxRequestBodyBytes < 1024 || c.HTTP.MaxRequestBodyBytes > 10<<20 {
		add("HTTP_MAX_REQUEST_BODY_BYTES must be between 1024 and 10485760")
	}
	for _, origin := range c.HTTP.CORSAllowedOrigins {
		if err := validateOrigin(origin, c.Env.IsDeployed()); err != nil {
			add("HTTP_CORS_ALLOWED_ORIGINS: %q %v", origin, err)
		}
	}
	for _, p := range c.HTTP.TrustedProxies {
		if !validIPOrCIDR(p) {
			add("HTTP_TRUSTED_PROXIES: %q is not an IP address or CIDR", p)
		}
	}

	// Database.
	if !c.Database.URL.IsSet() {
		add("DATABASE_URL is required")
	} else if err := validatePostgresURL(c.Database.URL.Reveal(), c.Env.IsDeployed()); err != nil {
		add("DATABASE_URL %v", err)
	}
	if c.Database.MaxConns < 1 {
		add("DATABASE_MAX_CONNECTIONS must be at least 1")
	}
	if c.Database.MinConns < 0 || c.Database.MinConns > c.Database.MaxConns {
		add("DATABASE_MIN_CONNECTIONS must be between 0 and DATABASE_MAX_CONNECTIONS")
	}
	if c.Database.MaxConnLifetime <= 0 || c.Database.MaxConnIdleTime <= 0 {
		add("DATABASE_MAX_CONN_LIFETIME and DATABASE_MAX_CONN_IDLE_TIME must be greater than zero")
	}
	if c.Database.ConnectTimeout <= 0 || c.Database.ConnectTimeout > time.Minute {
		add("DATABASE_CONNECT_TIMEOUT must be between 1ms and 1m")
	}
	if c.Database.StatementTimeout <= 0 || c.Database.LockTimeout <= 0 || c.Database.IdleInTxSessionTimeout <= 0 {
		add("DATABASE_STATEMENT_TIMEOUT, DATABASE_LOCK_TIMEOUT and DATABASE_IDLE_IN_TX_SESSION_TIMEOUT must be greater than zero")
	} else if c.Database.LockTimeout > c.Database.StatementTimeout {
		add("DATABASE_LOCK_TIMEOUT must not exceed DATABASE_STATEMENT_TIMEOUT")
	}

	// Redis.
	if !c.Redis.URL.IsSet() {
		add("REDIS_URL is required")
	} else if err := validateRedisURL(c.Redis.URL.Reveal(), c.Env.IsDeployed()); err != nil {
		add("REDIS_URL %v", err)
	}

	// JWT.
	if strings.TrimSpace(c.JWT.Issuer) == "" {
		add("JWT_ISSUER must not be empty")
	}
	auds := []string{c.JWT.AccessAudience, c.JWT.RefreshAudience, c.JWT.MFAAudience}
	if slices.Contains(auds, "") {
		add("JWT_ACCESS_AUDIENCE, JWT_REFRESH_AUDIENCE and JWT_MFA_AUDIENCE must not be empty")
	} else if c.JWT.AccessAudience == c.JWT.RefreshAudience ||
		c.JWT.AccessAudience == c.JWT.MFAAudience ||
		c.JWT.RefreshAudience == c.JWT.MFAAudience {
		add("JWT audiences for access, refresh and MFA tokens must all differ")
	}
	if c.JWT.AccessTTL < time.Minute || c.JWT.AccessTTL > 15*time.Minute {
		add("JWT_ACCESS_TTL must be between 1m and 15m")
	}
	if c.JWT.RefreshTTL <= c.JWT.AccessTTL || c.JWT.RefreshTTL > 30*24*time.Hour {
		add("JWT_REFRESH_TTL must be longer than JWT_ACCESS_TTL and at most 720h")
	}
	if c.JWT.MFAChallengeTTL < time.Minute || c.JWT.MFAChallengeTTL > 10*time.Minute {
		add("JWT_MFA_CHALLENGE_TTL must be between 1m and 10m")
	}

	// Password hashing (OWASP Password Storage Cheat Sheet minimums).
	p := c.Password
	switch {
	case p.MemoryKiB < 19456 || p.MemoryKiB > 1<<20:
		add("PASSWORD_HASH_MEMORY_KIB must be between 19456 (19 MiB) and 1048576 (1 GiB)")
	case p.Iterations < 1 || p.Iterations > 20:
		add("PASSWORD_HASH_ITERATIONS must be between 1 and 20")
	case p.Iterations == 1 && p.MemoryKiB < 47104:
		add("PASSWORD_HASH_ITERATIONS=1 requires PASSWORD_HASH_MEMORY_KIB of at least 47104 (46 MiB)")
	}
	if p.Parallelism < 1 || p.Parallelism > 16 {
		add("PASSWORD_HASH_PARALLELISM must be between 1 and 16")
	}
	if p.MaxConcurrent < 1 || p.MaxConcurrent > 64 {
		add("PASSWORD_HASH_MAX_CONCURRENT must be between 1 and 64")
	} else if uint64(p.MemoryKiB)*uint64(p.MaxConcurrent) > 4<<20 {
		add("PASSWORD_HASH_MEMORY_KIB × PASSWORD_HASH_MAX_CONCURRENT must not exceed 4 GiB")
	}

	// Rate limiting.
	if c.RateLimit.Enabled {
		rl := c.RateLimit
		if rl.GlobalPerMinute < 1 || rl.AuthPerMinute < 1 || rl.SigninAccountPerMinute < 1 || rl.AuthEmergencyPerMinute < 1 {
			add("RATE_LIMIT_*_PER_MINUTE values must be at least 1")
		}
		if rl.LocalMaxKeys < 1000 || rl.LocalMaxKeys > 10_000_000 {
			add("RATE_LIMIT_LOCAL_MAX_KEYS must be between 1000 and 10000000")
		}
	}

	// Mail and outbox.
	switch c.Mail.Provider {
	case "smtp":
		if c.Mail.SMTPHost == "" {
			add("MAIL_SMTP_HOST is required when MAIL_PROVIDER=smtp")
		}
		if !slices.Contains([]string{"starttls", "implicit", "none"}, c.Mail.SMTPTLS) {
			add("MAIL_SMTP_TLS must be starttls, implicit or none")
		}
	case "file", "none":
	default:
		add("MAIL_PROVIDER must be smtp, file or none")
	}
	if strings.ContainsAny(c.Mail.From, "\r\n") || !strings.Contains(c.Mail.From, "@") {
		add("MAIL_FROM must be a single e-mail address, optionally with a name")
	}
	if err := validateOrigin(strings.TrimRight(c.Mail.LinkBaseURL, "/"), c.Env.IsDeployed()); err != nil {
		add("MAIL_LINK_BASE_URL %v", err)
	}
	if c.Mail.SendTimeout <= 0 || c.Outbox.Lease <= c.Mail.SendTimeout {
		add("OUTBOX_LEASE must be longer than MAIL_SEND_TIMEOUT (and both positive)")
	}
	if c.Outbox.BatchSize < 1 || c.Outbox.BatchSize > 500 || c.Outbox.MaxAttempts < 1 || c.Outbox.MaxAttempts > 50 {
		add("OUTBOX_BATCH_SIZE must be 1-500 and OUTBOX_MAX_ATTEMPTS 1-50")
	}
	if c.Outbox.BackoffBase <= 0 || c.Outbox.BackoffMax < c.Outbox.BackoffBase || c.Outbox.PollInterval <= 0 {
		add("OUTBOX_BACKOFF_BASE, OUTBOX_BACKOFF_MAX and OUTBOX_POLL_INTERVAL must be positive, max >= base")
	}

	// Encryption.
	if c.Encryption.ActiveKeyVersion < 1 {
		add("ENCRYPTION_ACTIVE_KEY_VERSION must be at least 1")
	}

	// Requirements for shared, deployed environments.
	if c.Env.IsDeployed() {
		if c.JWT.ActiveKID == "" || c.JWT.PrivateKeyPath == "" || c.JWT.PublicKeysDir == "" {
			add("JWT_ACTIVE_KID, JWT_PRIVATE_KEY_PATH and JWT_PUBLIC_KEYS_DIR are required in %s", c.Env)
		}
		if c.Encryption.KeysDir == "" {
			add("ENCRYPTION_KEYS_DIR is required in %s", c.Env)
		}
		if len(c.Cookie.CSRFSecret.Reveal()) < 32 {
			add("COOKIE_CSRF_SECRET of at least 32 bytes is required in %s", c.Env)
		}
		if c.PasswordBreachCheck != "hibp" {
			add("PASSWORD_BREACH_CHECK must be hibp in %s", c.Env)
		}
		if !c.Cookie.Secure {
			add("COOKIE_SECURE must be true in %s", c.Env)
		}
		if !c.RateLimit.Enabled {
			add("RATE_LIMIT_ENABLED must be true in %s", c.Env)
		}
		if c.Mail.Provider != "smtp" {
			add("MAIL_PROVIDER must be smtp in %s", c.Env)
		}
		if c.Mail.SMTPTLS == "none" {
			add("MAIL_SMTP_TLS must not be none in %s", c.Env)
		}
	}

	return errors.Join(errs...)
}

// LogValue returns a safe summary for startup logs. Secrets are excluded.
func (c *Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", string(c.Env)),
		slog.String("service", c.ServiceName),
		slog.Int("http_port", c.HTTP.Port),
		slog.String("log_level", c.Log.Level),
		slog.Int("db_max_conns", int(c.Database.MaxConns)),
		slog.String("jwt_access_ttl", c.JWT.AccessTTL.String()),
		slog.String("jwt_refresh_ttl", c.JWT.RefreshTTL.String()),
		slog.Bool("rate_limit_enabled", c.RateLimit.Enabled),
		slog.Int("cors_origins", len(c.HTTP.CORSAllowedOrigins)),
		slog.Int("trusted_proxies", len(c.HTTP.TrustedProxies)),
	)
}

func validateOrigin(origin string, deployed bool) error {
	if origin == "*" {
		return errors.New("wildcard origins are not allowed")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("must be an absolute http(s) origin")
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("must be scheme://host[:port] only")
	}
	if deployed && u.Scheme != "https" {
		return errors.New("must use https")
	}
	return nil
}

func validIPOrCIDR(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// validatePostgresURL checks shape without echoing the URL (it holds a password).
func validatePostgresURL(raw string, deployed bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		return errors.New("must be a postgres:// URL with a host")
	}
	if deployed {
		switch u.Query().Get("sslmode") {
		case "require", "verify-ca", "verify-full":
		default:
			return errors.New("must set sslmode=require, verify-ca or verify-full")
		}
	}
	return nil
}

// validateRedisURL checks shape without echoing the URL (it may hold a password).
func validateRedisURL(raw string, deployed bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" {
		return errors.New("must be a redis:// or rediss:// URL with a host")
	}
	if deployed && u.Scheme != "rediss" {
		return errors.New("must use TLS (rediss://)")
	}
	return nil
}
