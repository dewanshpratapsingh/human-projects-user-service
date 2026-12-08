package config

import "log/slog"

const redacted = "[REDACTED]"

// Secret holds a sensitive configuration value (connection strings with
// passwords, key material). It never prints, marshals or logs its contents;
// call Reveal at the single point where the raw value is needed.
type Secret string

// Reveal returns the raw secret value.
func (s Secret) Reveal() string { return string(s) }

// IsSet reports whether the secret has a non-empty value.
func (s Secret) IsSet() bool { return s != "" }

// String implements fmt.Stringer, so %s and %v print a placeholder.
func (s Secret) String() string { return redacted }

// GoString keeps %#v from leaking the value.
func (s Secret) GoString() string { return redacted }

// MarshalText keeps JSON/YAML/text encoders from leaking the value.
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// UnmarshalText lets the env parser populate the value.
func (s *Secret) UnmarshalText(b []byte) error {
	*s = Secret(b)
	return nil
}

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }
