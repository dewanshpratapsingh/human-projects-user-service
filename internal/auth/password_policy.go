package auth

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"backend/internal/platform/apperr"
)

// Password policy (NIST SP 800-63B §3.1.1.2):
//
//   - 8 to 128 characters, counted after NFKC normalization. No silent
//     truncation: anything longer is rejected, never cut.
//   - Any printable Unicode, including spaces, is allowed; no composition
//     rules ("must contain a digit"), which NIST advises against.
//   - Control characters are rejected.
//   - The password may not equal the account's e-mail address or its local
//     part (case-insensitive).
//   - Breached-password screening plugs in through BreachChecker.
//
// Hash and Verify NFKC-normalize too, so "ﬁ" and "fi" are the same password
// on every device.
const (
	MinPasswordRunes = 8
	MaxPasswordRunes = 128
	// maxPasswordBytes caps work before counting runes (4 bytes per rune).
	maxPasswordBytes = MaxPasswordRunes * 4
)

func normalizePassword(s string) string { return norm.NFKC.String(s) }

// ValidatePassword checks a new password against the policy. field is the
// JSON pointer to report ("/password", "/new_password"). email may be empty.
// Error messages never include the password.
func ValidatePassword(field, password, email string) error {
	if password == "" {
		return apperr.Invalid(field, apperr.CodeRequired, "password is required")
	}
	if len(password) > maxPasswordBytes {
		return apperr.Invalid(field, apperr.CodeTooLong, "password must be at most 128 characters")
	}
	if !utf8.ValidString(password) {
		return apperr.Invalid(field, apperr.CodeInvalidFormat, "password is not valid text")
	}
	p := normalizePassword(password)
	switch n := utf8.RuneCountInString(p); {
	case n < MinPasswordRunes:
		return apperr.Invalid(field, apperr.CodeTooShort, "password must be at least 8 characters")
	case n > MaxPasswordRunes:
		return apperr.Invalid(field, apperr.CodeTooLong, "password must be at most 128 characters")
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return apperr.Invalid(field, apperr.CodeInvalidFormat, "password contains control characters")
		}
	}
	if email != "" {
		lp := strings.ToLower(p)
		e := strings.ToLower(email)
		local, _, _ := strings.Cut(e, "@")
		if lp == e || lp == local {
			return apperr.Invalid(field, apperr.CodeInvalidValue, "password must not be your e-mail address")
		}
	}
	return nil
}

// CheckPasswordLength is the cheap pre-check for sign-in: it rejects input
// that can never be a valid password before any hashing is done, so an
// attacker cannot make the server hash megabytes. It does not reveal
// anything beyond the published length limits.
func CheckPasswordLength(password string) bool {
	return password != "" && len(password) <= maxPasswordBytes
}

// BreachChecker screens new passwords against known breach corpora. The
// implementation (a local list or the Have I Been Pwned range API, which
// only receives a 5-character SHA-1 prefix) is chosen when sign-up is
// wired in Stage 10. A nil checker skips screening.
type BreachChecker interface {
	IsBreached(ctx context.Context, password string) (bool, error)
}

// CheckBreached applies c to password, reporting a validation error for
// field when the password is known to be breached. Checker failures are
// returned as errors so the caller decides whether to fail open or closed.
func CheckBreached(ctx context.Context, c BreachChecker, field, password string) error {
	if c == nil {
		return nil
	}
	breached, err := c.IsBreached(ctx, normalizePassword(password))
	if err != nil {
		return err
	}
	if breached {
		return apperr.Invalid(field, apperr.CodeInvalidValue, "this password has appeared in a data breach; choose another")
	}
	return nil
}
