package user

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"

	"backend/internal/platform/apperr"
)

// E-mail policy
//
//   - Surrounding whitespace is trimmed and the address is NFC-normalized.
//   - Local part: dot-atom only (RFC 5322 atext plus Unicode letters, digits
//     and marks per RFC 6531). No quoted strings, comments or whitespace.
//     It is stored as typed: dots and "+tag" suffixes are meaningful to the
//     mailbox provider and are never removed.
//   - Domain: converted with IDNA (UTS #46 lookup profile) to lowercase
//     ASCII, so "Bücher.Example" is stored as "xn--bcher-kva.example".
//     At least two labels; IP literals are not accepted.
//   - Limits: local part 64 octets, whole address 254 octets.
//   - Uniqueness and look-ups are case-insensitive (citext column), which
//     matches how virtually every real mailbox provider behaves.
const (
	maxEmailOctets = 254
	maxLocalOctets = 64
	maxNameRunes   = 150
)

var domainProfile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.BidiRule(),
	idna.ValidateLabels(true),
	idna.VerifyDNSLength(true),
	idna.StrictDomainName(true),
)

// NormalizeEmail returns the canonical stored form of an address or a
// validation error for field "/email".
func NormalizeEmail(raw string) (string, error) {
	const field = "/email"
	s := norm.NFC.String(strings.TrimSpace(raw))
	if s == "" {
		return "", apperr.Invalid(field, apperr.CodeRequired, "e-mail is required")
	}
	if !utf8.ValidString(s) || len(s) > maxEmailOctets*4 {
		return "", apperr.Invalid(field, apperr.CodeInvalidFormat, "e-mail address is not valid")
	}

	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at == len(s)-1 || strings.Count(s, "@") != 1 {
		return "", apperr.Invalid(field, apperr.CodeInvalidFormat, "e-mail address is not valid")
	}
	local, domain := s[:at], s[at+1:]

	if len(local) > maxLocalOctets || !validLocalPart(local) {
		return "", apperr.Invalid(field, apperr.CodeInvalidFormat, "e-mail address is not valid")
	}

	ascii, err := domainProfile.ToASCII(domain)
	if err != nil || !validDomain(ascii) {
		return "", apperr.Invalid(field, apperr.CodeInvalidFormat, "e-mail domain is not valid")
	}

	out := local + "@" + ascii
	if len(out) > maxEmailOctets {
		return "", apperr.Invalid(field, apperr.CodeTooLong, "e-mail address is too long")
	}
	return out, nil
}

// atext symbols allowed in a dot-atom local part (RFC 5322 §3.2.3).
const atextSymbols = "!#$%&'*+-/=?^_`{|}~"

func validLocalPart(s string) bool {
	if s == "" || s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		switch {
		case r == '.':
		case r < utf8.RuneSelf:
			alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
			if !alnum && !strings.ContainsRune(atextSymbols, r) {
				return false
			}
		case unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r):
		default:
			return false
		}
	}
	return true
}

func validDomain(ascii string) bool {
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for _, r := range tld {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits // rejects IPv4 literals such as 10.0.0.1
}

// NormalizeFullName trims, NFC-normalizes and collapses inner whitespace.
// Control and invisible formatting characters (including bidi overrides
// used for spoofing) are rejected.
func NormalizeFullName(raw string) (string, error) {
	const field = "/full_name"
	s := norm.NFC.String(raw)
	if !utf8.ValidString(s) {
		return "", apperr.Invalid(field, apperr.CodeInvalidFormat, "name is not valid text")
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) && !unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return "", apperr.Invalid(field, apperr.CodeInvalidFormat, "name contains invisible or control characters")
		}
	}
	s = strings.Join(strings.Fields(s), " ")
	switch n := utf8.RuneCountInString(s); {
	case n == 0:
		return "", apperr.Invalid(field, apperr.CodeRequired, "name is required")
	case n > maxNameRunes:
		return "", apperr.Invalid(field, apperr.CodeTooLong, "name must be at most 150 characters")
	}
	return s, nil
}
