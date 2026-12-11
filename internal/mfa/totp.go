// Package mfa implements TOTP second factors (RFC 6238: HMAC-SHA1,
// 30-second steps, 6 digits, ±1 step of clock drift), recovery codes and
// the encryption of TOTP secrets at rest.
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP is defined over HMAC-SHA1; authenticator apps expect it.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	period    = 30
	digits    = 6
	skewSteps = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random 160-bit secret, base32 without padding.
func NewSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("mfa: secret: %w", err)
	}
	return b32.EncodeToString(b), nil
}

// Step returns the TOTP time-step of t.
func Step(t time.Time) int64 { return t.Unix() / period }

// Code returns the code for secret at time t.
func Code(secret string, t time.Time) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", errors.New("mfa: secret is not base32")
	}
	return codeAt(key, Step(t)), nil
}

func codeAt(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}

// Verify checks code against secret at now, allowing ±1 step of drift,
// and returns the matched time-step. The caller must reject steps at or
// below the factor's last used step (replay).
func Verify(secret, code string, now time.Time) (int64, bool) {
	if len(code) != digits || strings.Trim(code, "0123456789") != "" {
		return 0, false
	}
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return 0, false
	}
	cur := Step(now)
	matched, found := int64(0), 0
	for s := cur - skewSteps; s <= cur+skewSteps; s++ {
		// Compare every candidate in constant time; no early exit.
		if subtle.ConstantTimeCompare([]byte(codeAt(key, s)), []byte(code)) == 1 {
			matched, found = s, 1
		}
	}
	return matched, found == 1
}

// URI returns the otpauth:// URI authenticator apps import (usually as a
// QR code).
func URI(issuer, account, secret string) string {
	label := pathEscape(issuer) + ":" + pathEscape(account)
	return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + queryEscape(issuer) +
		"&algorithm=SHA1&digits=6&period=30"
}

// ---------------------------------------------------------------- recovery codes

const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O, 1/I

// RecoveryCodeCount is how many codes each set holds.
const RecoveryCodeCount = 10

// NewRecoveryCodes returns 10 codes like "AB3D-7KMN-PQ2R" (60 bits each).
func NewRecoveryCodes() ([]string, error) {
	out := make([]string, 0, RecoveryCodeCount)
	seen := map[string]bool{}
	for len(out) < RecoveryCodeCount {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("mfa: recovery code: %w", err)
		}
		var sb strings.Builder
		for i, x := range b {
			if i > 0 && i%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(x)%len(recoveryAlphabet)])
		}
		if c := sb.String(); !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, nil
}

// NormalizeRecoveryCode upper-cases and drops separators and spaces.
func NormalizeRecoveryCode(s string) string {
	s = strings.ToUpper(s)
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, s)
}

// HashRecoveryCode returns the stored form of a code. Codes carry 60 bits
// of randomness, so a fast hash is sufficient (no offline guessing gain
// from a slow one at this entropy).
func HashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte("mfa-recovery:" + NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

func pathEscape(s string) string {
	return strings.NewReplacer("%", "%25", ":", "%3A", "/", "%2F", "?", "%3F", "#", "%23", " ", "%20", "&", "%26").Replace(s)
}

func queryEscape(s string) string {
	return strings.NewReplacer("%", "%25", "&", "%26", "=", "%3D", "+", "%2B", " ", "%20", "#", "%23").Replace(s)
}
