package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/google/uuid"
)

// CSRF issues and checks signed double-submit tokens for the cookie-based
// web refresh flow. A token is
//
//	base64url(nonce) "." base64url(HMAC-SHA256(secret, "csrf|" sid "|" nonce))
//
// It is set in a JavaScript-readable cookie and must be echoed in the
// X-CSRF-Token header. The server checks that header and cookie are equal
// and that the MAC is valid for the session named in the refresh token, so
// a token planted by a sibling subdomain or another session is useless.
type CSRF struct {
	secret []byte
}

// NewCSRF returns a CSRF helper. secret must be at least 32 bytes; an empty
// secret generates a random one (development: tokens die on restart).
func NewCSRF(secret []byte) (*CSRF, error) {
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
	}
	if len(secret) < 32 {
		return nil, errors.New("auth: CSRF secret must be at least 32 bytes")
	}
	return &CSRF{secret: secret}, nil
}

// Issue returns a new token bound to sessionID.
func (c *CSRF) Issue(sessionID uuid.UUID) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	n := base64.RawURLEncoding.EncodeToString(nonce)
	return n + "." + base64.RawURLEncoding.EncodeToString(c.mac(sessionID, n)), nil
}

// Verify reports whether header and cookie carry the same token and the
// token was issued for sessionID.
func (c *CSRF) Verify(sessionID uuid.UUID, header, cookie string) bool {
	if header == "" || cookie == "" || len(header) > 256 {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(header), []byte(cookie)) != 1 {
		return false
	}
	n, sig, ok := strings.Cut(header, ".")
	if !ok {
		return false
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil {
		return false
	}
	return hmac.Equal(got, c.mac(sessionID, n))
}

func (c *CSRF) mac(sessionID uuid.UUID, nonce string) []byte {
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte("csrf|" + sessionID.String() + "|" + nonce))
	return m.Sum(nil)
}
