package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var testCfg = TokenConfig{
	Issuer: "backend-api", AccessAudience: "api", RefreshAudience: "refresh", MFAAudience: "mfa",
	AccessTTL: 10 * time.Minute, RefreshTTL: 720 * time.Hour, MFAChallengeTTL: 5 * time.Minute,
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTokens(t *testing.T) (*TokenService, *Keyring, *clock) {
	t.Helper()
	kr, err := GenerateKeyring("k1")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTokenService(kr, testCfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	ts.now = c.now
	return ts, kr, c
}

var (
	uid = uuid.MustParse("01900000-0000-7000-8000-0000000000a1")
	sid = uuid.MustParse("01900000-0000-7000-8000-0000000000b1")
)

// segments splits a compact JWS and decodes header and payload.
func segments(t *testing.T, tok string) (map[string]any, map[string]any, []string) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %s", tok)
	}
	var h, p map[string]any
	for i, dst := range []*map[string]any{&h, &p} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatal(err)
		}
	}
	return h, p, parts
}

// forge signs arbitrary header/claims with key (for attack tests).
func forge(t *testing.T, method jwt.SigningMethod, key any, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	for k, v := range header {
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func baseAccessClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "backend-api", "sub": uid.String(), "aud": []string{"api"},
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "jti": "abc123",
		"sid": sid.String(), "tv": 1, "av": 1,
	}
}

func TestAccessTokenRoundTripAndShape(t *testing.T) {
	ts, _, c := newTokens(t)
	tok, issued, err := ts.IssueAccess(uid, sid, 3, 7)
	if err != nil {
		t.Fatal(err)
	}
	h, p, _ := segments(t, tok)
	if h["alg"] != "EdDSA" || h["typ"] != "at+jwt" || h["kid"] != "k1" || len(h) != 3 {
		t.Fatalf("header = %v", h)
	}
	wantKeys := []string{"iss", "sub", "aud", "iat", "exp", "jti", "sid", "tv", "av"}
	if len(p) != len(wantKeys) {
		t.Fatalf("payload has %d claims, want exactly %v: %v", len(p), wantKeys, p)
	}
	for _, k := range wantKeys {
		if _, ok := p[k]; !ok {
			t.Fatalf("missing claim %s", k)
		}
	}
	if _, hasScopes := p["scopes"]; hasScopes {
		t.Fatal("permissions must never be embedded in the token")
	}

	got, err := ts.VerifyAccess(tok)
	if err != nil {
		t.Fatal(err)
	}
	if got != issued || got.UserID != uid || got.SessionID != sid || got.TokenVersion != 3 || got.AuthzVersion != 7 {
		t.Fatalf("claims = %+v, issued %+v", got, issued)
	}
	if got.ExpiresAt.Sub(c.t) != 10*time.Minute {
		t.Fatalf("lifetime = %v", got.ExpiresAt.Sub(c.t))
	}
}

func TestRefreshAndMFARoundTrip(t *testing.T) {
	ts, _, c := newTokens(t)
	fam := uuid.Must(uuid.NewV7())
	rt, rc, err := ts.IssueRefresh(uid, sid, fam, 2, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ts.VerifyRefresh(rt)
	if err != nil || got != rc || got.FamilyID != fam || len(got.JTI) != 43 {
		t.Fatalf("refresh: %+v %v", got, err)
	}
	// notAfter caps expiry at the session's end.
	cap := c.t.Add(time.Hour)
	_, capped, err := ts.IssueRefresh(uid, sid, fam, 2, cap)
	if err != nil || !capped.ExpiresAt.Equal(cap) {
		t.Fatalf("notAfter not applied: %v %v", capped.ExpiresAt, err)
	}
	if _, _, err := ts.IssueRefresh(uid, sid, fam, 2, c.t.Add(-time.Second)); err == nil {
		t.Fatal("issued an already-expired refresh token")
	}

	mt, mc, err := ts.IssueMFAChallenge(uid, 4)
	if err != nil {
		t.Fatal(err)
	}
	gotM, err := ts.VerifyMFAChallenge(mt)
	if err != nil || gotM != mc {
		t.Fatalf("mfa: %+v %v", gotM, err)
	}
}

func TestTokenKindsAreNotInterchangeable(t *testing.T) {
	ts, _, _ := newTokens(t)
	access, _, _ := ts.IssueAccess(uid, sid, 1, 1)
	refresh, _, _ := ts.IssueRefresh(uid, sid, sid, 1, time.Time{})
	mfa, _, _ := ts.IssueMFAChallenge(uid, 1)

	if _, err := ts.VerifyAccess(refresh); !errors.Is(err, ErrTokenInvalid) {
		t.Error("refresh token accepted as access token")
	}
	if _, err := ts.VerifyAccess(mfa); !errors.Is(err, ErrTokenInvalid) {
		t.Error("MFA token accepted as access token")
	}
	if _, err := ts.VerifyRefresh(access); !errors.Is(err, ErrTokenInvalid) {
		t.Error("access token accepted as refresh token")
	}
	if _, err := ts.VerifyRefresh(mfa); !errors.Is(err, ErrTokenInvalid) {
		t.Error("MFA token accepted as refresh token")
	}
	if _, err := ts.VerifyMFAChallenge(access); !errors.Is(err, ErrTokenInvalid) {
		t.Error("access token accepted as MFA token")
	}
	if _, err := ts.VerifyMFAChallenge(refresh); !errors.Is(err, ErrTokenInvalid) {
		t.Error("refresh token accepted as MFA token")
	}
}

func TestExpiryAndClock(t *testing.T) {
	ts, _, c := newTokens(t)
	tok, _, _ := ts.IssueAccess(uid, sid, 1, 1)

	c.t = c.t.Add(10*time.Minute + clockLeeway - time.Second)
	if _, err := ts.VerifyAccess(tok); err != nil {
		t.Fatalf("within leeway: %v", err)
	}
	c.t = c.t.Add(2 * time.Second)
	if _, err := ts.VerifyAccess(tok); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired token: %v", err)
	}

	// Issued in the future (beyond leeway): invalid, not "expired".
	ts2, _, c2 := newTokens(t)
	future := c2.t
	c2.t = future.Add(5 * time.Minute)
	tok2, _, _ := ts2.IssueAccess(uid, sid, 1, 1)
	c2.t = future
	if _, err := ts2.VerifyAccess(tok2); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("future iat: %v", err)
	}
}

func TestExpiredButForgedIsInvalidNotExpired(t *testing.T) {
	ts, _, c := newTokens(t)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	claims := baseAccessClaims(c.t.Add(-time.Hour))
	tok := forge(t, jwt.SigningMethodEdDSA, otherKey, map[string]any{"typ": "at+jwt", "kid": "k1"}, claims)
	if _, err := ts.VerifyAccess(tok); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("expired token with bad signature must be invalid, got %v", err)
	}
}

func TestAttacksRejected(t *testing.T) {
	ts, kr, c := newTokens(t)
	good := map[string]any{"typ": "at+jwt", "kid": "k1"}
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := kr.public["k1"]

	with := func(mut func(jwt.MapClaims)) jwt.MapClaims {
		m := baseAccessClaims(c.t)
		mut(m)
		return m
	}

	cases := map[string]string{
		"valid control": forge(t, jwt.SigningMethodEdDSA, kr.signer, good, baseAccessClaims(c.t)),

		"alg none": func() string {
			tok := jwt.NewWithClaims(jwt.SigningMethodNone, baseAccessClaims(c.t))
			tok.Header["typ"], tok.Header["kid"] = "at+jwt", "k1"
			s, _ := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
			return s
		}(),
		"HS256 keyed with the public key": forge(t, jwt.SigningMethodHS256, []byte(pub), good, baseAccessClaims(c.t)),
		"RS256":                           forge(t, jwt.SigningMethodRS256, rsaKey, good, baseAccessClaims(c.t)),
		"signed by unknown key":           forge(t, jwt.SigningMethodEdDSA, otherKey, good, baseAccessClaims(c.t)),
		"unknown kid":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, map[string]any{"typ": "at+jwt", "kid": "nope"}, baseAccessClaims(c.t)),
		"missing kid":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, map[string]any{"typ": "at+jwt"}, baseAccessClaims(c.t)),
		"wrong typ":                       forge(t, jwt.SigningMethodEdDSA, kr.signer, map[string]any{"typ": "JWT", "kid": "k1"}, baseAccessClaims(c.t)),
		"jku header":                      forge(t, jwt.SigningMethodEdDSA, kr.signer, map[string]any{"typ": "at+jwt", "kid": "k1", "jku": "https://evil.example/keys"}, baseAccessClaims(c.t)),
		"crit header":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, map[string]any{"typ": "at+jwt", "kid": "k1", "crit": []string{"x"}}, baseAccessClaims(c.t)),
		"wrong issuer":                    forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["iss"] = "someone-else" })),
		"wrong audience":                  forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["aud"] = []string{"refresh"} })),
		"two audiences":                   forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["aud"] = []string{"api", "other"} })),
		"extra scopes claim":              forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["scopes"] = []string{"users:delete"} })),
		"nbf present":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["nbf"] = c.t.Unix() })),
		"missing exp":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { delete(m, "exp") })),
		"missing iat":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { delete(m, "iat") })),
		"missing jti":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { delete(m, "jti") })),
		"missing sid":                     forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { delete(m, "sid") })),
		"sub not a uuid":                  forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["sub"] = "admin" })),
		"tv zero":                         forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["tv"] = 0 })),
		"tv as string":                    forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["tv"] = "1" })),
		"lifetime longer than issued":     forge(t, jwt.SigningMethodEdDSA, kr.signer, good, with(func(m jwt.MapClaims) { m["exp"] = c.t.Add(24 * time.Hour).Unix() })),
		"empty":                           "",
		"garbage":                         "not.a.jwt",
		"oversized":                       strings.Repeat("a", maxTokenBytes+1),
	}

	for name, tok := range cases {
		_, err := ts.VerifyAccess(tok)
		if name == "valid control" {
			if err != nil {
				t.Fatalf("control token rejected: %v", err)
			}
			continue
		}
		if !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: want ErrTokenInvalid, got %v", name, err)
		}
	}
}

func TestTamperingDetected(t *testing.T) {
	ts, _, _ := newTokens(t)
	tok, _, _ := ts.IssueAccess(uid, sid, 1, 1)
	_, p, parts := segments(t, tok)

	p["tv"] = 99 // try to resurrect a revoked token version
	raw, _ := json.Marshal(p)
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + parts[2]
	if _, err := ts.VerifyAccess(tampered); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("tampered payload accepted")
	}

	sig := []byte(parts[2])
	sig[5] ^= 1
	if _, err := ts.VerifyAccess(parts[0] + "." + parts[1] + "." + string(sig)); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("tampered signature accepted")
	}
	// Non-canonical base64 (padding) must not be accepted.
	if _, err := ts.VerifyAccess(tok + "="); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("padded token accepted")
	}
}

func TestKeyRotation(t *testing.T) {
	_, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	oldPub := oldPriv.Public().(ed25519.PublicKey)

	oldRing, _ := NewKeyring("2026-11", oldPriv, nil)
	oldSvc, _ := NewTokenService(oldRing, testCfg)
	oldToken, _, _ := oldSvc.IssueRefresh(uid, sid, sid, 1, time.Time{})

	// Step 3 of rotation: new active key, old public key still trusted.
	rotated, err := NewKeyring("2026-12", newPriv, map[string]ed25519.PublicKey{"2026-11": oldPub})
	if err != nil {
		t.Fatal(err)
	}
	svc, _ := NewTokenService(rotated, testCfg)
	if _, err := svc.VerifyRefresh(oldToken); err != nil {
		t.Fatalf("token signed with previous key rejected during rotation: %v", err)
	}
	newToken, _, _ := svc.IssueAccess(uid, sid, 1, 1)
	h, _, _ := segments(t, newToken)
	if h["kid"] != "2026-12" {
		t.Fatalf("new tokens must use the new kid, got %v", h["kid"])
	}

	// Step 4: old public key removed -> old tokens stop verifying.
	final, _ := NewKeyring("2026-12", newPriv, nil)
	svc2, _ := NewTokenService(final, testCfg)
	if _, err := svc2.VerifyRefresh(oldToken); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("token signed with retired key still accepted")
	}
	if _, err := svc2.VerifyAccess(newToken); err != nil {
		t.Fatalf("current token rejected: %v", err)
	}
}

func TestKeyringValidation(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := NewKeyring("k1", priv, map[string]ed25519.PublicKey{"k1": other.Public().(ed25519.PublicKey)}); err == nil {
		t.Error("mismatched public key for active kid accepted")
	}
	for _, kid := range []string{"", "has space", "../etc", strings.Repeat("a", 65)} {
		if _, err := NewKeyring(kid, priv, nil); err == nil {
			t.Errorf("kid %q accepted", kid)
		}
	}
	if _, err := NewKeyring("k1", priv, map[string]ed25519.PublicKey{"bad kid!": other.Public().(ed25519.PublicKey)}); err == nil {
		t.Error("invalid public kid accepted")
	}
	if _, err := NewKeyring("k1", ed25519.PrivateKey{1, 2, 3}, nil); err == nil {
		t.Error("short private key accepted")
	}
}

func TestLoadKeyringFromFiles(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, prevPriv, _ := ed25519.GenerateKey(rand.Reader)
	privPEM, pubPEM, _ := EncodeKeyPair(priv)
	_, prevPubPEM, _ := EncodeKeyPair(prevPriv)

	pubDir := filepath.Join(dir, "public")
	must(t, os.MkdirAll(pubDir, 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "active.pem"), privPEM, 0o600))
	must(t, os.WriteFile(filepath.Join(pubDir, "2026-12.pem"), pubPEM, 0o644))
	must(t, os.WriteFile(filepath.Join(pubDir, "2026-11.pem"), prevPubPEM, 0o644))
	must(t, os.WriteFile(filepath.Join(pubDir, "README.txt"), []byte("ignored"), 0o644))

	kr, err := LoadKeyring("2026-12", filepath.Join(dir, "active.pem"), pubDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(kr.KIDs(), ","); got != "2026-11,2026-12" {
		t.Fatalf("kids = %s", got)
	}

	// Active kid whose public file belongs to another key: refuse to start.
	if _, err := LoadKeyring("2026-11", filepath.Join(dir, "active.pem"), pubDir); err == nil {
		t.Fatal("active kid with mismatched public key accepted")
	}
	// A public key file in the private slot is rejected.
	if _, err := LoadKeyring("2026-12", filepath.Join(pubDir, "2026-12.pem"), pubDir); err == nil {
		t.Fatal("public key accepted as private key")
	}
	if _, err := LoadKeyring("2026-12", filepath.Join(dir, "missing.pem"), pubDir); err == nil {
		t.Fatal("missing private key accepted")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
