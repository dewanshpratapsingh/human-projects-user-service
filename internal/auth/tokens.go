package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Token profiles. The three kinds can never be used in place of each
// other: each has its own audience, header typ and claim set, and the
// verifier for one rejects the others.
//
//	access   typ=at+jwt  aud=api      sub iss aud iat exp jti sid tv av
//	refresh  typ=JWT     aud=refresh  sub iss aud iat exp jti sid fam tv purpose=refresh
//	mfa      typ=JWT     aud=mfa      sub iss aud iat exp jti tv purpose=mfa
const (
	typAccess  = "at+jwt" // RFC 9068
	typGeneric = "JWT"

	purposeRefresh = "refresh"
	purposeMFA     = "mfa"

	// clockLeeway tolerates small clock differences between instances.
	clockLeeway = 30 * time.Second
	// maxTokenBytes rejects absurd inputs before any parsing.
	maxTokenBytes = 4096
)

// Errors returned by the verifiers. ErrTokenExpired is only returned for a
// token whose signature and claims are otherwise valid.
var (
	ErrTokenInvalid = errors.New("auth: token invalid")
	ErrTokenExpired = errors.New("auth: token expired")
)

// TokenConfig configures a TokenService.
type TokenConfig struct {
	Issuer          string
	AccessAudience  string
	RefreshAudience string
	MFAAudience     string
	AccessTTL       time.Duration
	RefreshTTL      time.Duration
	MFAChallengeTTL time.Duration
}

// TokenService issues and verifies JWTs with Ed25519.
type TokenService struct {
	keys *Keyring
	cfg  TokenConfig
	now  func() time.Time
}

// NewTokenService returns a TokenService.
func NewTokenService(keys *Keyring, cfg TokenConfig) (*TokenService, error) {
	if keys == nil {
		return nil, errors.New("auth: keyring is required")
	}
	if cfg.Issuer == "" || cfg.AccessAudience == "" || cfg.RefreshAudience == "" || cfg.MFAAudience == "" {
		return nil, errors.New("auth: issuer and audiences are required")
	}
	if cfg.AccessAudience == cfg.RefreshAudience || cfg.AccessAudience == cfg.MFAAudience || cfg.RefreshAudience == cfg.MFAAudience {
		return nil, errors.New("auth: token audiences must differ")
	}
	if cfg.AccessTTL <= 0 || cfg.RefreshTTL <= 0 || cfg.MFAChallengeTTL <= 0 {
		return nil, errors.New("auth: token lifetimes must be positive")
	}
	return &TokenService{keys: keys, cfg: cfg, now: time.Now}, nil
}

// ---------------------------------------------------------------- domain claims

// AccessClaims are the verified contents of an access token.
type AccessClaims struct {
	UserID       uuid.UUID
	SessionID    uuid.UUID
	TokenVersion int64
	AuthzVersion int64
	JTI          string
	IssuedAt     time.Time
	ExpiresAt    time.Time
}

// RefreshClaims are the verified contents of a refresh token.
type RefreshClaims struct {
	UserID       uuid.UUID
	SessionID    uuid.UUID
	FamilyID     uuid.UUID
	TokenVersion int64
	JTI          string
	IssuedAt     time.Time
	ExpiresAt    time.Time
}

// MFAChallengeClaims are the verified contents of an MFA challenge token.
type MFAChallengeClaims struct {
	UserID       uuid.UUID
	TokenVersion int64
	JTI          string
	ExpiresAt    time.Time
}

// ---------------------------------------------------------------- wire claims

// Wire structs reject unknown JSON members, so a token carrying claims we
// did not issue (nbf, scopes, roles, ...) never verifies.

type accessWire struct {
	jwt.RegisteredClaims
	SessionID    string `json:"sid"`
	TokenVersion int64  `json:"tv"`
	AuthzVersion int64  `json:"av"`
}

type refreshWire struct {
	jwt.RegisteredClaims
	SessionID    string `json:"sid"`
	FamilyID     string `json:"fam"`
	TokenVersion int64  `json:"tv"`
	Purpose      string `json:"purpose"`
}

type mfaWire struct {
	jwt.RegisteredClaims
	TokenVersion int64  `json:"tv"`
	Purpose      string `json:"purpose"`
}

func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func (w *accessWire) UnmarshalJSON(b []byte) error {
	type plain accessWire
	return strictDecode(b, (*plain)(w))
}

func (w *refreshWire) UnmarshalJSON(b []byte) error {
	type plain refreshWire
	return strictDecode(b, (*plain)(w))
}

func (w *mfaWire) UnmarshalJSON(b []byte) error {
	type plain mfaWire
	return strictDecode(b, (*plain)(w))
}

// ---------------------------------------------------------------- issue

// IssueAccess signs an access token for a session.
func (s *TokenService) IssueAccess(userID, sessionID uuid.UUID, tokenVersion, authzVersion int64) (string, AccessClaims, error) {
	now := s.now().UTC().Truncate(time.Second)
	jti, err := randomID(16)
	if err != nil {
		return "", AccessClaims{}, err
	}
	exp := now.Add(s.cfg.AccessTTL)
	w := accessWire{
		RegisteredClaims: s.registered(userID, s.cfg.AccessAudience, jti, now, exp),
		SessionID:        sessionID.String(),
		TokenVersion:     tokenVersion,
		AuthzVersion:     authzVersion,
	}
	tok, err := s.sign(typAccess, w)
	if err != nil {
		return "", AccessClaims{}, err
	}
	return tok, AccessClaims{
		UserID: userID, SessionID: sessionID, TokenVersion: tokenVersion, AuthzVersion: authzVersion,
		JTI: jti, IssuedAt: now, ExpiresAt: exp,
	}, nil
}

// IssueRefresh signs a refresh token. notAfter (zero = none) caps the
// expiry, e.g. at the session's own expiry. The jti is 32 random bytes,
// which is what the database stores.
func (s *TokenService) IssueRefresh(userID, sessionID, familyID uuid.UUID, tokenVersion int64, notAfter time.Time) (string, RefreshClaims, error) {
	now := s.now().UTC().Truncate(time.Second)
	jti, err := randomID(32)
	if err != nil {
		return "", RefreshClaims{}, err
	}
	exp := now.Add(s.cfg.RefreshTTL)
	if !notAfter.IsZero() && notAfter.Before(exp) {
		exp = notAfter.UTC().Truncate(time.Second)
	}
	if !exp.After(now) {
		return "", RefreshClaims{}, errors.New("auth: refresh token would already be expired")
	}
	w := refreshWire{
		RegisteredClaims: s.registered(userID, s.cfg.RefreshAudience, jti, now, exp),
		SessionID:        sessionID.String(),
		FamilyID:         familyID.String(),
		TokenVersion:     tokenVersion,
		Purpose:          purposeRefresh,
	}
	tok, err := s.sign(typGeneric, w)
	if err != nil {
		return "", RefreshClaims{}, err
	}
	return tok, RefreshClaims{
		UserID: userID, SessionID: sessionID, FamilyID: familyID, TokenVersion: tokenVersion,
		JTI: jti, IssuedAt: now, ExpiresAt: exp,
	}, nil
}

// IssueMFAChallenge signs the short-lived token returned by sign-in when a
// second factor is required. It is accepted only by /v1/auth/mfa/verify.
func (s *TokenService) IssueMFAChallenge(userID uuid.UUID, tokenVersion int64) (string, MFAChallengeClaims, error) {
	now := s.now().UTC().Truncate(time.Second)
	jti, err := randomID(16)
	if err != nil {
		return "", MFAChallengeClaims{}, err
	}
	exp := now.Add(s.cfg.MFAChallengeTTL)
	w := mfaWire{
		RegisteredClaims: s.registered(userID, s.cfg.MFAAudience, jti, now, exp),
		TokenVersion:     tokenVersion,
		Purpose:          purposeMFA,
	}
	tok, err := s.sign(typGeneric, w)
	if err != nil {
		return "", MFAChallengeClaims{}, err
	}
	return tok, MFAChallengeClaims{UserID: userID, TokenVersion: tokenVersion, JTI: jti, ExpiresAt: exp}, nil
}

func (s *TokenService) registered(sub uuid.UUID, aud, jti string, iat, exp time.Time) jwt.RegisteredClaims {
	return jwt.RegisteredClaims{
		Issuer:    s.cfg.Issuer,
		Subject:   sub.String(),
		Audience:  jwt.ClaimStrings{aud},
		IssuedAt:  jwt.NewNumericDate(iat),
		ExpiresAt: jwt.NewNumericDate(exp),
		ID:        jti,
	}
}

func (s *TokenService) sign(typ string, claims jwt.Claims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	t.Header["typ"] = typ
	t.Header["kid"] = s.keys.activeKID
	out, err := t.SignedString(s.keys.signer)
	if err != nil {
		return "", fmt.Errorf("auth: sign token: %w", err)
	}
	return out, nil
}

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ---------------------------------------------------------------- verify

// VerifyAccess checks signature, header, issuer, audience, lifetime and the
// exact claim set of an access token. It does NOT check revocation: the
// authentication middleware compares tv/av/sid with the database.
func (s *TokenService) VerifyAccess(token string) (AccessClaims, error) {
	var w accessWire
	if err := s.parse(token, typAccess, s.cfg.AccessAudience, s.cfg.AccessTTL, &w, &w.RegisteredClaims); err != nil {
		return AccessClaims{}, err
	}
	sub, err1 := uuid.Parse(w.Subject)
	sid, err2 := uuid.Parse(w.SessionID)
	if err1 != nil || err2 != nil || w.TokenVersion < 1 || w.AuthzVersion < 1 {
		return AccessClaims{}, ErrTokenInvalid
	}
	return AccessClaims{
		UserID: sub, SessionID: sid, TokenVersion: w.TokenVersion, AuthzVersion: w.AuthzVersion,
		JTI: w.ID, IssuedAt: w.IssuedAt.Time.UTC(), ExpiresAt: w.ExpiresAt.Time.UTC(),
	}, nil
}

// VerifyRefresh checks a refresh token. The caller must still look up its
// jti in the database (rotation and reuse detection).
func (s *TokenService) VerifyRefresh(token string) (RefreshClaims, error) {
	var w refreshWire
	if err := s.parse(token, typGeneric, s.cfg.RefreshAudience, s.cfg.RefreshTTL, &w, &w.RegisteredClaims); err != nil {
		return RefreshClaims{}, err
	}
	sub, err1 := uuid.Parse(w.Subject)
	sid, err2 := uuid.Parse(w.SessionID)
	fam, err3 := uuid.Parse(w.FamilyID)
	if err1 != nil || err2 != nil || err3 != nil || w.Purpose != purposeRefresh || w.TokenVersion < 1 || len(w.ID) != 43 {
		return RefreshClaims{}, ErrTokenInvalid
	}
	return RefreshClaims{
		UserID: sub, SessionID: sid, FamilyID: fam, TokenVersion: w.TokenVersion,
		JTI: w.ID, IssuedAt: w.IssuedAt.Time.UTC(), ExpiresAt: w.ExpiresAt.Time.UTC(),
	}, nil
}

// VerifyMFAChallenge checks an MFA challenge token.
func (s *TokenService) VerifyMFAChallenge(token string) (MFAChallengeClaims, error) {
	var w mfaWire
	if err := s.parse(token, typGeneric, s.cfg.MFAAudience, s.cfg.MFAChallengeTTL, &w, &w.RegisteredClaims); err != nil {
		return MFAChallengeClaims{}, err
	}
	sub, err := uuid.Parse(w.Subject)
	if err != nil || w.Purpose != purposeMFA || w.TokenVersion < 1 {
		return MFAChallengeClaims{}, ErrTokenInvalid
	}
	return MFAChallengeClaims{UserID: sub, TokenVersion: w.TokenVersion, JTI: w.ID, ExpiresAt: w.ExpiresAt.Time.UTC()}, nil
}

// allowedHeader lists the only JOSE header parameters we accept. Anything
// else (jku, jwk, x5u, x5c, crit, cty, ...) could redirect key selection or
// demand processing we do not do.
var allowedHeader = map[string]bool{"alg": true, "kid": true, "typ": true}

func (s *TokenService) parse(token, wantTyp, wantAud string, maxLifetime time.Duration, claims jwt.Claims, rc *jwt.RegisteredClaims) error {
	if token == "" || len(token) > maxTokenBytes {
		return ErrTokenInvalid
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(s.cfg.Issuer),
		jwt.WithAudience(wantAud),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockLeeway),
		jwt.WithTimeFunc(s.now),
		jwt.WithStrictDecoding(),
	)
	_, err := parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		for k := range t.Header {
			if !allowedHeader[k] {
				return nil, ErrTokenInvalid
			}
		}
		if typ, _ := t.Header["typ"].(string); typ != wantTyp {
			return nil, ErrTokenInvalid
		}
		kid, _ := t.Header["kid"].(string)
		pk, ok := s.keys.publicKey(kid)
		if !ok {
			return nil, ErrTokenInvalid
		}
		return pk, nil
	})
	if err != nil {
		// golang-jwt checks the signature before the claims, so an expiry
		// error means an authentic but expired token.
		if errors.Is(err, jwt.ErrTokenExpired) && !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
			return ErrTokenExpired
		}
		return ErrTokenInvalid
	}

	// Claims golang-jwt treats as optional but we require.
	if rc.IssuedAt == nil || rc.ID == "" || rc.Subject == "" || rc.NotBefore != nil || len(rc.Audience) != 1 {
		return ErrTokenInvalid
	}
	// A token must not live longer than we would ever issue it for.
	if rc.ExpiresAt.Sub(rc.IssuedAt.Time) > maxLifetime+clockLeeway {
		return ErrTokenInvalid
	}
	return nil
}
