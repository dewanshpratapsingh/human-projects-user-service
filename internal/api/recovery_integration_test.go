package api_test

// Stage 17: e-mail verification, password reset and MFA. Exit criteria:
// end-to-end flows plus MFA security tests.

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"backend/internal/mail"
	"backend/internal/mfa"
	"backend/internal/store"
)

// mailToken returns the token of the newest captured message of kind to local.
func (e *env) mailToken(kind mail.Kind, local string) string {
	e.t.Helper()
	m, ok := e.mail.Last(kind, e.email(local))
	if !ok || m.Token == "" {
		e.t.Fatalf("no %s mail for %s", kind, local)
	}
	return m.Token
}

func (e *env) mailCount(kind mail.Kind, local string) int { return e.mail.Count(kind, e.email(local)) }

// code returns a TOTP code for the next time-step: the test clock moves
// 30 s per code, so every code is fresh (replays are tested explicitly).
func (e *env) code(secret string) string {
	e.t.Helper()
	e.clock.Advance(30 * time.Second)
	c, err := mfa.Code(secret, e.clock.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) me(auth map[string]string) reply {
	e.t.Helper()
	r := e.do("GET", "/v1/users/me", nil, auth)
	expect(e.t, r, http.StatusOK, "")
	return r
}

// backdate moves a one-time token's timestamps into the past.
func (e *env) backdate(table string, local string, created, expires time.Duration) {
	e.t.Helper()
	_, err := e.pool.Exec(context.Background(), `UPDATE `+table+` SET created_at = now() - make_interval(secs => $2), expires_at = now() - make_interval(secs => $3)
		WHERE user_id = (SELECT id FROM users WHERE email = $1) AND used_at IS NULL`,
		e.email(local), created.Seconds(), expires.Seconds())
	if err != nil {
		e.t.Fatal(err)
	}
}

func TestEmailVerification(t *testing.T) {
	e := newMFAEnv(t)
	s := e.account("ver", "verify-password-1")
	auth := bearer(s.str("access_token"))
	tok := e.mailToken(mail.KindVerifyEmail, "ver")
	if e.me(auth).body["email_verified"] != false {
		t.Fatal("verified before confirming")
	}

	// Registering the address again sends "you already have an account".
	expect(t, e.signup("ver", "another-password-1"), http.StatusAccepted, "")
	if e.mailCount(mail.KindAccountExists, "ver") != 1 || e.mailCount(mail.KindVerifyEmail, "ver") != 1 {
		t.Fatal("duplicate signup mails")
	}

	// Resend within the cooldown sends nothing; after it, a new token that
	// replaces the old one.
	expect(t, e.do("POST", "/v1/auth/resend-verification", map[string]string{"email": e.email("ver")}, nil), http.StatusAccepted, "")
	if e.mailCount(mail.KindVerifyEmail, "ver") != 1 {
		t.Fatal("resend ignored the cooldown")
	}
	e.backdate("email_verification_tokens", "ver", 2*time.Minute, -time.Hour)
	expect(t, e.do("POST", "/v1/auth/resend-verification", map[string]string{"email": e.email("ver")}, nil), http.StatusAccepted, "")
	if e.mailCount(mail.KindVerifyEmail, "ver") != 2 {
		t.Fatal("resend sent nothing")
	}
	newTok := e.mailToken(mail.KindVerifyEmail, "ver")
	expect(t, e.do("POST", "/v1/auth/verify-email", map[string]string{"token": tok}, nil), http.StatusBadRequest, "AUTH_ONE_TIME_TOKEN_INVALID")
	expect(t, e.do("POST", "/v1/auth/verify-email", map[string]string{"token": newTok}, nil), http.StatusNoContent, "")
	if e.me(auth).body["email_verified"] != true {
		t.Fatal("not verified")
	}
	expect(t, e.do("POST", "/v1/auth/verify-email", map[string]string{"token": newTok}, nil), http.StatusBadRequest, "AUTH_ONE_TIME_TOKEN_INVALID")
	expect(t, e.do("POST", "/v1/auth/verify-email", map[string]string{"token": strings.Repeat("A", 43)}, nil), http.StatusBadRequest, "AUTH_ONE_TIME_TOKEN_INVALID")
	expect(t, e.do("POST", "/v1/auth/verify-email", map[string]string{"token": "short"}, nil), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")

	// Verified, unknown: 202 and no mail (no enumeration).
	before := len(e.mail.All())
	for _, addr := range []string{e.email("ver"), e.email("nobody")} {
		expect(t, e.do("POST", "/v1/auth/resend-verification", map[string]string{"email": addr}, nil), http.StatusAccepted, "")
	}
	if len(e.mail.All()) != before {
		t.Fatal("mail sent for a verified or unknown address")
	}
	// Tokens are stored hashed.
	var stored string
	_ = e.pool.QueryRow(context.Background(), `SELECT string_agg(token_hash, ',') FROM email_verification_tokens t JOIN users u ON u.id = t.user_id WHERE u.email = $1`, e.email("ver")).Scan(&stored)
	if strings.Contains(stored, newTok) || stored == "" {
		t.Fatalf("token stored in plain text or not at all: %q", stored)
	}
}

func TestPasswordReset(t *testing.T) {
	e := newMFAEnv(t)
	mobile := e.account("rst", "old-password-12")
	web := e.session("rst", "old-password-12", "web")

	for _, addr := range []string{e.email("rst"), e.email("nobody")} {
		expect(t, e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": addr}, nil), http.StatusAccepted, "")
	}
	if e.mailCount(mail.KindPasswordReset, "nobody") != 0 || e.mailCount(mail.KindPasswordReset, "rst") != 1 {
		t.Fatal("reset mails")
	}
	tok := e.mailToken(mail.KindPasswordReset, "rst")
	reset := func(token, pw string) reply {
		return e.do("POST", "/v1/auth/reset-password", map[string]string{"token": token, "new_password": pw}, nil)
	}

	// A rejected password does not use up the token.
	expect(t, reset(tok, "short"), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, reset(tok, "breached-password-1"), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, reset(strings.Repeat("B", 43), "new-password-123"), http.StatusBadRequest, "AUTH_ONE_TIME_TOKEN_INVALID")

	expect(t, reset(tok, "new-password-123"), http.StatusNoContent, "")
	expect(t, reset(tok, "newer-password-123"), http.StatusBadRequest, "AUTH_ONE_TIME_TOKEN_INVALID")
	for _, s := range []reply{mobile, web} {
		expect(t, e.do("GET", "/v1/users/me", nil, bearer(s.str("access_token"))), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	}
	expect(t, e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": mobile.str("refresh_token")}, nil), http.StatusUnauthorized, "")
	expect(t, e.signin("rst", "old-password-12", "mobile"), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
	s := e.session("rst", "new-password-123", "mobile")
	// Receiving the e-mail proves control of the address.
	if e.me(bearer(s.str("access_token"))).body["email_verified"] != true {
		t.Fatal("reset did not verify the e-mail")
	}

	// Expired tokens are refused; a new request replaces older tokens.
	e.backdate("password_reset_tokens", "rst", 2*time.Hour, -time.Hour) // no unused tokens left; harmless
	expect(t, e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": e.email("rst")}, nil), http.StatusAccepted, "")
	expired := e.mailToken(mail.KindPasswordReset, "rst")
	e.backdate("password_reset_tokens", "rst", 2*time.Hour, time.Hour)
	expect(t, reset(expired, "later-password-123"), http.StatusBadRequest, "AUTH_ONE_TIME_TOKEN_INVALID")

	// Disabled accounts get no reset mail.
	id := e.userID("rst")
	u, _ := e.q.GetUserByID(context.Background(), id)
	if _, err := e.pool.Exec(context.Background(), `UPDATE users SET status = 'disabled', row_version = row_version + 1 WHERE id = $1 AND row_version = $2`, id, u.RowVersion); err != nil {
		t.Fatal(err)
	}
	n := e.mailCount(mail.KindPasswordReset, "rst")
	e.backdate("password_reset_tokens", "rst", 2*time.Hour, time.Hour)
	expect(t, e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": e.email("rst")}, nil), http.StatusAccepted, "")
	if e.mailCount(mail.KindPasswordReset, "rst") != n {
		t.Fatal("reset mail sent to a disabled account")
	}
}

// enroll runs the enrollment flow and returns the secret and recovery codes.
func (e *env) enroll(auth map[string]string) (string, []string) {
	e.t.Helper()
	r := e.do("POST", "/v1/users/me/mfa/totp", nil, auth)
	expect(e.t, r, http.StatusCreated, "")
	secret := r.str("secret")
	a := e.do("POST", "/v1/users/me/mfa/totp/activate", map[string]string{"code": e.code(secret)}, auth)
	expect(e.t, a, http.StatusOK, "")
	var codes []string
	for _, c := range a.body["recovery_codes"].([]any) {
		codes = append(codes, c.(string))
	}
	return secret, codes
}

func TestMFALifecycle(t *testing.T) {
	e := newMFAEnv(t)
	s := e.account("mfa", "mfa-password-123")
	other := e.session("mfa", "mfa-password-123", "web")
	auth := bearer(s.str("access_token"))

	// Enrollment: a pending factor can be restarted; a wrong code fails.
	r := e.do("POST", "/v1/users/me/mfa/totp", nil, auth)
	expect(t, r, http.StatusCreated, "")
	first := r.str("secret")
	if !strings.HasPrefix(r.str("otpauth_uri"), "otpauth://totp/") || !strings.Contains(r.str("otpauth_uri"), "secret="+first) || r.str("factor_id") == "" {
		t.Fatalf("enrollment: %s", r.raw)
	}
	r = e.do("POST", "/v1/users/me/mfa/totp", nil, auth)
	expect(t, r, http.StatusCreated, "")
	secret := r.str("secret")
	if secret == first {
		t.Fatal("restart reused the secret")
	}
	expect(t, e.do("POST", "/v1/users/me/mfa/totp/activate", map[string]string{"code": e.code(first)}, auth), http.StatusBadRequest, "AUTH_MFA_INVALID_CODE")
	a := e.do("POST", "/v1/users/me/mfa/totp/activate", map[string]string{"code": e.code(secret)}, auth)
	expect(t, a, http.StatusOK, "")
	codes := a.body["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("recovery codes: %s", a.raw)
	}
	// Activation keeps this session and signs out every other one.
	expect(t, e.do("GET", "/v1/users/me", nil, bearer(other.str("access_token"))), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	if e.me(auth).body["mfa_enabled"] != true {
		t.Fatal("mfa not enabled")
	}
	expect(t, e.do("POST", "/v1/users/me/mfa/totp", nil, auth), http.StatusConflict, "MFA_ALREADY_ENABLED")
	expect(t, e.do("POST", "/v1/users/me/mfa/totp/activate", map[string]string{"code": e.code(secret)}, auth), http.StatusConflict, "MFA_ALREADY_ENABLED")

	// Sign-in now needs the second factor.
	ch := e.signin("mfa", "mfa-password-123", "mobile")
	expect(t, ch, http.StatusOK, "")
	if ch.str("status") != "mfa_required" || ch.str("access_token") != "" {
		t.Fatalf("challenge: %s", ch.raw)
	}
	verify := func(body map[string]string) reply { return e.do("POST", "/v1/auth/mfa/verify", body, nil) }
	mt := ch.str("mfa_token")
	expect(t, verify(map[string]string{"mfa_token": mt, "client_type": "mobile", "code": "000000"}), http.StatusUnauthorized, "AUTH_MFA_INVALID_CODE")
	good := e.code(secret)
	v := verify(map[string]string{"mfa_token": mt, "client_type": "mobile", "code": good})
	expect(t, v, http.StatusOK, "")
	if v.str("access_token") == "" || v.str("refresh_token") == "" {
		t.Fatalf("verify: %s", v.raw)
	}
	// The same code cannot be used twice (time-step replay).
	expect(t, verify(map[string]string{"mfa_token": mt, "client_type": "mobile", "code": good}), http.StatusUnauthorized, "AUTH_MFA_INVALID_CODE")
	// Both a code and a recovery code, or neither, is malformed.
	expect(t, verify(map[string]string{"mfa_token": mt, "client_type": "mobile"}), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	// An access token is not a challenge token.
	expect(t, verify(map[string]string{"mfa_token": v.str("access_token"), "client_type": "mobile", "code": e.code(secret)}), http.StatusUnauthorized, "AUTH_TOKEN_INVALID")

	// Recovery codes: single use, case and separators forgiven.
	rc := codes[0].(string)
	ch2 := e.signin("mfa", "mfa-password-123", "web")
	expect(t, verify(map[string]string{"mfa_token": ch2.str("mfa_token"), "client_type": "web", "recovery_code": strings.ToLower(rc)}), http.StatusOK, "")
	expect(t, verify(map[string]string{"mfa_token": ch2.str("mfa_token"), "client_type": "web", "recovery_code": rc}), http.StatusUnauthorized, "AUTH_MFA_INVALID_CODE")

	// Rotation invalidates every previous code.
	auth = bearer(v.str("access_token"))
	expect(t, e.do("POST", "/v1/users/me/mfa/recovery-codes", map[string]string{"code": "123456"}, auth), http.StatusBadRequest, "AUTH_MFA_INVALID_CODE")
	rot := e.do("POST", "/v1/users/me/mfa/recovery-codes", map[string]string{"code": e.code(secret)}, auth)
	expect(t, rot, http.StatusOK, "")
	ch3 := e.signin("mfa", "mfa-password-123", "mobile")
	expect(t, verify(map[string]string{"mfa_token": ch3.str("mfa_token"), "client_type": "mobile", "recovery_code": codes[1].(string)}), http.StatusUnauthorized, "AUTH_MFA_INVALID_CODE")

	// Disabling needs the password and a code.
	dis := func(pw, code string) reply {
		return e.do("DELETE", "/v1/users/me/mfa/totp", map[string]string{"current_password": pw, "code": code}, auth)
	}
	expect(t, dis("wrong-password-12", e.code(secret)), http.StatusForbidden, "AUTH_REAUTH_REQUIRED")
	expect(t, dis("mfa-password-123", "000000"), http.StatusBadRequest, "AUTH_MFA_INVALID_CODE")
	expect(t, dis("mfa-password-123", e.code(secret)), http.StatusNoContent, "")
	if e.me(auth).body["mfa_enabled"] != false {
		t.Fatal("still enabled")
	}
	expect(t, dis("mfa-password-123", e.code(secret)), http.StatusConflict, "MFA_NOT_ENABLED")
	if r := e.signin("mfa", "mfa-password-123", "mobile"); r.str("access_token") == "" {
		t.Fatalf("sign-in still challenged: %s", r.raw)
	}
}

func TestMFASecretsAreProtectedAtRest(t *testing.T) {
	e := newMFAEnv(t)
	s := e.account("rest", "rest-password-123")
	secret, codes := e.enroll(bearer(s.str("access_token")))
	id := e.userID("rest")

	var blob []byte
	var hashes string
	if err := e.pool.QueryRow(context.Background(), `SELECT encrypted_secret FROM user_mfa_factors WHERE user_id = $1 AND revoked_at IS NULL`, id).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), secret) {
		t.Fatal("TOTP secret stored in plain text")
	}
	_ = e.pool.QueryRow(context.Background(), `SELECT string_agg(code_hash, ',') FROM mfa_recovery_codes c JOIN user_mfa_factors f ON f.id = c.factor_id WHERE f.user_id = $1`, id).Scan(&hashes)
	for _, c := range codes {
		if strings.Contains(hashes, c) || strings.Contains(hashes, strings.ReplaceAll(c, "-", "")) {
			t.Fatal("recovery code stored in plain text")
		}
	}
	for _, r := range e.auditFor(id) {
		if strings.Contains(r.Raw, secret) || strings.Contains(r.Raw, codes[0]) {
			t.Fatalf("audit row %s leaks MFA material", r.Action)
		}
	}
	want := map[string]bool{"user.mfa.enrollment_started": false, "user.mfa.enabled": false}
	for _, r := range e.auditFor(id) {
		if _, ok := want[r.Action]; ok {
			want[r.Action] = true
		}
	}
	for a, seen := range want {
		if !seen {
			t.Errorf("no %s audit row", a)
		}
	}
}

// Holders of privileged roles must keep MFA.
func TestMFACannotBeDisabledWhileHoldingPrivilegedRole(t *testing.T) {
	e := newMFAEnv(t)
	s := e.account("priv", "priv-password-123")
	auth := bearer(s.str("access_token"))
	secret, _ := e.enroll(auth)
	if err := e.q.AssignRole(context.Background(), storeAssign(e.userID("priv"), roleAdminID)); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("DELETE", "/v1/users/me/mfa/totp", map[string]string{"current_password": "priv-password-123", "code": e.code(secret)}, auth),
		http.StatusConflict, "RBAC_MFA_REQUIRED_FOR_ROLE")
	if e.me(auth).body["mfa_enabled"] != true {
		t.Fatal("factor removed anyway")
	}
}

// Code guessing at sign-in shares the per-account budget.
func TestMFAVerificationIsThrottled(t *testing.T) {
	e := newEnvWith(t, map[string]string{"RATE_LIMIT_AUTH_PER_MINUTE": "1000", "RATE_LIMIT_SIGNIN_ACCOUNT_PER_MINUTE": "4"})
	s := e.account("thr", "thr-password-123") // 1 of 4
	e.enroll(bearer(s.str("access_token")))
	ch := e.signin("thr", "thr-password-123", "mobile") // 2 of 4
	mt := ch.str("mfa_token")
	got := []int{}
	for range 3 {
		got = append(got, e.do("POST", "/v1/auth/mfa/verify", map[string]string{"mfa_token": mt, "client_type": "mobile", "code": "000000"}, nil).status)
	}
	if got[0] != http.StatusUnauthorized || got[2] != http.StatusTooManyRequests {
		t.Fatalf("statuses %v", got)
	}
}

func storeAssign(user, role uuid.UUID) store.AssignRoleParams {
	return store.AssignRoleParams{UserID: user, RoleID: role}
}

// newMFAEnv allows many code attempts per account, so flows with several
// sign-ins and codes are not throttled (throttling is tested separately).
func newMFAEnv(t *testing.T) *env {
	return newEnvWith(t, map[string]string{
		"RATE_LIMIT_AUTH_PER_MINUTE":           "1000",
		"RATE_LIMIT_GLOBAL_PER_MINUTE":         "10000",
		"RATE_LIMIT_SIGNIN_ACCOUNT_PER_MINUTE": "1000",
	})
}
