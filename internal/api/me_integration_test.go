package api_test

// Stage 13: self-service APIs. Exit criteria: ownership / IDOR tests, and
// deleting the account revokes everything.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// session signs local in and returns the sign-in reply.
func (e *env) session(local, password, client string) reply {
	e.t.Helper()
	r := e.signin(local, password, client)
	expect(e.t, r, http.StatusOK, "")
	return r
}

func (e *env) account(local, password string) reply {
	e.t.Helper()
	expect(e.t, e.signup(local, password), http.StatusAccepted, "")
	return e.session(local, password, "mobile")
}

func TestGetAndUpdateMe(t *testing.T) {
	e := newEnv(t)
	s := e.account("me", "me-password-1")
	auth := bearer(s.str("access_token"))

	r := e.do("GET", "/v1/users/me", nil, auth)
	expect(t, r, http.StatusOK, "")
	if r.str("email") != e.email("me") || r.str("full_name") != "E2E me" || r.str("status") != "active" ||
		r.body["mfa_enabled"] != false || r.body["email_verified"] != false || r.str("id") == "" {
		t.Fatalf("profile: %s", r.raw)
	}
	for _, secret := range []string{"password", "hash", "token_version", "authorization_version", "row_version", "deleted_at"} {
		if strings.Contains(r.raw, secret) {
			t.Fatalf("profile exposes %q: %s", secret, r.raw)
		}
	}
	if r.header.Get("ETag") != `"v1"` || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", r.header)
	}

	r = e.do("PATCH", "/v1/users/me", map[string]string{"full_name": "  New   Name "}, auth)
	expect(t, r, http.StatusOK, "")
	if r.str("full_name") != "New Name" || r.header.Get("ETag") != `"v2"` {
		t.Fatalf("update: %s %v", r.raw, r.header)
	}
	// Only profile fields: status, e-mail and roles cannot be changed here.
	for _, body := range []string{`{}`, `{"status":"disabled"}`, `{"email":"x@example.com"}`, `{"roles":["admin"]}`, `{"full_name":""}`} {
		expect(t, e.do("PATCH", "/v1/users/me", body, auth), http.StatusBadRequest, "")
	}
	if got := e.do("GET", "/v1/users/me", nil, auth); got.str("status") != "active" || got.str("email") != e.email("me") {
		t.Fatalf("rejected patch changed the account: %s", got.raw)
	}
}

func TestChangePassword(t *testing.T) {
	e := newEnv(t)
	mobile := e.account("pw", "old-password-1")
	web := e.session("pw", "old-password-1", "web")
	auth := bearer(mobile.str("access_token"))
	body := func(cur, next string) map[string]string {
		return map[string]string{"current_password": cur, "new_password": next}
	}

	expect(t, e.do("PUT", "/v1/users/me/password", body("wrong-password-1", "new-password-1"), auth), http.StatusForbidden, "AUTH_REAUTH_REQUIRED")
	expect(t, e.do("PUT", "/v1/users/me/password", body("old-password-1", "old-password-1"), auth), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.do("PUT", "/v1/users/me/password", body("old-password-1", "short"), auth), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.do("PUT", "/v1/users/me/password", body("old-password-1", "breached-password-1"), auth), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.do("PUT", "/v1/users/me/password", `{"new_password":"new-password-1"}`, auth), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	// Failed attempts changed nothing.
	expect(t, e.do("GET", "/v1/users/me", nil, auth), http.StatusOK, "")

	r := e.do("PUT", "/v1/users/me/password", body("old-password-1", "new-password-1"), auth)
	expect(t, r, http.StatusNoContent, "")
	if c := r.cookie["__Secure-refresh_token"]; c == nil || c.MaxAge >= 0 {
		t.Fatalf("web cookies not cleared: %v", r.cookie)
	}
	// Every session, including this one, is signed out.
	for _, s := range []reply{mobile, web} {
		expect(t, e.do("GET", "/v1/users/me", nil, bearer(s.str("access_token"))), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	}
	expect(t, e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": mobile.str("refresh_token")}, nil), http.StatusUnauthorized, "")
	expect(t, e.signin("pw", "old-password-1", "mobile"), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
	e.session("pw", "new-password-1", "mobile")
}

// Guessing the current password through these endpoints shares the
// per-account sign-in budget.
func TestCurrentPasswordGuessingIsThrottled(t *testing.T) {
	e := newEnvWith(t, map[string]string{"RATE_LIMIT_SIGNIN_ACCOUNT_PER_MINUTE": "3"})
	s := e.account("guess", "right-password-1") // sign-in uses 1 of 3
	auth := bearer(s.str("access_token"))
	wrong := map[string]string{"current_password": "guess-password-1", "new_password": "new-password-1"}
	expect(t, e.do("PUT", "/v1/users/me/password", wrong, auth), http.StatusForbidden, "AUTH_REAUTH_REQUIRED")
	expect(t, e.do("DELETE", "/v1/users/me", map[string]string{"current_password": "guess-password-2"}, auth), http.StatusForbidden, "AUTH_REAUTH_REQUIRED")
	r := e.do("PUT", "/v1/users/me/password", wrong, auth)
	expect(t, r, http.StatusTooManyRequests, "RATE_LIMITED")
	if r.header.Get("Retry-After") == "" {
		t.Fatal("Retry-After missing")
	}
}

func TestSessionsOwnershipAndIDOR(t *testing.T) {
	e := newEnv(t)
	a1 := e.account("alice", "alice-password-1")
	a2 := e.session("alice", "alice-password-1", "web")
	b := e.account("bob", "bob-password-12")
	alice, bob := bearer(a1.str("access_token")), bearer(b.str("access_token"))

	r := e.do("GET", "/v1/users/me/sessions", nil, alice)
	expect(t, r, http.StatusOK, "")
	data, _ := r.body["data"].([]any)
	if len(data) != 2 {
		t.Fatalf("alice sessions: %s", r.raw)
	}
	current := 0
	for _, d := range data {
		s := d.(map[string]any)
		if s["current"] == true {
			current++
			if s["id"] != a1.str("session_id") {
				t.Fatalf("wrong current session: %v", s)
			}
		}
		if s["id"] == b.str("session_id") {
			t.Fatal("bob's session listed for alice")
		}
		for _, k := range []string{"client_type", "created_at", "last_used_at", "expires_at"} {
			if _, ok := s[k]; !ok {
				t.Fatalf("session missing %s: %v", k, s)
			}
		}
	}
	if current != 1 {
		t.Fatalf("%d sessions marked current", current)
	}
	if strings.Contains(r.raw, "refresh") || strings.Contains(r.raw, "token") {
		t.Fatalf("session list exposes token material: %s", r.raw)
	}

	// IDOR: bob cannot revoke, or learn about, alice's session.
	expect(t, e.do("DELETE", "/v1/users/me/sessions/"+a2.str("session_id"), nil, bob), http.StatusNotFound, "SESSION_NOT_FOUND")
	expect(t, e.do("DELETE", "/v1/users/me/sessions/"+uuid.NewString(), nil, bob), http.StatusNotFound, "SESSION_NOT_FOUND")
	expect(t, e.do("DELETE", "/v1/users/me/sessions/not-a-uuid", nil, bob), http.StatusNotFound, "SESSION_NOT_FOUND")
	expect(t, e.do("GET", "/v1/users/me", nil, bearer(a2.str("access_token"))), http.StatusOK, "")

	// Alice signs out her web session from her phone.
	expect(t, e.do("DELETE", "/v1/users/me/sessions/"+a2.str("session_id"), nil, alice), http.StatusNoContent, "")
	expect(t, e.do("GET", "/v1/users/me", nil, bearer(a2.str("access_token"))), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	expect(t, e.do("DELETE", "/v1/users/me/sessions/"+a2.str("session_id"), nil, alice), http.StatusNotFound, "SESSION_NOT_FOUND")
	expect(t, e.do("GET", "/v1/users/me", nil, alice), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/users/me", nil, bob), http.StatusOK, "")

	// Revoking the current session works like logout.
	r = e.do("DELETE", "/v1/users/me/sessions/"+a1.str("session_id"), nil, alice)
	expect(t, r, http.StatusNoContent, "")
	expect(t, e.do("GET", "/v1/users/me", nil, alice), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
}

func TestDeleteMeRevokesEverything(t *testing.T) {
	e := newEnv(t)
	mobile := e.account("del", "delete-password-1")
	web := e.session("del", "delete-password-1", "web")
	other := e.account("keep", "keep-password-12")
	auth := bearer(mobile.str("access_token"))
	id := uuid.MustParse(e.do("GET", "/v1/users/me", nil, auth).str("id"))

	expect(t, e.do("DELETE", "/v1/users/me", map[string]string{"current_password": "wrong-password-1"}, auth), http.StatusForbidden, "AUTH_REAUTH_REQUIRED")
	expect(t, e.do("DELETE", "/v1/users/me", `{}`, auth), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.do("GET", "/v1/users/me", nil, auth), http.StatusOK, "")

	r := e.do("DELETE", "/v1/users/me", map[string]string{"current_password": "delete-password-1"}, auth)
	expect(t, r, http.StatusNoContent, "")
	if c := r.cookie["__Secure-refresh_token"]; c == nil || c.MaxAge >= 0 {
		t.Fatalf("cookies not cleared: %v", r.cookie)
	}
	for _, s := range []reply{mobile, web} {
		expect(t, e.do("GET", "/v1/users/me", nil, bearer(s.str("access_token"))), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	}
	expect(t, e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": mobile.str("refresh_token")}, nil), http.StatusUnauthorized, "")
	expect(t, e.signin("del", "delete-password-1", "mobile"), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")

	sessions, err := e.q.ListActiveSessions(t.Context(), id)
	if err != nil || len(sessions) != 0 {
		t.Fatalf("%d sessions still active", len(sessions))
	}
	// Other accounts are untouched.
	expect(t, e.do("GET", "/v1/users/me", nil, bearer(other.str("access_token"))), http.StatusOK, "")
}
