package api_test

// Stage 16: audit logging. Exit criteria: a rolled-back change leaves no
// audit row (here: refused requests leave none; see internal/audit for the
// transaction test), and secrets never appear in audit rows.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

type auditRow struct {
	Action     string
	ActorID    *uuid.UUID
	TargetType *string
	TargetID   *uuid.UUID
	Raw        string // whole row as JSON, for secret scanning
	RequestID  *uuid.UUID
	IP         *string
}

// auditFor returns every audit row whose actor or target is one of ids,
// oldest first.
func (e *env) auditFor(ids ...uuid.UUID) []auditRow {
	e.t.Helper()
	rows, err := e.pool.Query(context.Background(), `
		SELECT action, actor_id, target_type, target_id, to_jsonb(a)::text, request_id, host(ip_address)
		FROM audit_logs a
		WHERE actor_id = ANY($1) OR target_id = ANY($1)
		ORDER BY created_at, id`, ids)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err := rows.Scan(&r.Action, &r.ActorID, &r.TargetType, &r.TargetID, &r.Raw, &r.RequestID, &r.IP); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func actions(rows []auditRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Action
	}
	return out
}

func (e *env) userID(local string) uuid.UUID {
	e.t.Helper()
	u, err := e.q.GetUserByEmail(context.Background(), e.email(local))
	if err != nil {
		e.t.Fatal(err)
	}
	return u.ID
}

func TestSelfServiceFlowIsAudited(t *testing.T) {
	e := newAdminEnv(t)
	expect(t, e.signup("aud", "first-password-1"), http.StatusAccepted, "")
	id := e.userID("aud")
	expect(t, e.signup("aud", "other-password-1"), http.StatusAccepted, "") // already registered: no change, no row
	s := e.session("aud", "first-password-1", "mobile")
	auth := bearer(s.str("access_token"))
	patch := e.do("PATCH", "/v1/users/me", map[string]string{"full_name": "Audited Name"}, auth)
	expect(t, patch, http.StatusOK, "")
	expect(t, e.do("PUT", "/v1/users/me/password", map[string]string{"current_password": "wrong-password-9", "new_password": "x-password-12"}, auth), http.StatusForbidden, "")
	expect(t, e.do("PUT", "/v1/users/me/password", map[string]string{"current_password": "first-password-1", "new_password": "second-password-2"}, auth), http.StatusNoContent, "")
	s2 := e.session("aud", "second-password-2", "mobile")
	expect(t, e.do("POST", "/v1/auth/logout", nil, bearer(s2.str("access_token"))), http.StatusNoContent, "")
	s3 := e.session("aud", "second-password-2", "mobile")
	expect(t, e.do("POST", "/v1/auth/logout-all", nil, bearer(s3.str("access_token"))), http.StatusNoContent, "")
	s4 := e.session("aud", "second-password-2", "mobile")
	expect(t, e.do("DELETE", "/v1/users/me", map[string]string{"current_password": "second-password-2"}, bearer(s4.str("access_token"))), http.StatusNoContent, "")

	rows := e.auditFor(id)
	want := []string{
		"user.created", "session.created", "user.updated", "user.password.changed",
		"session.created", "session.revoked", "session.created", "user.sessions.revoked",
		"session.created", "user.deleted",
	}
	if got := actions(rows); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions\n got %v\nwant %v", got, want)
	}
	upd := rows[2]
	if !strings.Contains(upd.Raw, `"before_state": {"full_name": "E2E aud"}`) || !strings.Contains(upd.Raw, `"after_state": {"full_name": "Audited Name"}`) {
		t.Fatalf("profile change states: %s", upd.Raw)
	}
	if upd.ActorID == nil || *upd.ActorID != id || upd.RequestID == nil || upd.RequestID.String() != patch.header.Get("X-Request-Id") || upd.IP == nil {
		t.Fatalf("request metadata: %+v", upd)
	}
	if rows[0].ActorID != nil {
		t.Fatalf("signup has no authenticated actor: %+v", rows[0])
	}
}

func TestAdminChangesAreAuditedAndRefusalsAreNot(t *testing.T) {
	e := newAdminEnv(t)
	super := e.mfaMember("super", roleUserID, roleSuperAdminID)
	admin := e.mfaMember("admin", roleUserID, roleAdminID)
	target := e.mfaMember("target", roleUserID)
	before := len(e.auditFor(super.id, admin.id, target.id))

	// Refused: no rows.
	expect(t, e.do("DELETE", userPath(super.id), nil, admin.auth), http.StatusForbidden, "")
	expect(t, e.setRoles(admin, target.id, roleUserID, roleAdminID), http.StatusForbidden, "")
	expect(t, e.do("PATCH", userPath(target.id), map[string]string{"status": "disabled"}, with(admin.auth, "If-Match", `"v9"`)), http.StatusPreconditionFailed, "")
	expect(t, e.createRole(super, e.roleName("bad"), "nope:nope"), http.StatusBadRequest, "")
	if n := len(e.auditFor(super.id, admin.id, target.id)); n != before {
		t.Fatalf("refused requests wrote %d audit rows", n-before)
	}

	// Accepted: one row each, with allowlisted before/after.
	expect(t, e.do("PATCH", userPath(target.id), map[string]string{"status": "disabled"}, with(admin.auth, "If-Match", `"v1"`)), http.StatusOK, "")
	role := e.createRole(super, e.roleName("aud"), "users:read:self")
	expect(t, role, http.StatusCreated, "")
	roleID := uuid.MustParse(role.str("id"))
	expect(t, e.setScopes(super, role.str("id"), "users:read:self", "users:write:self"), http.StatusOK, "")
	expect(t, e.do("PATCH", "/v1/admin/roles/"+role.str("id"), map[string]any{"description": "audited"}, with(super.auth, "If-Match", `"v2"`)), http.StatusOK, "")
	expect(t, e.setRoles(super, target.id, roleUserID, roleID), http.StatusOK, "")
	expect(t, e.setRoles(super, target.id, roleUserID), http.StatusOK, "")
	expect(t, e.do("DELETE", "/v1/admin/roles/"+role.str("id"), nil, super.auth), http.StatusNoContent, "")
	expect(t, e.do("DELETE", userPath(target.id), nil, admin.auth), http.StatusNoContent, "")

	rows := e.auditFor(target.id, roleID)
	var got []string
	for _, r := range rows {
		if r.Action != "session.created" && r.Action != "user.created" {
			got = append(got, r.Action)
		}
	}
	want := []string{"user.updated", "role.created", "role.scopes.replaced", "role.updated",
		"user.roles.replaced", "user.roles.replaced", "role.deleted", "user.deleted"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions\n got %v\nwant %v", got, want)
	}
	byAction := map[string]auditRow{}
	for _, r := range rows {
		byAction[r.Action] = r
	}
	if r := byAction["user.updated"]; !strings.Contains(r.Raw, `"status": "active"`) || !strings.Contains(r.Raw, `"status": "disabled"`) || *r.ActorID != admin.id {
		t.Fatalf("status change: %s", r.Raw)
	}
	if r := byAction["role.scopes.replaced"]; !strings.Contains(r.Raw, `"users:write:self"`) {
		t.Fatalf("scope change: %s", r.Raw)
	}
	if r := byAction["user.roles.replaced"]; !strings.Contains(r.Raw, `"roles": ["user"]`) || *r.ActorID != super.id {
		t.Fatalf("role change: %s", r.Raw)
	}
}

// Every audit row written while exercising the API is scanned for the
// passwords, hashes and tokens used.
func TestAuditNeverContainsSecrets(t *testing.T) {
	e := newAdminEnv(t)
	const pw1, pw2 = "Secret-Pass-1111", "Secret-Pass-2222"
	expect(t, e.signup("sec", pw1), http.StatusAccepted, "")
	id := e.userID("sec")
	mob := e.session("sec", pw1, "mobile")
	web := e.session("sec", pw1, "web")
	ref := e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": mob.str("refresh_token")}, nil)
	expect(t, ref, http.StatusOK, "")
	// Reuse of the old refresh token: revokes the session and is audited.
	expect(t, e.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": mob.str("refresh_token")}, nil), http.StatusUnauthorized, "AUTH_REFRESH_REUSED")
	expect(t, e.do("PUT", "/v1/users/me/password", map[string]string{"current_password": pw1, "new_password": pw2}, bearer(web.str("access_token"))), http.StatusNoContent, "")
	s := e.session("sec", pw2, "web")
	hash, _ := e.q.GetUserByID(context.Background(), id)

	secrets := []string{pw1, pw2, hash.PasswordHash, "$argon2id",
		mob.str("access_token"), mob.str("refresh_token"), ref.str("access_token"), ref.str("refresh_token"),
		web.str("access_token"), s.str("access_token")}
	for _, c := range []reply{web, s} {
		for _, ck := range c.cookie {
			secrets = append(secrets, ck.Value)
		}
	}
	rows := e.auditFor(id)
	if len(rows) < 5 {
		t.Fatalf("expected audit rows, got %v", actions(rows))
	}
	for _, r := range rows {
		for _, sct := range secrets {
			if sct != "" && strings.Contains(r.Raw, sct) {
				t.Fatalf("audit row %s contains secret material: %s", r.Action, r.Raw)
			}
		}
		for _, word := range []string{"password", "hash", "token", "secret"} {
			var m map[string]any
			_ = json.Unmarshal([]byte(r.Raw), &m)
			for _, k := range []string{"before_state", "after_state", "metadata"} {
				if obj, ok := m[k].(map[string]any); ok {
					for key := range obj {
						if strings.Contains(key, word) {
							t.Fatalf("audit row %s has field %q", r.Action, key)
						}
					}
				}
			}
		}
	}
}

func TestAuditLogAPI(t *testing.T) {
	e := newAdminEnv(t)
	auditor := e.member("auditor", roleUserID, roleAdminID)
	plain := e.member("plain", roleUserID)
	for range 3 {
		expect(t, e.do("PATCH", "/v1/users/me", map[string]string{"full_name": "Plain " + uuid.NewString()[:4]}, plain.auth), http.StatusOK, "")
	}
	list := func(q url.Values, a actor) reply { return e.do("GET", "/v1/admin/audit-logs?"+q.Encode(), nil, a.auth) }

	expect(t, list(url.Values{}, plain), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	r := list(url.Values{"target_id": {plain.id.String()}, "action": {"user.updated"}}, auditor)
	expect(t, r, http.StatusOK, "")
	data := r.body["data"].([]any)
	if len(data) != 3 {
		t.Fatalf("filtered: %s", r.raw)
	}
	first := data[0].(map[string]any)
	if first["actor_id"] != plain.id.String() || first["target_type"] != "user" || first["after_state"] == nil || first["request_id"] == nil {
		t.Fatalf("row: %v", first)
	}

	// Pages of 2, newest first, nothing repeated.
	seen := map[string]bool{}
	q := url.Values{"actor_id": {plain.id.String()}, "limit": {"2"}}
	for pages := 0; pages < 10; pages++ {
		r := list(q, auditor)
		expect(t, r, http.StatusOK, "")
		for _, d := range r.body["data"].([]any) {
			id := d.(map[string]any)["id"].(string)
			if seen[id] {
				t.Fatalf("row %s repeated", id)
			}
			seen[id] = true
		}
		next, _ := r.body["next_cursor"].(string)
		if next == "" {
			break
		}
		q.Set("cursor", next)
	}
	if len(seen) != 4 { // session.created + 3 updates
		t.Fatalf("walked %d rows", len(seen))
	}
	// A time window in the past is empty.
	if r := list(url.Values{"actor_id": {plain.id.String()}, "to": {"2020-01-01T00:00:00Z"}}, auditor); len(r.body["data"].([]any)) != 0 {
		t.Fatalf("time filter: %s", r.raw)
	}
	for _, bad := range []url.Values{
		{"actor_id": {"x"}}, {"target_id": {"x"}}, {"target_type": {"secret"}}, {"from": {"yesterday"}},
		{"limit": {"0"}}, {"limit": {"101"}}, {"cursor": {"garbage"}}, {"action": {strings.Repeat("a", 151)}},
		{"from": {"2026-01-02T00:00:00Z"}, "to": {"2026-01-01T00:00:00Z"}},
	} {
		expect(t, list(bad, auditor), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	}
}
