package api_test

// Stage 14: admin user APIs. Exit criteria: admin authorization and
// concurrency-conflict tests.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"backend/internal/store"
)

var (
	roleSuperAdminID = uuid.MustParse("01900000-0000-7000-8000-000000000001")
	roleAdminID      = uuid.MustParse("01900000-0000-7000-8000-000000000002")
)

func newAdminEnv(t *testing.T) *env {
	return newEnvWith(t, map[string]string{
		"RATE_LIMIT_AUTH_PER_MINUTE":   "1000",
		"RATE_LIMIT_GLOBAL_PER_MINUTE": "10000",
	})
}

type actor struct {
	id   uuid.UUID
	auth map[string]string
}

// member signs up local, adds roles directly in the database and signs in.
func (e *env) member(local string, roles ...uuid.UUID) actor {
	e.t.Helper()
	expect(e.t, e.signup(local, "member-password-1"), http.StatusAccepted, "")
	u, err := e.q.GetUserByEmail(context.Background(), e.email(local))
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range roles {
		if err := e.q.AssignRole(context.Background(), store.AssignRoleParams{UserID: u.ID, RoleID: r}); err != nil {
			e.t.Fatal(err)
		}
	}
	s := e.session(local, "member-password-1", "mobile")
	return actor{id: u.ID, auth: bearer(s.str("access_token"))}
}

func with(h map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

func userPath(id uuid.UUID) string { return "/v1/admin/users/" + id.String() }

func TestAdminGetUser(t *testing.T) {
	e := newAdminEnv(t)
	admin := e.member("adm", roleAdminID)
	plain := e.member("plain")

	r := e.do("GET", userPath(plain.id), nil, admin.auth)
	expect(t, r, http.StatusOK, "")
	roles, _ := r.body["roles"].([]any)
	if r.str("id") != plain.id.String() || r.header.Get("ETag") != `"v1"` || len(roles) != 1 ||
		roles[0].(map[string]any)["name"] != "user" || r.body["mfa_enabled"] != false {
		t.Fatalf("get: %s %v", r.raw, r.header)
	}
	if strings.Contains(r.raw, "password") || strings.Contains(r.raw, "token_version") {
		t.Fatalf("leaks internals: %s", r.raw)
	}
	expect(t, e.do("GET", userPath(uuid.New()), nil, admin.auth), http.StatusNotFound, "USER_NOT_FOUND")
	expect(t, e.do("GET", "/v1/admin/users/not-a-uuid", nil, admin.auth), http.StatusNotFound, "USER_NOT_FOUND")
	// A plain user cannot read others, not even by guessing ids.
	expect(t, e.do("GET", userPath(admin.id), nil, plain.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	expect(t, e.do("GET", "/v1/admin/users", nil, plain.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
}

func TestAdminListUsersPaginationAndFilters(t *testing.T) {
	e := newAdminEnv(t)
	admin := e.member("lister", roleAdminID)
	ctx := context.Background()

	// 25 users whose names share a prefix unique to this run.
	prefix := "L" + strings.SplitN(e.domain, ".", 2)[0]
	var ids []uuid.UUID
	for i := range 25 {
		u, err := e.q.CreateUser(ctx, store.CreateUserParams{
			ID: uuid.Must(uuid.NewV7()), Email: fmt.Sprintf("list%02d@%s", i, e.domain),
			PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
			FullName:     fmt.Sprintf("%s %02d", prefix, i),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
		if i%5 == 0 {
			if err := e.q.AssignRole(ctx, store.AssignRoleParams{UserID: u.ID, RoleID: roleAdminID}); err != nil {
				t.Fatal(err)
			}
		}
	}
	list := func(q url.Values) reply {
		return e.do("GET", "/v1/admin/users?"+q.Encode(), nil, admin.auth)
	}
	names := func(r reply) []string {
		var out []string
		for _, d := range r.body["data"].([]any) {
			out = append(out, d.(map[string]any)["full_name"].(string))
		}
		return out
	}

	// Default page size 20, newest first, then the rest.
	r := list(url.Values{"q": {prefix}})
	expect(t, r, http.StatusOK, "")
	first := names(r)
	if len(first) != 20 || first[0] != prefix+" 24" || r.str("next_cursor") == "" {
		t.Fatalf("page 1: %v next=%q", first, r.str("next_cursor"))
	}
	r = list(url.Values{"q": {prefix}, "cursor": {r.str("next_cursor")}})
	expect(t, r, http.StatusOK, "")
	if got := names(r); len(got) != 5 || got[4] != prefix+" 00" || r.body["next_cursor"] != nil {
		t.Fatalf("page 2: %v next=%v", got, r.body["next_cursor"])
	}

	// Walk oldest first in pages of 7: every user exactly once, in order.
	var walked []string
	q := url.Values{"q": {prefix}, "sort": {"created_at"}, "limit": {"7"}}
	for pages := 0; ; pages++ {
		r := list(q)
		expect(t, r, http.StatusOK, "")
		walked = append(walked, names(r)...)
		next, _ := r.body["next_cursor"].(string)
		if next == "" || pages > 10 {
			break
		}
		q.Set("cursor", next)
	}
	if len(walked) != 25 || walked[0] != prefix+" 00" || walked[24] != prefix+" 24" {
		t.Fatalf("walk: %v", walked)
	}

	r = list(url.Values{"q": {prefix}, "role": {"admin"}, "limit": {"100"}})
	if got := names(r); len(got) != 5 {
		t.Fatalf("role filter: %v", got)
	}
	if err := e.q.DeleteUserRoles(ctx, ids[3]); err != nil {
		t.Fatal(err)
	}
	u, _ := e.q.GetUserByID(ctx, ids[3])
	if _, err := e.q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{ID: ids[3], Status: "disabled", ExpectedRowVersion: u.RowVersion}); err != nil {
		t.Fatal(err)
	}
	if got := names(list(url.Values{"q": {prefix}, "status": {"disabled"}})); len(got) != 1 || got[0] != prefix+" 03" {
		t.Fatalf("status filter: %v", got)
	}
	if got := names(list(url.Values{"q": {"list07@"}})); len(got) != 1 {
		t.Fatalf("email prefix: %v", got)
	}
	// LIKE metacharacters are literal.
	if got := names(list(url.Values{"q": {"%%"}})); len(got) != 0 {
		t.Fatalf("wildcard matched: %v", got)
	}

	for _, bad := range []url.Values{
		{"limit": {"0"}}, {"limit": {"101"}}, {"limit": {"abc"}}, {"sort": {"email"}},
		{"status": {"gone"}}, {"role": {"Bad Role"}}, {"q": {"x"}}, {"cursor": {"garbage"}},
		{"cursor": {first[0]}},
	} {
		expect(t, list(bad), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	}
	// A cursor from one sort order is rejected for the other.
	r = list(url.Values{"q": {prefix}, "limit": {"2"}})
	expect(t, list(url.Values{"q": {prefix}, "sort": {"created_at"}, "cursor": {r.str("next_cursor")}}), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
}

func TestAdminUpdateRequiresIfMatch(t *testing.T) {
	e := newAdminEnv(t)
	admin := e.member("upd", roleAdminID)
	target := e.member("target")
	path := userPath(target.id)
	rename := map[string]string{"full_name": "Renamed"}

	expect(t, e.do("PATCH", path, rename, admin.auth), http.StatusPreconditionRequired, "PRECONDITION_REQUIRED")
	expect(t, e.do("PATCH", path, rename, with(admin.auth, "If-Match", "*")), http.StatusPreconditionRequired, "PRECONDITION_REQUIRED")
	expect(t, e.do("PATCH", path, rename, with(admin.auth, "If-Match", "v1")), http.StatusPreconditionRequired, "PRECONDITION_REQUIRED")
	expect(t, e.do("PATCH", path, rename, with(admin.auth, "If-Match", `"v9"`)), http.StatusPreconditionFailed, "USER_VERSION_CONFLICT")
	expect(t, e.do("PATCH", path, rename, with(admin.auth, "If-Match", `W/"v1"`)), http.StatusPreconditionFailed, "USER_VERSION_CONFLICT")

	r := e.do("PATCH", path, rename, with(admin.auth, "If-Match", `"v1"`))
	expect(t, r, http.StatusOK, "")
	if r.str("full_name") != "Renamed" || r.header.Get("ETag") != `"v2"` {
		t.Fatalf("update: %s %v", r.raw, r.header)
	}
	// The old ETag is now stale; a list of tags matches if any is current.
	expect(t, e.do("PATCH", path, rename, with(admin.auth, "If-Match", `"v1"`)), http.StatusPreconditionFailed, "USER_VERSION_CONFLICT")
	expect(t, e.do("PATCH", path, map[string]string{"full_name": "Again"}, with(admin.auth, "If-Match", `"v1", "v2"`)), http.StatusOK, "")

	for _, body := range []string{`{}`, `{"email":"x@example.com"}`, `{"roles":["admin"]}`, `{"status":"gone"}`, `{"full_name":""}`} {
		expect(t, e.do("PATCH", path, body, with(admin.auth, "If-Match", `"v3"`)), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	}
	expect(t, e.do("PATCH", userPath(uuid.New()), rename, with(admin.auth, "If-Match", `"v1"`)), http.StatusNotFound, "USER_NOT_FOUND")
}

// Many admins submit a change based on the same version at once: exactly
// one wins, the rest get 412 and nothing is lost silently.
func TestAdminConcurrentUpdatesConflict(t *testing.T) {
	e := newAdminEnv(t)
	target := e.member("contended")
	var admins []actor
	for i := range 6 {
		admins = append(admins, e.member(fmt.Sprintf("racer%d", i), roleAdminID))
	}

	codes := make([]int, len(admins))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, a := range admins {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			body := map[string]string{"full_name": fmt.Sprintf("Winner %d", i)}
			codes[i] = e.do("PATCH", userPath(target.id), body, with(a.auth, "If-Match", `"v1"`)).status
		}()
	}
	close(start)
	wg.Wait()

	won, lost := 0, 0
	winner := -1
	for i, c := range codes {
		switch c {
		case http.StatusOK:
			won++
			winner = i
		case http.StatusPreconditionFailed:
			lost++
		default:
			t.Fatalf("unexpected status %d", c)
		}
	}
	if won != 1 || lost != len(admins)-1 {
		t.Fatalf("won=%d lost=%d", won, lost)
	}
	r := e.do("GET", userPath(target.id), nil, admins[0].auth)
	if r.str("full_name") != fmt.Sprintf("Winner %d", winner) || r.header.Get("ETag") != `"v2"` {
		t.Fatalf("final state: %s %v", r.raw, r.header)
	}
}

func TestAdminDisableAndEnable(t *testing.T) {
	e := newAdminEnv(t)
	admin := e.member("dis", roleAdminID)
	target := e.member("victim")
	path := userPath(target.id)

	r := e.do("PATCH", path, map[string]string{"status": "disabled"}, with(admin.auth, "If-Match", `"v1"`))
	expect(t, r, http.StatusOK, "")
	if r.str("status") != "disabled" {
		t.Fatalf("status: %s", r.raw)
	}
	expect(t, e.do("GET", "/v1/users/me", nil, target.auth), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	expect(t, e.signin("victim", "member-password-1", "mobile"), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")

	r = e.do("PATCH", path, map[string]string{"status": "active"}, with(admin.auth, "If-Match", r.header.Get("ETag")))
	expect(t, r, http.StatusOK, "")
	e.session("victim", "member-password-1", "mobile")
	// Revoked sessions stay revoked after re-enabling.
	expect(t, e.do("GET", "/v1/users/me", nil, target.auth), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
}

// Who may manage whom: a caller can change or delete a user only if every
// role the target holds is one the caller could grant, and never itself.
func TestAdminManagementBoundaries(t *testing.T) {
	e := newAdminEnv(t)
	super := e.member("super", roleSuperAdminID)
	admin := e.member("admin1", roleAdminID)
	peer := e.member("admin2", roleAdminID)
	plain := e.member("plain")
	ifm := func(a actor) map[string]string { return with(a.auth, "If-Match", `"v1"`) }
	rename := map[string]string{"full_name": "Changed"}

	// An admin cannot change or delete another admin or a super admin...
	expect(t, e.do("PATCH", userPath(peer.id), rename, ifm(admin)), http.StatusForbidden, "RBAC_RESOURCE_FORBIDDEN")
	expect(t, e.do("PATCH", userPath(super.id), map[string]string{"status": "disabled"}, ifm(admin)), http.StatusForbidden, "RBAC_RESOURCE_FORBIDDEN")
	expect(t, e.do("DELETE", userPath(super.id), nil, admin.auth), http.StatusForbidden, "RBAC_RESOURCE_FORBIDDEN")
	expect(t, e.do("DELETE", userPath(peer.id), nil, admin.auth), http.StatusForbidden, "RBAC_RESOURCE_FORBIDDEN")
	// ...nor itself through the admin API.
	expect(t, e.do("PATCH", userPath(admin.id), rename, ifm(admin)), http.StatusForbidden, "RBAC_RESOURCE_FORBIDDEN")
	expect(t, e.do("DELETE", userPath(admin.id), nil, admin.auth), http.StatusForbidden, "RBAC_RESOURCE_FORBIDDEN")
	// Refusals changed nothing.
	if r := e.do("GET", userPath(peer.id), nil, admin.auth); r.header.Get("ETag") != `"v1"` {
		t.Fatalf("peer changed: %v", r.header)
	}
	// It can read them, and manage plain users.
	expect(t, e.do("GET", userPath(super.id), nil, admin.auth), http.StatusOK, "")
	expect(t, e.do("PATCH", userPath(plain.id), rename, ifm(admin)), http.StatusOK, "")
	// A super admin can manage admins.
	expect(t, e.do("PATCH", userPath(peer.id), rename, ifm(super)), http.StatusOK, "")
}

func TestAdminDeleteUser(t *testing.T) {
	e := newAdminEnv(t)
	admin := e.member("deleter", roleAdminID)
	target := e.member("doomed")
	readOnly := e.member("reader")

	// Without users:delete the request is refused before anything happens.
	expect(t, e.do("DELETE", userPath(target.id), nil, readOnly.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")

	expect(t, e.do("DELETE", userPath(target.id), nil, admin.auth), http.StatusNoContent, "")
	expect(t, e.do("GET", "/v1/users/me", nil, target.auth), http.StatusUnauthorized, "AUTH_SESSION_REVOKED")
	expect(t, e.do("GET", userPath(target.id), nil, admin.auth), http.StatusNotFound, "USER_NOT_FOUND")
	expect(t, e.do("DELETE", userPath(target.id), nil, admin.auth), http.StatusNotFound, "USER_NOT_FOUND")
	expect(t, e.do("PATCH", userPath(target.id), map[string]string{"full_name": "Ghost"}, with(admin.auth, "If-Match", `"v2"`)), http.StatusNotFound, "USER_NOT_FOUND")
	expect(t, e.signin("doomed", "member-password-1", "mobile"), http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS")
}
