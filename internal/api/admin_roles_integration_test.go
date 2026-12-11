package api_test

// Stage 15: role management and delegation. Exit criteria: privilege-
// escalation tests and super-admin-invariant concurrency tests.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/platform/testenv"
	"backend/internal/store"
)

var roleUserID = uuid.MustParse("01900000-0000-7000-8000-000000000003")

// roleName returns a role name unique to this test run, and registers a
// cleanup (as the owner) for every role created with the run's prefix.
func (e *env) roleName(s string) string {
	e.t.Helper()
	prefix := strings.SplitN(e.domain, ".", 2)[0] + "_"
	e.cleanRolesOnce.Do(func() {
		owner := testenv.MigrateURL(e.t)
		e.t.Cleanup(func() {
			ctx := context.Background()
			conn, err := pgx.Connect(ctx, owner)
			if err != nil {
				e.t.Logf("role cleanup: %v", err)
				return
			}
			defer conn.Close(ctx)
			for _, q := range []string{
				`DELETE FROM user_roles WHERE role_id IN (SELECT id FROM roles WHERE name LIKE $1)`,
				`DELETE FROM roles WHERE name LIKE $1`,
			} {
				if _, err := conn.Exec(ctx, q, prefix+"%"); err != nil {
					e.t.Logf("role cleanup: %v", err)
				}
			}
		})
	})
	return prefix + s
}

// enrollMFA gives the user an active TOTP factor.
func (e *env) enrollMFA(id uuid.UUID) {
	e.t.Helper()
	ctx := context.Background()
	f, err := e.q.CreateMFAFactor(ctx, store.CreateMFAFactorParams{
		ID: uuid.Must(uuid.NewV7()), UserID: id, FactorType: "totp",
		EncryptedSecret: make([]byte, 32), EncryptionKeyVersion: 1,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.q.ActivateMFAFactor(ctx, store.ActivateMFAFactorParams{ID: f.ID, Step: 1}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) mfaMember(local string, roles ...uuid.UUID) actor {
	a := e.member(local, roles...)
	e.enrollMFA(a.id)
	return a
}

// etag reads the current ETag of path as a.
func (e *env) etag(a actor, path string) string {
	e.t.Helper()
	r := e.do("GET", path, nil, a.auth)
	expect(e.t, r, http.StatusOK, "")
	return r.header.Get("ETag")
}

func (e *env) setRoles(a actor, target uuid.UUID, roles ...uuid.UUID) reply {
	e.t.Helper()
	ids := make([]string, len(roles))
	for i, r := range roles {
		ids[i] = r.String()
	}
	path := userPath(target)
	return e.do("PUT", path+"/roles", map[string]any{"role_ids": ids}, with(a.auth, "If-Match", e.etag(a, path)))
}

func (e *env) createRole(a actor, name string, scopes ...string) reply {
	e.t.Helper()
	if scopes == nil {
		scopes = []string{}
	}
	return e.do("POST", "/v1/admin/roles", map[string]any{"name": name, "description": "test role", "scopes": scopes}, a.auth)
}

func (e *env) setScopes(a actor, roleID string, scopes ...string) reply {
	e.t.Helper()
	if scopes == nil {
		scopes = []string{}
	}
	path := "/v1/admin/roles/" + roleID
	return e.do("PUT", path+"/scopes", map[string]any{"scopes": scopes}, with(a.auth, "If-Match", e.etag(a, path)))
}

func roleNames(r reply) []string {
	var out []string
	for _, x := range r.body["roles"].([]any) {
		out = append(out, x.(map[string]any)["name"].(string))
	}
	return out
}

func TestRoleCatalogue(t *testing.T) {
	e := newAdminEnv(t)
	admin := e.member("reader", roleAdminID)

	r := e.do("GET", "/v1/admin/scopes", nil, admin.auth)
	expect(t, r, http.StatusOK, "")
	if n := len(r.body["data"].([]any)); n != 14 {
		t.Fatalf("%d scopes: %s", n, r.raw)
	}
	r = e.do("GET", "/v1/admin/roles", nil, admin.auth)
	expect(t, r, http.StatusOK, "")
	found := map[string]map[string]any{}
	for _, x := range r.body["data"].([]any) {
		m := x.(map[string]any)
		found[m["name"].(string)] = m
	}
	if found["super_admin"]["is_system"] != true || len(found["super_admin"]["scopes"].([]any)) != 14 ||
		len(found["user"]["scopes"].([]any)) != 3 {
		t.Fatalf("roles: %s", r.raw)
	}
	r = e.do("GET", "/v1/admin/roles/"+roleUserID.String(), nil, admin.auth)
	expect(t, r, http.StatusOK, "")
	if r.str("name") != "user" || r.header.Get("ETag") == "" {
		t.Fatalf("get role: %s %v", r.raw, r.header)
	}
	expect(t, e.do("GET", "/v1/admin/roles/"+uuid.NewString(), nil, admin.auth), http.StatusNotFound, "ROLE_NOT_FOUND")
	expect(t, e.do("GET", "/v1/admin/roles/nope", nil, admin.auth), http.StatusNotFound, "ROLE_NOT_FOUND")
	plain := e.member("plain")
	expect(t, e.do("GET", "/v1/admin/roles", nil, plain.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
}

func TestRoleLifecycle(t *testing.T) {
	e := newAdminEnv(t)
	super := e.mfaMember("super", roleSuperAdminID)
	name := e.roleName("support")

	r := e.createRole(super, name, "users:read", "audit:read")
	expect(t, r, http.StatusCreated, "")
	id := r.str("id")
	if r.header.Get("Location") != "/v1/admin/roles/"+id || r.header.Get("ETag") != `"v1"` || r.body["is_system"] != false {
		t.Fatalf("create: %s %v", r.raw, r.header)
	}
	expect(t, e.createRole(super, name), http.StatusConflict, "ROLE_NAME_TAKEN")
	expect(t, e.createRole(super, "Bad Name"), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.createRole(super, e.roleName("x1"), "users:*"), http.StatusBadRequest, "RBAC_UNKNOWN_SCOPE")
	expect(t, e.createRole(super, e.roleName("x2"), "users:read", "users:read"), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")

	path := "/v1/admin/roles/" + id
	expect(t, e.do("PATCH", path, map[string]any{"description": "x"}, super.auth), http.StatusPreconditionRequired, "PRECONDITION_REQUIRED")
	expect(t, e.do("PATCH", path, map[string]any{"description": "x"}, with(super.auth, "If-Match", `"v7"`)), http.StatusPreconditionFailed, "ROLE_VERSION_CONFLICT")
	renamed := e.roleName("helpdesk")
	r = e.do("PATCH", path, map[string]any{"name": renamed, "description": nil}, with(super.auth, "If-Match", `"v1"`))
	expect(t, r, http.StatusOK, "")
	if r.str("name") != renamed || r.body["description"] != nil || r.header.Get("ETag") != `"v2"` {
		t.Fatalf("update: %s %v", r.raw, r.header)
	}
	expect(t, e.do("PATCH", path, map[string]any{"name": "admin"}, with(super.auth, "If-Match", `"v2"`)), http.StatusConflict, "ROLE_NAME_TAKEN")

	// Scopes: replace, unknown, version.
	r = e.setScopes(super, id, "users:read")
	expect(t, r, http.StatusOK, "")
	if s := r.body["scopes"].([]any); len(s) != 1 || s[0] != "users:read" {
		t.Fatalf("scopes: %s", r.raw)
	}
	expect(t, e.do("PUT", path+"/scopes", map[string]any{"scopes": []string{"nope:nope"}}, with(super.auth, "If-Match", r.header.Get("ETag"))), http.StatusBadRequest, "RBAC_UNKNOWN_SCOPE")
	expect(t, e.do("PUT", path+"/scopes", map[string]any{"scopes": []string{}}, with(super.auth, "If-Match", `"v1"`)), http.StatusPreconditionFailed, "ROLE_VERSION_CONFLICT")

	// Assigned roles cannot be deleted.
	holder := e.mfaMember("holder")
	expect(t, e.setRoles(super, holder.id, roleUserID, uuid.MustParse(id)), http.StatusOK, "")
	expect(t, e.do("DELETE", path, nil, super.auth), http.StatusConflict, "ROLE_IN_USE")
	expect(t, e.setRoles(super, holder.id, roleUserID), http.StatusOK, "")
	expect(t, e.do("DELETE", path, nil, super.auth), http.StatusNoContent, "")
	expect(t, e.do("DELETE", path, nil, super.auth), http.StatusNotFound, "ROLE_NOT_FOUND")
}

func TestSystemRolesAreProtected(t *testing.T) {
	e := newAdminEnv(t)
	super := e.mfaMember("super", roleSuperAdminID)
	for _, id := range []uuid.UUID{roleSuperAdminID, roleAdminID, roleUserID} {
		path := "/v1/admin/roles/" + id.String()
		etag := e.etag(super, path)
		expect(t, e.do("PUT", path+"/scopes", map[string]any{"scopes": []string{"users:read"}}, with(super.auth, "If-Match", etag)), http.StatusForbidden, "RBAC_SYSTEM_ROLE_PROTECTED")
		expect(t, e.do("PATCH", path, map[string]any{"name": e.roleName("renamed")}, with(super.auth, "If-Match", etag)), http.StatusForbidden, "RBAC_SYSTEM_ROLE_PROTECTED")
		expect(t, e.do("DELETE", path, nil, super.auth), http.StatusForbidden, "RBAC_SYSTEM_ROLE_PROTECTED")
	}
	// Describing a system role is allowed.
	path := "/v1/admin/roles/" + roleUserID.String()
	expect(t, e.do("PATCH", path, map[string]any{"description": "Default role for every account."}, with(super.auth, "If-Match", e.etag(super, path))), http.StatusOK, "")
}

func TestDelegationAndEscalation(t *testing.T) {
	e := newAdminEnv(t)
	super := e.mfaMember("super", roleSuperAdminID)
	admin := e.mfaMember("admin", roleUserID, roleAdminID)
	peer := e.mfaMember("peer", roleUserID, roleAdminID)
	plain := e.mfaMember("plain", roleUserID)
	noMFA := e.member("nomfa", roleUserID)

	// MFA is required of the caller (route policy).
	adminNoMFA := e.member("adminnomfa", roleUserID, roleAdminID)
	expect(t, e.setRoles(adminNoMFA, plain.id, roleUserID), http.StatusForbidden, "AUTH_MFA_REQUIRED")

	// An admin may grant only delegable roles (user), never admin or super_admin.
	expect(t, e.setRoles(admin, plain.id, roleUserID, roleAdminID), http.StatusForbidden, "RBAC_ROLE_NOT_DELEGABLE")
	expect(t, e.setRoles(admin, plain.id, roleUserID, roleSuperAdminID), http.StatusForbidden, "RBAC_ROLE_NOT_DELEGABLE")
	// ...nor change a peer admin (management boundary) or its own privileged roles.
	expect(t, e.setRoles(admin, peer.id, roleUserID), http.StatusForbidden, "RBAC_RESOURCE_FORBIDDEN")
	expect(t, e.setRoles(admin, admin.id, roleUserID, roleAdminID, roleSuperAdminID), http.StatusForbidden, "RBAC_SELF_ESCALATION")
	expect(t, e.setRoles(admin, admin.id, roleUserID), http.StatusForbidden, "RBAC_SELF_ESCALATION")
	// Refusals changed nothing.
	if got := roleNames(e.do("GET", userPath(plain.id), nil, super.auth)); len(got) != 1 || got[0] != "user" {
		t.Fatalf("plain roles changed: %v", got)
	}
	// Plain users have no roles:assign at all.
	expect(t, e.do("PUT", userPath(noMFA.id)+"/roles", map[string]any{"role_ids": []string{}}, with(plain.auth, "If-Match", `"v1"`)), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")

	// Removing and re-adding the delegable role works for an admin.
	expect(t, e.setRoles(admin, noMFA.id), http.StatusOK, "")
	r := e.setRoles(admin, noMFA.id, roleUserID)
	expect(t, r, http.StatusOK, "")
	if got := roleNames(r); len(got) != 1 || got[0] != "user" {
		t.Fatalf("roles: %v", got)
	}

	// Privileged roles go only to accounts with MFA.
	expect(t, e.setRoles(super, noMFA.id, roleUserID, roleAdminID), http.StatusConflict, "RBAC_MFA_REQUIRED_FOR_ROLE")
	// A grant takes effect on the target's next request, and so does removal.
	expect(t, e.do("GET", "/v1/admin/users", nil, plain.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	expect(t, e.setRoles(super, plain.id, roleUserID, roleAdminID), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/admin/users", nil, plain.auth), http.StatusOK, "")
	expect(t, e.setRoles(super, plain.id, roleUserID), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/admin/users", nil, plain.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")

	// Unknown roles and stale versions.
	expect(t, e.setRoles(super, plain.id, roleUserID, uuid.New()), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	expect(t, e.do("PUT", userPath(plain.id)+"/roles", map[string]any{"role_ids": []string{roleUserID.String()}}, with(super.auth, "If-Match", `"v1"`)), http.StatusPreconditionFailed, "USER_VERSION_CONFLICT")
	expect(t, e.do("PUT", userPath(plain.id)+"/roles", map[string]any{"role_ids": []string{roleUserID.String()}}, super.auth), http.StatusPreconditionRequired, "PRECONDITION_REQUIRED")
	expect(t, e.do("PUT", userPath(uuid.New())+"/roles", map[string]any{"role_ids": []string{}}, with(super.auth, "If-Match", `"v1"`)), http.StatusNotFound, "USER_NOT_FOUND")

	// Custom roles are delegable by super_admin only.
	created := e.createRole(super, e.roleName("support"), "users:read")
	expect(t, created, http.StatusCreated, "")
	support := uuid.MustParse(created.str("id"))
	expect(t, e.setRoles(admin, plain.id, roleUserID, support), http.StatusForbidden, "RBAC_ROLE_NOT_DELEGABLE")
	expect(t, e.setRoles(super, plain.id, roleUserID, support), http.StatusOK, "")
}

// A role designer cannot hand out permissions it does not hold, nor
// widen a role it holds.
func TestRoleDesignCannotEscalate(t *testing.T) {
	e := newAdminEnv(t)
	super := e.mfaMember("super", roleSuperAdminID)
	designerRole := e.createRole(super, e.roleName("designer"), "roles:read", "roles:create", "roles:manage_permissions")
	expect(t, designerRole, http.StatusCreated, "")
	designer := e.mfaMember("designer", roleUserID)
	expect(t, e.setRoles(super, designer.id, roleUserID, uuid.MustParse(designerRole.str("id"))), http.StatusOK, "")

	// Creating a role with a scope the designer lacks.
	expect(t, e.createRole(designer, e.roleName("auditor"), "audit:read"), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	r := e.createRole(designer, e.roleName("viewer"), "roles:read")
	expect(t, r, http.StatusCreated, "")
	// Adding a scope it lacks to another role.
	expect(t, e.setScopes(designer, r.str("id"), "roles:read", "users:delete"), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	// Widening its own role, even with scopes it holds via other roles.
	expect(t, e.setScopes(designer, designerRole.str("id"), "roles:read", "roles:create", "roles:manage_permissions", "users:read:self"), http.StatusForbidden, "RBAC_SELF_ESCALATION")
	// Narrowing its own role is allowed.
	expect(t, e.setScopes(designer, designerRole.str("id"), "roles:read", "roles:manage_permissions"), http.StatusOK, "")
	expect(t, e.createRole(designer, e.roleName("later"), "roles:read"), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
}

func TestRoleScopeChangesApplyToHolders(t *testing.T) {
	e := newAdminEnv(t)
	super := e.mfaMember("super", roleSuperAdminID)
	r := e.createRole(super, e.roleName("selfonly"), "users:read:self")
	expect(t, r, http.StatusCreated, "")
	roleID := r.str("id")
	withMFA := e.mfaMember("hasmfa", roleUserID)
	without := e.member("lacksmfa", roleUserID)
	for _, a := range []actor{withMFA, without} {
		expect(t, e.setRoles(super, a.id, roleUserID, uuid.MustParse(roleID)), http.StatusOK, "")
	}
	// Privileged scopes are refused while any holder lacks MFA.
	expect(t, e.setScopes(super, roleID, "users:read:self", "users:read"), http.StatusConflict, "RBAC_MFA_REQUIRED_FOR_ROLE")
	expect(t, e.setRoles(super, without.id, roleUserID), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/admin/users", nil, withMFA.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	expect(t, e.setScopes(super, roleID, "users:read:self", "users:read"), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/admin/users", nil, withMFA.auth), http.StatusOK, "")
	expect(t, e.setScopes(super, roleID, "users:read:self"), http.StatusOK, "")
	expect(t, e.do("GET", "/v1/admin/users", nil, withMFA.auth), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
}

// The last active super administrator survives any mix of concurrent
// attempts by super administrators to remove each other. Runs with the
// test schema locked exclusively, because the invariant counts every
// super administrator in the database.
func TestLastSuperAdminInvariantUnderConcurrency(t *testing.T) {
	e := newEnvWith(t, map[string]string{
		"_SCHEMA_LOCK":                 "exclusive",
		"RATE_LIMIT_AUTH_PER_MINUTE":   "1000",
		"RATE_LIMIT_GLOBAL_PER_MINUTE": "10000",
	})
	ctx := context.Background()
	if n, err := e.q.CountActiveSuperAdmins(ctx, nil); err != nil || n != 0 {
		t.Skipf("test database already has %d super admins (err=%v)", n, err)
	}

	for round := range 8 {
		a := e.mfaMember(fmt.Sprintf("sa%da", round), roleUserID, roleSuperAdminID)
		b := e.mfaMember(fmt.Sprintf("sa%db", round), roleUserID, roleSuperAdminID)
		// No t.Fatal in these: they run on other goroutines.
		setRoles := func(x, y actor) int {
			r := e.do("GET", userPath(y.id), nil, x.auth)
			if r.status != http.StatusOK {
				return r.status
			}
			return e.do("PUT", userPath(y.id)+"/roles", map[string]any{"role_ids": []string{roleUserID.String()}}, with(x.auth, "If-Match", r.header.Get("ETag"))).status
		}
		disable := func(x, y actor) int {
			r := e.do("GET", userPath(y.id), nil, x.auth)
			if r.status != http.StatusOK {
				return r.status
			}
			return e.do("PATCH", userPath(y.id), map[string]string{"status": "disabled"}, with(x.auth, "If-Match", r.header.Get("ETag"))).status
		}
		del := func(x, y actor) int { return e.do("DELETE", userPath(y.id), nil, x.auth).status }
		ops := []func(x, y actor) int{setRoles, del, disable}
		opA, opB := ops[round%3], ops[(round+1)%3]
		var wg sync.WaitGroup
		codes := make([]int, 2)
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; codes[0] = opA(a, b) }()
		go func() { defer wg.Done(); <-start; codes[1] = opB(b, a) }()
		close(start)
		wg.Wait()

		n, err := e.q.CountActiveSuperAdmins(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n < 1 {
			t.Fatalf("round %d: no active super admin left (codes %v)", round, codes)
		}
		ok := 0
		for _, c := range codes {
			if c == http.StatusOK || c == http.StatusNoContent {
				ok++
			}
		}
		if ok > 1 || n != int64(2-ok) {
			t.Fatalf("round %d: codes %v, %d super admins left", round, codes, n)
		}
		// Reset for the next round: remove whoever is left.
		if _, err := e.pool.Exec(ctx, `DELETE FROM user_roles WHERE role_id = $1 AND user_id = ANY($2)`,
			roleSuperAdminID, []uuid.UUID{a.id, b.id}); err != nil {
			t.Fatal(err)
		}
	}

	// A lone super admin can neither demote, disable nor delete itself.
	solo := e.mfaMember("solo", roleUserID, roleSuperAdminID)
	expect(t, e.setRoles(solo, solo.id, roleUserID), http.StatusForbidden, "RBAC_SELF_ESCALATION")
	other := e.mfaMember("other", roleUserID, roleSuperAdminID)
	expect(t, e.setRoles(other, solo.id, roleUserID), http.StatusOK, "")
	expect(t, e.do("PUT", userPath(other.id)+"/roles", map[string]any{"role_ids": []string{roleUserID.String()}}, with(solo.auth, "If-Match", `"v1"`)), http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	expect(t, e.do("DELETE", "/v1/users/me", map[string]string{"current_password": "member-password-1"}, other.auth), http.StatusConflict, "RBAC_LAST_SUPER_ADMIN")
}
