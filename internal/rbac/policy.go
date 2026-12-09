package rbac

import (
	"fmt"
	"net/http"
)

// Access is how much an operation requires of the caller.
type Access int

// Access levels.
const (
	Public        Access = iota // no access token (may use other credentials)
	Authenticated               // any valid session, no scope
	Scoped                      // valid session holding every listed scope
)

func (a Access) String() string {
	switch a {
	case Public:
		return "public"
	case Authenticated:
		return "authenticated"
	case Scoped:
		return "scoped"
	}
	return fmt.Sprintf("Access(%d)", int(a))
}

// Policy is the authorization rule of one API operation. Scope and MFA
// checks are enforced by the route guard; ownership (":self" routes act
// only on the caller) and delegation rules are enforced by the services.
type Policy struct {
	Operation  string // OpenAPI operationId
	Method     string
	Path       string
	Access     Access
	Scopes     []Scope // all required
	RequireMFA bool    // caller must have an active MFA factor
}

func pub(op, method, path string) Policy {
	return Policy{Operation: op, Method: method, Path: path, Access: Public}
}

func authn(op, method, path string) Policy {
	return Policy{Operation: op, Method: method, Path: path, Access: Authenticated}
}

func scoped(op, method, path string, scopes ...Scope) Policy {
	return Policy{Operation: op, Method: method, Path: path, Access: Scoped, Scopes: scopes}
}

func (p Policy) withMFA() Policy { p.RequireMFA = true; return p }

const (
	get, post, put, patch, del = http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete
)

// policies mirrors x-required-scopes / x-mfa-required in api/openapi.yaml
// (tested in both directions). Adding an operation means adding it here.
var policies = []Policy{
	pub("signup", post, "/v1/auth/signup"),
	pub("signin", post, "/v1/auth/signin"),
	pub("verifyMfa", post, "/v1/auth/mfa/verify"),
	pub("refreshTokens", post, "/v1/auth/refresh"),
	pub("forgotPassword", post, "/v1/auth/forgot-password"),
	pub("resetPassword", post, "/v1/auth/reset-password"),
	pub("verifyEmail", post, "/v1/auth/verify-email"),
	pub("resendVerification", post, "/v1/auth/resend-verification"),
	pub("liveness", get, "/healthz"),
	pub("readiness", get, "/readyz"),

	authn("logout", post, "/v1/auth/logout"),
	authn("logoutAll", post, "/v1/auth/logout-all"),

	scoped("getMe", get, "/v1/users/me", UsersReadSelf),
	scoped("updateMe", patch, "/v1/users/me", UsersWriteSelf),
	scoped("deleteMe", del, "/v1/users/me", UsersDeleteSelf),
	scoped("changeMyPassword", put, "/v1/users/me/password", UsersWriteSelf),
	scoped("listMySessions", get, "/v1/users/me/sessions", UsersReadSelf),
	scoped("revokeMySession", del, "/v1/users/me/sessions/{sessionId}", UsersWriteSelf),
	scoped("beginTotpEnrollment", post, "/v1/users/me/mfa/totp", UsersWriteSelf),
	scoped("disableTotp", del, "/v1/users/me/mfa/totp", UsersWriteSelf),
	scoped("activateTotp", post, "/v1/users/me/mfa/totp/activate", UsersWriteSelf),
	scoped("rotateRecoveryCodes", post, "/v1/users/me/mfa/recovery-codes", UsersWriteSelf),

	scoped("listUsers", get, "/v1/admin/users", UsersRead),
	scoped("getUser", get, "/v1/admin/users/{userId}", UsersRead),
	scoped("updateUser", patch, "/v1/admin/users/{userId}", UsersWrite),
	scoped("deleteUser", del, "/v1/admin/users/{userId}", UsersDelete),
	scoped("replaceUserRoles", put, "/v1/admin/users/{userId}/roles", RolesAssign).withMFA(),

	scoped("listRoles", get, "/v1/admin/roles", RolesRead),
	scoped("createRole", post, "/v1/admin/roles", RolesCreate),
	scoped("getRole", get, "/v1/admin/roles/{roleId}", RolesRead),
	scoped("updateRole", patch, "/v1/admin/roles/{roleId}", RolesUpdate),
	scoped("deleteRole", del, "/v1/admin/roles/{roleId}", RolesDelete),
	scoped("replaceRoleScopes", put, "/v1/admin/roles/{roleId}/scopes", RolesManagePermissions).withMFA(),
	scoped("listScopes", get, "/v1/admin/scopes", RolesRead),

	scoped("listAuditLogs", get, "/v1/admin/audit-logs", AuditRead),
}

var policyByOp = func() map[string]Policy {
	m := make(map[string]Policy, len(policies))
	for _, p := range policies {
		if _, dup := m[p.Operation]; dup {
			panic("rbac: duplicate policy " + p.Operation)
		}
		for _, s := range p.Scopes {
			if _, ok := byName[string(s)]; !ok {
				panic("rbac: policy " + p.Operation + " uses unregistered scope " + string(s))
			}
		}
		if (p.Access == Scoped) != (len(p.Scopes) > 0) {
			panic("rbac: policy " + p.Operation + ": scoped access needs scopes, other access none")
		}
		m[p.Operation] = p
	}
	return m
}()

// Policies returns every operation's policy.
func Policies() []Policy {
	out := make([]Policy, len(policies))
	for i, p := range policies {
		p.Scopes = append([]Scope(nil), p.Scopes...)
		out[i] = p
	}
	return out
}

// PolicyFor returns the policy of an operation.
func PolicyFor(operationID string) (Policy, bool) {
	p, ok := policyByOp[operationID]
	if ok {
		p.Scopes = append([]Scope(nil), p.Scopes...)
	}
	return p, ok
}
