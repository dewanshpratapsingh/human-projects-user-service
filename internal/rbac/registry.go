package rbac

// Scope is a permission name, module:action[:self]. Only registered scopes
// exist; there are no wildcards. Code refers to scopes only through these
// constants so a typo is a compile error.
type Scope string

// The scope registry. Must equal the seeded scopes table (tested).
const (
	UsersRead       Scope = "users:read"
	UsersReadSelf   Scope = "users:read:self"
	UsersWrite      Scope = "users:write"
	UsersWriteSelf  Scope = "users:write:self"
	UsersDelete     Scope = "users:delete"
	UsersDeleteSelf Scope = "users:delete:self"

	RolesRead              Scope = "roles:read"
	RolesCreate            Scope = "roles:create"
	RolesUpdate            Scope = "roles:update"
	RolesDelete            Scope = "roles:delete"
	RolesAssign            Scope = "roles:assign"
	RolesManagePermissions Scope = "roles:manage_permissions"

	AuthManage Scope = "auth:manage"
	AuditRead  Scope = "audit:read"
)

// ScopeInfo describes a registered scope. Privileged scopes make a role
// privileged: its holders need MFA, and granting it needs MFA.
type ScopeInfo struct {
	Name        Scope
	Module      string
	Action      string
	Description string
	Privileged  bool
}

var registry = []ScopeInfo{
	{UsersRead, "users", "read", "Read any user.", true},
	{UsersReadSelf, "users", "read:self", "Read own profile.", false},
	{UsersWrite, "users", "write", "Update any user, including status.", true},
	{UsersWriteSelf, "users", "write:self", "Update own profile and password.", false},
	{UsersDelete, "users", "delete", "Delete any user.", true},
	{UsersDeleteSelf, "users", "delete:self", "Delete own account.", false},
	{RolesRead, "roles", "read", "List roles and scopes.", true},
	{RolesCreate, "roles", "create", "Create roles.", true},
	{RolesUpdate, "roles", "update", "Rename or describe roles.", true},
	{RolesDelete, "roles", "delete", "Delete non-system roles.", true},
	{RolesAssign, "roles", "assign", "Assign delegable roles to users.", true},
	{RolesManagePermissions, "roles", "manage_permissions", "Change which scopes a role grants.", true},
	{AuthManage, "auth", "manage", "Revoke other users' sessions.", true},
	{AuditRead, "audit", "read", "Read the audit log.", true},
}

var byName = func() map[string]ScopeInfo {
	m := make(map[string]ScopeInfo, len(registry))
	for _, s := range registry {
		m[string(s.Name)] = s
	}
	return m
}()

// Registry returns every registered scope.
func Registry() []ScopeInfo { return append([]ScopeInfo(nil), registry...) }

// Lookup returns the registered scope with this exact name.
func Lookup(name string) (ScopeInfo, bool) {
	s, ok := byName[name]
	return s, ok
}
