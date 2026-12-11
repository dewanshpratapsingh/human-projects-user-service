package rbac

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/audit"
	"backend/internal/platform/apperr"
	"backend/internal/platform/database"
	"backend/internal/store"
)

// Role management errors. The HTTP layer maps them:
//
//	ErrRoleNotFound         -> 404 ROLE_NOT_FOUND
//	ErrRoleNameTaken        -> 409 ROLE_NAME_TAKEN
//	ErrRoleInUse            -> 409 ROLE_IN_USE
//	ErrRoleVersionConflict  -> 412 ROLE_VERSION_CONFLICT
//	ErrUserNotFound         -> 404 USER_NOT_FOUND
//	ErrUserVersionConflict  -> 412 USER_VERSION_CONFLICT
//	ErrSystemRoleProtected  -> 403 RBAC_SYSTEM_ROLE_PROTECTED
//	ErrRoleNotDelegable     -> 403 RBAC_ROLE_NOT_DELEGABLE
//	ErrSelfEscalation       -> 403 RBAC_SELF_ESCALATION
//	ErrMFARequiredForRole   -> 409 RBAC_MFA_REQUIRED_FOR_ROLE
//	ErrLastSuperAdmin       -> 409 RBAC_LAST_SUPER_ADMIN
//	*UnknownScopeError      -> 400 RBAC_UNKNOWN_SCOPE
var (
	ErrRoleNotFound        = errors.New("rbac: role not found")
	ErrRoleNameTaken       = errors.New("rbac: role name already in use")
	ErrRoleInUse           = errors.New("rbac: role is assigned to users")
	ErrRoleVersionConflict = errors.New("rbac: role version conflict")
	ErrUserNotFound        = errors.New("rbac: user not found")
	ErrUserVersionConflict = errors.New("rbac: user version conflict")
	ErrSystemRoleProtected = errors.New("rbac: system roles cannot be changed this way")
	ErrRoleNotDelegable    = errors.New("rbac: role cannot be granted or revoked by the caller")
	ErrSelfEscalation      = errors.New("rbac: change would widen the caller's own privileges")
	ErrMFARequiredForRole  = errors.New("rbac: privileged roles require MFA for every holder")
	ErrLastSuperAdmin      = errors.New("rbac: would remove the last active super administrator")
)

// UnknownScopeError lists scope names that are not registered.
type UnknownScopeError struct{ Names []string }

func (e *UnknownScopeError) Error() string { return fmt.Sprintf("rbac: unknown scopes %v", e.Names) }

const (
	roleSuperAdmin    = "super_admin"
	maxDescription    = 500
	maxScopesPerRole  = 200
	maxRolesPerUser   = 50
	constraintRoleNam = "roles_name_unique"
)

var roleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{2,99}$`)

// Role is a role with its scopes.
type Role struct {
	ID          uuid.UUID
	Name        string
	Description *string
	IsSystem    bool
	Scopes      []string
	RowVersion  int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Roles manages roles, their scopes and role assignment. Every mutation
// follows one lock order: authz_control (serializes all privileged
// changes), RecheckTx on the actor, the role row, then affected users by
// id; permission changes bump authorization_version of every affected
// user in the same transaction.
type Roles struct {
	db DB
}

// NewRoles returns the role service.
func NewRoles(db DB) *Roles { return &Roles{db: db} }

// ---------------------------------------------------------------- reads

// List returns every role with its scopes, by name.
func (s *Roles) List(ctx context.Context) ([]Role, error) {
	rows, err := store.New(s.db).ListRolesWithScopes(ctx)
	if err != nil {
		return nil, fmt.Errorf("rbac: list roles: %w", err)
	}
	out := make([]Role, len(rows))
	for i, r := range rows {
		out[i] = Role{r.ID, r.Name, r.Description, r.IsSystem, r.ScopeNames, r.RowVersion, r.CreatedAt, r.UpdatedAt}
	}
	return out, nil
}

// Get returns one role.
func (s *Roles) Get(ctx context.Context, id uuid.UUID) (Role, error) {
	return getRole(ctx, store.New(s.db), id)
}

func getRole(ctx context.Context, q *store.Queries, id uuid.UUID) (Role, error) {
	r, err := q.GetRoleWithScopes(ctx, id)
	if database.IsNoRows(err) {
		return Role{}, ErrRoleNotFound
	}
	if err != nil {
		return Role{}, fmt.Errorf("rbac: get role: %w", err)
	}
	return Role{r.ID, r.Name, r.Description, r.IsSystem, r.ScopeNames, r.RowVersion, r.CreatedAt, r.UpdatedAt}, nil
}

// ---------------------------------------------------------------- role CRUD

// CreateRoleInput is a new custom role.
type CreateRoleInput struct {
	Name        string
	Description *string
	Scopes      []string
}

// Create adds a custom role. The actor may only include scopes it holds
// itself. Only super_admin may grant the new role until delegation is
// configured for other roles.
func (s *Roles) Create(ctx context.Context, actor uuid.UUID, in CreateRoleInput) (Role, error) {
	var v apperr.Validator
	if !roleNameRe.MatchString(in.Name) {
		v.Add("/name", apperr.CodeInvalidFormat, "name must match ^[a-z][a-z0-9_]{2,99}$")
	}
	validateDescription(&v, in.Description)
	validateScopeList(&v, in.Scopes)
	if err := v.Err(); err != nil {
		return Role{}, err
	}
	if err := checkRegistered(in.Scopes); err != nil {
		return Role{}, err
	}

	var out Role
	err := s.privileged(ctx, actor, RolesCreate, func(ctx context.Context, tx pgx.Tx, q *store.Queries, held ScopeSet) error {
		if err := mustHoldAll(held, in.Scopes); err != nil {
			return err
		}
		row, err := q.CreateRole(ctx, store.CreateRoleParams{ID: uuid.Must(uuid.NewV7()), Name: in.Name, Description: in.Description})
		if database.ConstraintError(err, database.CodeUniqueViolation, constraintRoleNam) {
			return ErrRoleNameTaken
		}
		if err != nil {
			return fmt.Errorf("rbac: create role: %w", err)
		}
		if err := setRoleScopes(ctx, q, row.ID, in.Scopes); err != nil {
			return err
		}
		superAdmin, err := q.GetRoleByName(ctx, roleSuperAdmin)
		if err != nil {
			return fmt.Errorf("rbac: super_admin role: %w", err)
		}
		if err := q.AddGrantableRole(ctx, store.AddGrantableRoleParams{GrantorRoleID: superAdmin.ID, GrantableRoleID: row.ID}); err != nil {
			return fmt.Errorf("rbac: delegation: %w", err)
		}
		out, err = getRole(ctx, q, row.ID)
		if err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "role.created", TargetType: audit.TargetRole, TargetID: &row.ID,
			After: roleFields(out),
		})
	})
	return out, err
}

// UpdateRoleInput is a role PATCH. A nil Name keeps the name; Description
// is applied only when DescriptionSet (nil then clears it).
type UpdateRoleInput struct {
	Name           *string
	Description    *string
	DescriptionSet bool
}

// Update renames or describes a role. System roles keep their name.
func (s *Roles) Update(ctx context.Context, actor, id uuid.UUID, expected int64, in UpdateRoleInput) (Role, error) {
	var v apperr.Validator
	if in.Name == nil && !in.DescriptionSet {
		v.Add("/", apperr.CodeRequired, "at least one field is required")
	}
	if in.Name != nil && !roleNameRe.MatchString(*in.Name) {
		v.Add("/name", apperr.CodeInvalidFormat, "name must match ^[a-z][a-z0-9_]{2,99}$")
	}
	if in.DescriptionSet {
		validateDescription(&v, in.Description)
	}
	if err := v.Err(); err != nil {
		return Role{}, err
	}

	var out Role
	err := s.privileged(ctx, actor, RolesUpdate, func(ctx context.Context, tx pgx.Tx, q *store.Queries, _ ScopeSet) error {
		cur, err := lockRole(ctx, q, id)
		if err != nil {
			return err
		}
		if cur.IsSystem && in.Name != nil && *in.Name != cur.Name {
			return ErrSystemRoleProtected
		}
		if cur.RowVersion != expected {
			return ErrRoleVersionConflict
		}
		name, desc := cur.Name, cur.Description
		if in.Name != nil {
			name = *in.Name
		}
		if in.DescriptionSet {
			desc = in.Description
		}
		_, err = q.UpdateRole(ctx, store.UpdateRoleParams{ID: id, Name: name, Description: desc, ExpectedRowVersion: expected})
		if database.ConstraintError(err, database.CodeUniqueViolation, constraintRoleNam) {
			return ErrRoleNameTaken
		}
		if err != nil {
			return fmt.Errorf("rbac: update role: %w", err)
		}
		out, err = getRole(ctx, q, id)
		if err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "role.updated", TargetType: audit.TargetRole, TargetID: &id,
			Before: audit.Fields{"name": cur.Name, "description": optString(cur.Description)},
			After:  audit.Fields{"name": out.Name, "description": optString(out.Description)},
		})
	})
	return out, err
}

// Delete removes a custom role that nobody holds (soft-deleted accounts
// included, so restoring one cannot resurrect a dangling grant).
func (s *Roles) Delete(ctx context.Context, actor, id uuid.UUID) error {
	return s.privileged(ctx, actor, RolesDelete, func(ctx context.Context, tx pgx.Tx, q *store.Queries, _ ScopeSet) error {
		cur, err := lockRole(ctx, q, id)
		if err != nil {
			return err
		}
		if cur.IsSystem {
			return ErrSystemRoleProtected
		}
		before, err := getRole(ctx, q, id)
		if err != nil {
			return err
		}
		if _, err := q.DeleteRole(ctx, id); err != nil {
			if database.ConstraintError(err, database.CodeRestrictViolation, "") ||
				database.ConstraintError(err, database.CodeForeignKey, "") {
				return ErrRoleInUse
			}
			return fmt.Errorf("rbac: delete role: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "role.deleted", TargetType: audit.TargetRole, TargetID: &id,
			Before: roleFields(before),
		})
	})
}

// ReplaceScopes sets a custom role's scopes. The actor must hold every
// scope it adds and may not add scopes to a role it holds. Adding a
// privileged scope is refused while any holder lacks MFA. Every holder's
// authorization_version is bumped, so the change applies to their next
// request.
func (s *Roles) ReplaceScopes(ctx context.Context, actor, id uuid.UUID, expected int64, scopes []string) (Role, error) {
	var v apperr.Validator
	validateScopeList(&v, scopes)
	if err := v.Err(); err != nil {
		return Role{}, err
	}
	if err := checkRegistered(scopes); err != nil {
		return Role{}, err
	}

	var out Role
	err := s.privileged(ctx, actor, RolesManagePermissions, func(ctx context.Context, tx pgx.Tx, q *store.Queries, held ScopeSet) error {
		cur, err := lockRole(ctx, q, id)
		if err != nil {
			return err
		}
		if cur.IsSystem {
			return ErrSystemRoleProtected
		}
		if cur.RowVersion != expected {
			return ErrRoleVersionConflict
		}
		current, err := getRole(ctx, q, id)
		if err != nil {
			return err
		}
		added := difference(scopes, current.Scopes)
		holders, err := q.ListRoleHolderIDs(ctx, id)
		if err != nil {
			return fmt.Errorf("rbac: role holders: %w", err)
		}
		if len(added) > 0 {
			if slices.Contains(holders, actor) {
				return ErrSelfEscalation
			}
			if err := mustHoldAll(held, added); err != nil {
				return err
			}
			if anyPrivileged(added) {
				n, err := q.CountRoleHoldersWithoutMFA(ctx, id)
				if err != nil {
					return fmt.Errorf("rbac: holders without mfa: %w", err)
				}
				if n > 0 {
					return ErrMFARequiredForRole
				}
			}
		}
		if _, err := q.LockUsersForUpdate(ctx, holders); err != nil {
			return fmt.Errorf("rbac: lock holders: %w", err)
		}
		if err := q.DeleteRoleScopes(ctx, id); err != nil {
			return fmt.Errorf("rbac: clear scopes: %w", err)
		}
		if err := setRoleScopes(ctx, q, id, scopes); err != nil {
			return err
		}
		if _, err := q.IncrementAuthorizationVersionForUsers(ctx, holders); err != nil {
			return fmt.Errorf("rbac: bump holders: %w", err)
		}
		if _, err := q.BumpRoleRowVersion(ctx, store.BumpRoleRowVersionParams{ID: id, ExpectedRowVersion: expected}); err != nil {
			return fmt.Errorf("rbac: bump role: %w", err)
		}
		out, err = getRole(ctx, q, id)
		if err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "role.scopes.replaced", TargetType: audit.TargetRole, TargetID: &id,
			Before: audit.Fields{"scopes": nonNil(current.Scopes)}, After: audit.Fields{"scopes": nonNil(out.Scopes)},
		})
	})
	return out, err
}

// ---------------------------------------------------------------- assignment

// ReplaceUserRoles sets a user's roles. Rules, in order:
//
//   - another user must be within the actor's management boundary
//     (CheckCanManage); for oneself, no privileged role may be added or
//     removed (ErrSelfEscalation)
//   - every added and removed role must be delegable by the actor
//     (role_grantable_roles); super_admin only by a super_admin
//   - a privileged role is granted only to an account with MFA
//   - the last active super administrator keeps the role
//
// The target's authorization_version and row_version are bumped.
func (s *Roles) ReplaceUserRoles(ctx context.Context, actor, target uuid.UUID, expected int64, roleIDs []uuid.UUID) error {
	var v apperr.Validator
	if len(roleIDs) > maxRolesPerUser {
		v.Add("/role_ids", apperr.CodeTooLong, "at most 50 roles")
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range roleIDs {
		if seen[id] {
			v.Add("/role_ids", apperr.CodeInvalidValue, "role_ids must be unique")
			break
		}
		seen[id] = true
	}
	if err := v.Err(); err != nil {
		return err
	}

	return s.privileged(ctx, actor, RolesAssign, func(ctx context.Context, tx pgx.Tx, q *store.Queries, _ ScopeSet) error {
		u, err := q.GetUserByIDForUpdate(ctx, target)
		if database.IsNoRows(err) {
			return ErrUserNotFound
		}
		if err != nil {
			return fmt.Errorf("rbac: lock user: %w", err)
		}
		if u.RowVersion != expected {
			return ErrUserVersionConflict
		}
		wanted, err := q.GetRolesByIDs(ctx, roleIDs)
		if err != nil {
			return fmt.Errorf("rbac: roles: %w", err)
		}
		if len(wanted) != len(roleIDs) {
			return apperr.Invalid("/role_ids", apperr.CodeInvalidValue, "unknown role id")
		}
		current, err := q.ListUserRoles(ctx, target)
		if err != nil {
			return fmt.Errorf("rbac: user roles: %w", err)
		}
		added := roleDiff(wanted, current)
		removed := roleDiff(current, wanted)
		changed := append(append([]store.Role{}, added...), removed...)
		if len(changed) == 0 {
			return nil
		}
		privileged, err := privilegedSet(ctx, q, changed)
		if err != nil {
			return err
		}

		if actor == target {
			for _, r := range changed {
				if privileged[r.ID] {
					return ErrSelfEscalation
				}
			}
		} else if err := CheckCanManage(ctx, tx, actor, target); err != nil {
			return err
		}

		grantable, err := q.ListGrantableRoleIDs(ctx, actor)
		if err != nil {
			return fmt.Errorf("rbac: grantable roles: %w", err)
		}
		actorRoles, err := q.ListUserRoles(ctx, actor)
		if err != nil {
			return fmt.Errorf("rbac: actor roles: %w", err)
		}
		actorIsSuper := slices.ContainsFunc(actorRoles, func(r store.Role) bool { return r.Name == roleSuperAdmin })
		for _, r := range changed {
			if !slices.Contains(grantable, r.ID) || (r.Name == roleSuperAdmin && !actorIsSuper) {
				return ErrRoleNotDelegable
			}
		}

		for _, r := range added {
			if privileged[r.ID] {
				ok, err := q.UserHasActiveMFA(ctx, target)
				if err != nil {
					return fmt.Errorf("rbac: target mfa: %w", err)
				}
				if !ok {
					return ErrMFARequiredForRole
				}
				break
			}
		}
		for _, r := range removed {
			if r.Name == roleSuperAdmin && u.Status == "active" {
				n, err := q.CountActiveSuperAdmins(ctx, &target)
				if err != nil {
					return fmt.Errorf("rbac: count super admins: %w", err)
				}
				if n == 0 {
					return ErrLastSuperAdmin
				}
			}
		}

		if len(removed) > 0 {
			if err := q.RemoveUserRoles(ctx, store.RemoveUserRolesParams{UserID: target, RoleIds: ids(removed)}); err != nil {
				return fmt.Errorf("rbac: remove roles: %w", err)
			}
		}
		if len(added) > 0 {
			if err := q.InsertUserRoles(ctx, store.InsertUserRolesParams{UserID: target, RoleIds: ids(added), GrantedBy: &actor}); err != nil {
				return fmt.Errorf("rbac: add roles: %w", err)
			}
		}
		if _, err := q.IncrementAuthorizationVersion(ctx, target); err != nil {
			return fmt.Errorf("rbac: bump user: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "user.roles.replaced", TargetType: audit.TargetUser, TargetID: &target,
			Before: audit.Fields{"roles": roleNames(current)}, After: audit.Fields{"roles": roleNames(wanted)},
		})
	})
}

// ---------------------------------------------------------------- helpers

// privileged runs fn in a transaction after taking authz_control and
// rechecking that the actor still holds scope. fn receives the actor's
// current scopes (read from the database, not the cache). fn has no side
// effects outside the database, so a deadlock with a self-service
// password change on the same row is retried.
func (s *Roles) privileged(ctx context.Context, actor uuid.UUID, scope Scope, fn func(context.Context, pgx.Tx, *store.Queries, ScopeSet) error) error {
	return database.WithTx(ctx, s.db, database.TxOptions{MaxRetries: 2}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		if _, err := q.LockAuthzControl(ctx); err != nil {
			return fmt.Errorf("rbac: lock authz_control: %w", err)
		}
		if err := RecheckTx(ctx, tx, actor, scope); err != nil {
			return err
		}
		rows, err := q.ListUserScopes(ctx, actor)
		if err != nil {
			return fmt.Errorf("rbac: actor scopes: %w", err)
		}
		held := make(ScopeSet, len(rows))
		for _, r := range rows {
			held[r.Name] = struct{}{}
		}
		return fn(ctx, tx, q, held)
	})
}

func lockRole(ctx context.Context, q *store.Queries, id uuid.UUID) (store.Role, error) {
	r, err := q.GetRoleByIDForUpdate(ctx, id)
	if database.IsNoRows(err) {
		return store.Role{}, ErrRoleNotFound
	}
	if err != nil {
		return store.Role{}, fmt.Errorf("rbac: lock role: %w", err)
	}
	return r, nil
}

func setRoleScopes(ctx context.Context, q *store.Queries, roleID uuid.UUID, names []string) error {
	if len(names) == 0 {
		return nil
	}
	rows, err := q.GetScopesByNames(ctx, names)
	if err != nil {
		return fmt.Errorf("rbac: scopes: %w", err)
	}
	if len(rows) != len(names) {
		return &UnknownScopeError{Names: names} // registry and table disagree
	}
	scopeIDs := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		scopeIDs[i] = r.ID
	}
	if err := q.InsertRoleScopes(ctx, store.InsertRoleScopesParams{RoleID: roleID, ScopeIds: scopeIDs}); err != nil {
		return fmt.Errorf("rbac: set scopes: %w", err)
	}
	return nil
}

func privilegedSet(ctx context.Context, q *store.Queries, roles []store.Role) (map[uuid.UUID]bool, error) {
	rows, err := q.ListPrivilegedRoleIDs(ctx, ids(roles))
	if err != nil {
		return nil, fmt.Errorf("rbac: privileged roles: %w", err)
	}
	out := make(map[uuid.UUID]bool, len(rows))
	for _, id := range rows {
		out[id] = true
	}
	return out, nil
}

func validateDescription(v *apperr.Validator, d *string) {
	if d != nil && utf8.RuneCountInString(*d) > maxDescription {
		v.Add("/description", apperr.CodeTooLong, "description must be at most 500 characters")
	}
}

func validateScopeList(v *apperr.Validator, scopes []string) {
	if len(scopes) > maxScopesPerRole {
		v.Add("/scopes", apperr.CodeTooLong, "at most 200 scopes")
	}
	seen := map[string]bool{}
	for _, s := range scopes {
		if seen[s] {
			v.Add("/scopes", apperr.CodeInvalidValue, "scopes must be unique")
			return
		}
		seen[s] = true
	}
}

func checkRegistered(names []string) error {
	var unknown []string
	for _, n := range names {
		if _, ok := Lookup(n); !ok {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		return &UnknownScopeError{Names: unknown}
	}
	return nil
}

// mustHoldAll refuses granting permissions the actor does not have.
func mustHoldAll(held ScopeSet, names []string) error {
	for _, n := range names {
		if !held.Has(n) {
			return ErrInsufficientScope
		}
	}
	return nil
}

func anyPrivileged(names []string) bool {
	for _, n := range names {
		if s, ok := Lookup(n); ok && s.Privileged {
			return true
		}
	}
	return false
}

func difference(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func roleDiff(a, b []store.Role) []store.Role {
	var out []store.Role
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y store.Role) bool { return y.ID == x.ID }) {
			out = append(out, x)
		}
	}
	return out
}

func ids(roles []store.Role) []uuid.UUID {
	out := make([]uuid.UUID, len(roles))
	for i, r := range roles {
		out[i] = r.ID
	}
	return out
}

// roleFields is the allowlisted audit view of a role.
func roleFields(r Role) audit.Fields {
	return audit.Fields{"name": r.Name, "description": optString(r.Description), "is_system": r.IsSystem, "scopes": nonNil(r.Scopes)}
}

func optString(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// roleNames returns role names sorted, for audit rows.
func roleNames(roles []store.Role) []string {
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = r.Name
	}
	slices.Sort(out)
	return out
}
