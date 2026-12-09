package rbac

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"backend/internal/platform/database"
	"backend/internal/store"
)

// Authorization outcomes. The HTTP layer maps them:
//
//	ErrInsufficientScope -> 403 RBAC_INSUFFICIENT_SCOPE
//	ErrResourceForbidden -> 403 RBAC_RESOURCE_FORBIDDEN
//	ErrMFARequired       -> 403 AUTH_MFA_REQUIRED
//	ErrSubjectInactive   -> 401 AUTH_SESSION_REVOKED
var (
	ErrInsufficientScope = errors.New("rbac: insufficient scope")
	ErrResourceForbidden = errors.New("rbac: resource belongs to another user")
	ErrMFARequired       = errors.New("rbac: multi-factor authentication required")
	ErrSubjectInactive   = errors.New("rbac: caller is disabled or deleted")
)

// Subject is the caller being authorized. AuthzVersion must be the value
// read from the database on this request.
type Subject struct {
	UserID       uuid.UUID
	AuthzVersion int64
}

// Authorizer evaluates policies, deny by default:
//
//  1. (account and session already validated by authentication)
//  2. resolve current effective scopes
//  3. every required scope present            else ErrInsufficientScope
//  4. ownership — CanAccess, in the service    else ErrResourceForbidden
//  5. extra conditions: MFA                    else ErrMFARequired
//  6. allow
type Authorizer struct {
	db       DB
	resolver *ScopeResolver
}

// NewAuthorizer returns an authorizer.
func NewAuthorizer(db DB, resolver *ScopeResolver) *Authorizer {
	return &Authorizer{db: db, resolver: resolver}
}

// Check applies p to s and returns the caller's effective scopes. Public
// policies are never passed here.
func (a *Authorizer) Check(ctx context.Context, s Subject, p Policy) (ScopeSet, error) {
	switch p.Access {
	case Authenticated:
		return ScopeSet{}, nil
	case Scoped:
	default:
		return nil, fmt.Errorf("rbac: policy %q has access %v", p.Operation, p.Access)
	}
	set, err := a.resolver.Scopes(ctx, s.UserID, s.AuthzVersion)
	if err != nil {
		return nil, err
	}
	for _, sc := range p.Scopes {
		if !set.Has(string(sc)) {
			return nil, ErrInsufficientScope
		}
	}
	if p.RequireMFA {
		ok, err := store.New(a.db).UserHasActiveMFA(ctx, s.UserID)
		if err != nil {
			return nil, fmt.Errorf("rbac: mfa check: %w", err)
		}
		if !ok {
			return nil, ErrMFARequired
		}
	}
	return set, nil
}

// CanAccess decides access to a resource owned by owner: anyScope grants
// access to every user's resource, selfScope only to the caller's own.
// A ":self" scope never reaches another user's data.
func CanAccess(set ScopeSet, subject, owner uuid.UUID, anyScope, selfScope Scope) error {
	if set.Has(string(anyScope)) {
		return nil
	}
	if owner != uuid.Nil && owner == subject && set.Has(string(selfScope)) {
		return nil
	}
	return ErrResourceForbidden
}

// RecheckTx re-verifies, inside the mutation's transaction, that the
// caller is still active and holds scopes. It share-locks the caller's
// user row: every permission change updates that row (to bump
// authorization_version), so none can commit between this check and the
// mutation's commit. Scopes are read from the database, never the cache.
//
// Lock order: privileged mutations take authz_control first, then call
// RecheckTx, then lock other users by id.
func RecheckTx(ctx context.Context, tx store.DBTX, userID uuid.UUID, scopes ...Scope) error {
	for _, s := range scopes {
		if _, ok := byName[string(s)]; !ok {
			return fmt.Errorf("rbac: unregistered scope %q", s)
		}
	}
	q := store.New(tx)
	if _, err := q.LockActiveSubjectForShare(ctx, userID); err != nil {
		if database.IsNoRows(err) {
			return ErrSubjectInactive
		}
		return fmt.Errorf("rbac: recheck: %w", err)
	}
	if len(scopes) == 0 {
		return nil
	}
	rows, err := q.ListUserScopes(ctx, userID)
	if err != nil {
		return fmt.Errorf("rbac: recheck scopes: %w", err)
	}
	have := make(ScopeSet, len(rows))
	for _, r := range rows {
		have[r.Name] = struct{}{}
	}
	for _, s := range scopes {
		if !have.Has(string(s)) {
			return ErrInsufficientScope
		}
	}
	return nil
}

// CheckCanManage enforces the management boundary for admin changes to
// another account: the actor may change or delete a user only if every
// role the target holds is one the actor could grant (role_grantable_roles),
// so an admin cannot disable or delete a peer admin or a super admin.
// Acting on oneself through the admin API is refused (self-service has its
// own, re-authenticated endpoints). Call inside the mutation transaction,
// after authz_control is locked, so role assignments cannot change
// concurrently.
func CheckCanManage(ctx context.Context, tx store.DBTX, actorID, targetID uuid.UUID) error {
	if actorID == targetID {
		return ErrResourceForbidden
	}
	q := store.New(tx)
	grantable, err := q.ListGrantableRoleIDs(ctx, actorID)
	if err != nil {
		return fmt.Errorf("rbac: grantable roles: %w", err)
	}
	can := make(map[uuid.UUID]bool, len(grantable))
	for _, id := range grantable {
		can[id] = true
	}
	held, err := q.ListUserRoles(ctx, targetID)
	if err != nil {
		return fmt.Errorf("rbac: target roles: %w", err)
	}
	for _, r := range held {
		if !can[r.ID] {
			return ErrResourceForbidden
		}
	}
	return nil
}
