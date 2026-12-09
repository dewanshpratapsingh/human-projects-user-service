package user

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/platform/database"
	"backend/internal/store"
)

// Repository translates between store rows and domain values and maps
// database errors to domain errors. It holds no business rules.
type Repository struct {
	q *store.Queries
}

// NewRepository returns a repository using db (a pool, connection or tx).
func NewRepository(db store.DBTX) *Repository {
	return &Repository{q: store.New(db)}
}

// WithTx returns a repository bound to tx.
func (r *Repository) WithTx(tx pgx.Tx) *Repository {
	return &Repository{q: r.q.WithTx(tx)}
}

const constraintEmailUnique = "users_email_active_unique"

// NewUser holds validated, normalized input for Create.
type NewUser struct {
	ID           uuid.UUID
	Email        string
	FullName     string
	PasswordHash string
}

func (r *Repository) Create(ctx context.Context, in NewUser) (User, error) {
	u, err := r.q.CreateUser(ctx, store.CreateUserParams{
		ID: in.ID, Email: in.Email, FullName: in.FullName, PasswordHash: in.PasswordHash,
	})
	if err != nil {
		return User{}, mapErr(err, "create")
	}
	return fromStore(u), nil
}

func (r *Repository) GetByID(ctx context.Context, id uuid.UUID) (User, error) {
	u, err := r.q.GetUserByID(ctx, id)
	if err != nil {
		return User{}, mapErr(err, "get")
	}
	return fromStore(u), nil
}

func (r *Repository) GetByIDIncludingDeleted(ctx context.Context, id uuid.UUID) (User, error) {
	u, err := r.q.GetUserByIDIncludingDeleted(ctx, id)
	if err != nil {
		return User{}, mapErr(err, "get")
	}
	return fromStore(u), nil
}

// LockByID reads a live user and locks the row until the transaction ends.
func (r *Repository) LockByID(ctx context.Context, id uuid.UUID) (User, error) {
	u, err := r.q.GetUserByIDForUpdate(ctx, id)
	if err != nil {
		return User{}, mapErr(err, "lock")
	}
	return fromStore(u), nil
}

// UpdateFullName applies a name change. expectedVersion nil skips the
// optimistic-concurrency check. Callers lock the row first, so "no rows"
// here means a version mismatch.
func (r *Repository) UpdateFullName(ctx context.Context, id uuid.UUID, name string, expectedVersion *int64) (User, error) {
	u, err := r.q.UpdateUserFullName(ctx, store.UpdateUserFullNameParams{
		ID: id, FullName: name, ExpectedRowVersion: expectedVersion,
	})
	if database.IsNoRows(err) {
		return User{}, ErrVersionConflict
	}
	if err != nil {
		return User{}, mapErr(err, "update name")
	}
	return fromStore(u), nil
}

// UpdateStatus changes the status; disabling bumps token and authorization
// versions in the same statement.
func (r *Repository) UpdateStatus(ctx context.Context, id uuid.UUID, status Status, expectedVersion int64) (User, error) {
	u, err := r.q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{
		ID: id, Status: string(status), ExpectedRowVersion: expectedVersion,
	})
	if database.IsNoRows(err) {
		return User{}, ErrVersionConflict
	}
	if err != nil {
		return User{}, mapErr(err, "update status")
	}
	return fromStore(u), nil
}

func (r *Repository) SoftDelete(ctx context.Context, id uuid.UUID) error {
	n, err := r.q.SoftDeleteUser(ctx, id)
	if err != nil {
		return mapErr(err, "delete")
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) Restore(ctx context.Context, id uuid.UUID) (User, error) {
	u, err := r.q.RestoreUser(ctx, id)
	if database.IsNoRows(err) {
		return User{}, ErrNotDeleted
	}
	if err != nil {
		return User{}, mapErr(err, "restore")
	}
	return fromStore(u), nil
}

// RevokeAllAccess revokes every session and refresh token of the user.
func (r *Repository) RevokeAllAccess(ctx context.Context, id uuid.UUID, reason string) error {
	if _, err := r.q.RevokeAllSessions(ctx, store.RevokeAllSessionsParams{UserID: id, Reason: reason}); err != nil {
		return fmt.Errorf("user: revoke sessions: %w", err)
	}
	if _, err := r.q.RevokeUserRefreshTokens(ctx, id); err != nil {
		return fmt.Errorf("user: revoke refresh tokens: %w", err)
	}
	return nil
}

// Roles returns the roles held by one user.
func (r *Repository) Roles(ctx context.Context, id uuid.UUID) ([]RoleRef, error) {
	rows, err := r.q.ListUserRoles(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("user: roles: %w", err)
	}
	out := make([]RoleRef, len(rows))
	for i, row := range rows {
		out[i] = RoleRef{ID: row.ID, Name: row.Name}
	}
	return out, nil
}

// RolesFor batch-loads roles for several users.
func (r *Repository) RolesFor(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID][]RoleRef, error) {
	out := make(map[uuid.UUID][]RoleRef, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.q.ListRolesForUsers(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("user: roles: %w", err)
	}
	for _, row := range rows {
		out[row.UserID] = append(out[row.UserID], RoleRef{ID: row.RoleID, Name: row.RoleName})
	}
	return out, nil
}

// AssignRoleByName grants a role to a user (used for the default role).
func (r *Repository) AssignRoleByName(ctx context.Context, userID uuid.UUID, role string) error {
	ro, err := r.q.GetRoleByName(ctx, role)
	if err != nil {
		return fmt.Errorf("user: role %q: %w", role, err)
	}
	if err := r.q.AssignRole(ctx, store.AssignRoleParams{UserID: userID, RoleID: ro.ID}); err != nil {
		return fmt.Errorf("user: assign role: %w", err)
	}
	return nil
}

// LockAuthzControl serializes privileged mutations (see rbac.sql).
func (r *Repository) LockAuthzControl(ctx context.Context) error {
	if _, err := r.q.LockAuthzControl(ctx); err != nil {
		return fmt.Errorf("user: lock authz control: %w", err)
	}
	return nil
}

// OtherActiveSuperAdmins counts active super admins other than id.
func (r *Repository) OtherActiveSuperAdmins(ctx context.Context, id uuid.UUID) (int64, error) {
	n, err := r.q.CountActiveSuperAdmins(ctx, &id)
	if err != nil {
		return 0, fmt.Errorf("user: count super admins: %w", err)
	}
	return n, nil
}

func (r *Repository) list(ctx context.Context, f listFilter) ([]User, error) {
	var (
		rows []store.User
		err  error
	)
	if f.oldestFirst {
		rows, err = r.q.ListUsersOldestFirst(ctx, store.ListUsersOldestFirstParams{
			Status: f.status, Role: f.role, Q: f.q,
			CursorCreatedAt: f.cursorAt, CursorID: f.cursorID, PageSize: f.limit,
		})
	} else {
		rows, err = r.q.ListUsersNewestFirst(ctx, store.ListUsersNewestFirstParams{
			Status: f.status, Role: f.role, Q: f.q,
			CursorCreatedAt: f.cursorAt, CursorID: f.cursorID, PageSize: f.limit,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("user: list: %w", err)
	}
	out := make([]User, len(rows))
	for i, row := range rows {
		out[i] = fromStore(row)
	}
	return out, nil
}

func mapErr(err error, op string) error {
	switch {
	case database.IsNoRows(err):
		return ErrNotFound
	case database.ConstraintError(err, database.CodeUniqueViolation, constraintEmailUnique):
		return ErrEmailTaken
	default:
		return fmt.Errorf("user: %s: %w", op, err)
	}
}

// MFAEnabled reports whether the user has an active (verified, not
// revoked) MFA factor.
func (r *Repository) MFAEnabled(ctx context.Context, id uuid.UUID) (bool, error) {
	ok, err := r.q.UserHasActiveMFA(ctx, id)
	if err != nil {
		return false, fmt.Errorf("user: mfa lookup: %w", err)
	}
	return ok, nil
}

// MFAEnabledFor is the batch form of MFAEnabled.
func (r *Repository) MFAEnabledFor(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := r.q.ListUsersWithActiveMFA(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("user: mfa lookup: %w", err)
	}
	out := make(map[uuid.UUID]bool, len(rows))
	for _, id := range rows {
		out[id] = true
	}
	return out, nil
}
