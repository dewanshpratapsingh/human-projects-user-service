package user

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/audit"
	"backend/internal/platform/apperr"
	"backend/internal/platform/database"
	"backend/internal/store"
)

// DB is what the service needs from its database handle: transactions and
// plain queries. *pgxpool.Pool satisfies it.
type DB interface {
	database.Beginner
	store.DBTX
}

// Service implements account use cases. Callers (handlers, the auth
// service) are responsible for authentication and scope checks; this layer
// enforces data invariants: normalization, uniqueness, optimistic
// concurrency and the last-super-admin rule.
type Service struct {
	db   DB
	repo *Repository
	// newID is replaceable in tests.
	newID func() (uuid.UUID, error)
}

// NewService returns a Service backed by db.
func NewService(db DB) *Service {
	return &Service{db: db, repo: NewRepository(db), newID: uuid.NewV7}
}

// Session revocation reasons recorded on auth_sessions.
const (
	reasonUserDisabled = "user_disabled"
	reasonUserDeleted  = "user_deleted"
)

// ---------------------------------------------------------------- create

// CreateInput is a new account. PasswordHash must already be an Argon2id
// PHC string (auth hashes it; this package never sees plaintext).
type CreateInput struct {
	Email        string
	FullName     string
	PasswordHash string
}

// Create normalizes and stores a new account and grants the default role,
// in one transaction.
func (s *Service) Create(ctx context.Context, in CreateInput) (User, error) {
	return s.CreateWithin(ctx, in, nil)
}

// CreateWithin is Create with a hook run in the same transaction after the
// account exists (verification token and e-mail).
func (s *Service) CreateWithin(ctx context.Context, in CreateInput, after func(ctx context.Context, tx pgx.Tx, u User) error) (User, error) {
	var v apperr.Validator
	email, err := NormalizeEmail(in.Email)
	v.Merge(err)
	name, err := NormalizeFullName(in.FullName)
	v.Merge(err)
	if in.PasswordHash == "" {
		return User{}, fmt.Errorf("user: create: password hash is required")
	}
	if err := v.Err(); err != nil {
		return User{}, err
	}
	id, err := s.newID()
	if err != nil {
		return User{}, fmt.Errorf("user: id: %w", err)
	}

	var out User
	err = database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		r := s.repo.WithTx(tx)
		u, err := r.Create(ctx, NewUser{ID: id, Email: email, FullName: name, PasswordHash: in.PasswordHash})
		if err != nil {
			return err
		}
		if err := r.AssignRoleByName(ctx, u.ID, roleDefault); err != nil {
			return err
		}
		if err := audit.Record(ctx, tx, audit.Event{
			Action: "user.created", TargetType: audit.TargetUser, TargetID: &u.ID,
			After: audit.Fields{"email": u.Email, "full_name": u.FullName, "status": string(u.Status), "roles": []string{roleDefault}},
		}); err != nil {
			return err
		}
		if after != nil {
			if err := after(ctx, tx, u); err != nil {
				return err
			}
		}
		out = u
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- read

// Get returns a live account.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (User, error) {
	return s.repo.GetByID(ctx, id)
}

// Profile is the self-service view of an account.
type Profile struct {
	User
	MFAEnabled bool
}

// GetProfile returns the caller's own account.
func (s *Service) GetProfile(ctx context.Context, id uuid.UUID) (Profile, error) {
	u, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return Profile{}, err
	}
	mfa, err := s.repo.MFAEnabled(ctx, id)
	if err != nil {
		return Profile{}, err
	}
	return Profile{User: u, MFAEnabled: mfa}, nil
}

// GetWithRoles returns a live account and its roles (admin view).
func (s *Service) GetWithRoles(ctx context.Context, id uuid.UUID) (WithRoles, error) {
	var out WithRoles
	err := database.WithTx(ctx, s.db, database.TxOptions{ReadOnly: true, IsoLevel: pgx.RepeatableRead},
		func(ctx context.Context, tx pgx.Tx) error {
			r := s.repo.WithTx(tx)
			u, err := r.GetByID(ctx, id)
			if err != nil {
				return err
			}
			roles, err := r.Roles(ctx, id)
			if err != nil {
				return err
			}
			mfa, err := r.MFAEnabled(ctx, id)
			if err != nil {
				return err
			}
			out = WithRoles{User: u, Roles: roles, MFAEnabled: mfa}
			return nil
		})
	return out, err
}

// List returns one page of live users with their roles.
func (s *Service) List(ctx context.Context, p ListParams) (Page, error) {
	f, err := p.filter()
	if err != nil {
		return Page{}, err
	}
	sort := SortNewestFirst
	if f.oldestFirst {
		sort = SortOldestFirst
	}
	want := f.limit
	f.limit++ // fetch one extra row to learn whether another page exists

	var page Page
	err = database.WithTx(ctx, s.db, database.TxOptions{ReadOnly: true, IsoLevel: pgx.RepeatableRead},
		func(ctx context.Context, tx pgx.Tx) error {
			r := s.repo.WithTx(tx)
			users, err := r.list(ctx, f)
			if err != nil {
				return err
			}
			if int32(len(users)) > want {
				users = users[:want]
				last := users[len(users)-1]
				page.NextCursor = encodeCursor(cursor{Sort: sort, CreatedAt: last.CreatedAt, ID: last.ID})
			}
			ids := make([]uuid.UUID, len(users))
			for i, u := range users {
				ids[i] = u.ID
			}
			roles, err := r.RolesFor(ctx, ids)
			if err != nil {
				return err
			}
			mfa, err := r.MFAEnabledFor(ctx, ids)
			if err != nil {
				return err
			}
			page.Users = make([]WithRoles, len(users))
			for i, u := range users {
				rs := roles[u.ID]
				if rs == nil {
					rs = []RoleRef{}
				}
				page.Users[i] = WithRoles{User: u, Roles: rs, MFAEnabled: mfa[u.ID]}
			}
			return nil
		})
	return page, err
}

// ---------------------------------------------------------------- update

// UpdateProfileInput is the self-service PATCH: profile fields only.
// Status, e-mail and roles are not changeable here by construction.
type UpdateProfileInput struct {
	FullName *string
}

// UpdateProfile applies a self-service change (no If-Match required).
func (s *Service) UpdateProfile(ctx context.Context, id uuid.UUID, in UpdateProfileInput) (User, error) {
	if in.FullName == nil {
		return User{}, apperr.Invalid("/", apperr.CodeRequired, "at least one field is required")
	}
	name, err := NormalizeFullName(*in.FullName)
	if err != nil {
		return User{}, err
	}
	var out User
	err = database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		r := s.repo.WithTx(tx)
		cur, err := r.LockByID(ctx, id)
		if err != nil {
			return err
		}
		u, err := r.UpdateFullName(ctx, id, name, nil)
		if err != nil {
			return err
		}
		out = u
		return audit.Record(ctx, tx, audit.Event{
			Action: "user.updated", TargetType: audit.TargetUser, TargetID: &id,
			Before: audit.Fields{"full_name": cur.FullName}, After: audit.Fields{"full_name": u.FullName},
		})
	})
	return out, err
}

// AdminUpdateInput is the admin PATCH.
type AdminUpdateInput struct {
	FullName *string
	Status   *Status
}

// AdminUpdate applies an admin change guarded by If-Match. Disabling a
// user revokes all their sessions and refresh tokens in the same
// transaction and may not disable the last active super administrator.
func (s *Service) AdminUpdate(ctx context.Context, id uuid.UUID, expectedVersion int64, in AdminUpdateInput) (WithRoles, error) {
	return s.AdminUpdateWithin(ctx, id, expectedVersion, in, nil)
}

// AdminUpdateWithin is AdminUpdate with a precheck (authorization recheck,
// management boundary) run in the same transaction, after authz_control
// is locked and before the target row is.
func (s *Service) AdminUpdateWithin(ctx context.Context, id uuid.UUID, expectedVersion int64, in AdminUpdateInput, precheck Precheck) (WithRoles, error) {
	var v apperr.Validator
	var name string
	if in.FullName == nil && in.Status == nil {
		v.Add("/", apperr.CodeRequired, "at least one field is required")
	}
	if in.FullName != nil {
		n, err := NormalizeFullName(*in.FullName)
		v.Merge(err)
		name = n
	}
	if in.Status != nil && !in.Status.Valid() {
		v.Add("/status", apperr.CodeInvalidValue, "status must be active or disabled")
	}
	if err := v.Err(); err != nil {
		return WithRoles{}, err
	}

	var out WithRoles
	err := database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		r := s.repo.WithTx(tx)
		disabling := in.Status != nil && *in.Status == StatusDisabled
		// Serialize with other privileged mutations (role changes, deletes)
		// before reading roles.
		if err := r.LockAuthzControl(ctx); err != nil {
			return err
		}
		if precheck != nil {
			if err := precheck(ctx, tx); err != nil {
				return err
			}
		}
		cur, err := r.LockByID(ctx, id)
		if err != nil {
			return err
		}
		if cur.RowVersion != expectedVersion {
			return ErrVersionConflict
		}
		roles, err := r.Roles(ctx, id)
		if err != nil {
			return err
		}
		target := WithRoles{User: cur, Roles: roles}

		if disabling && cur.Status == StatusActive && target.HasRole(roleSuperAdmin) {
			if err := ensureAnotherSuperAdmin(ctx, r, id); err != nil {
				return err
			}
		}

		before, after := audit.Fields{}, audit.Fields{}
		version := cur.RowVersion
		if in.FullName != nil && name != cur.FullName {
			before["full_name"], after["full_name"] = cur.FullName, name
			u, err := r.UpdateFullName(ctx, id, name, &version)
			if err != nil {
				return err
			}
			cur, version = u, u.RowVersion
		}
		if in.Status != nil && *in.Status != cur.Status {
			before["status"], after["status"] = string(cur.Status), string(*in.Status)
			u, err := r.UpdateStatus(ctx, id, *in.Status, version)
			if err != nil {
				return err
			}
			cur = u
			if disabling {
				if err := r.RevokeAllAccess(ctx, id, reasonUserDisabled); err != nil {
					return err
				}
			}
		}
		if len(after) > 0 {
			if err := audit.Record(ctx, tx, audit.Event{
				Action: "user.updated", TargetType: audit.TargetUser, TargetID: &id, Before: before, After: after,
			}); err != nil {
				return err
			}
		}
		mfa, err := r.MFAEnabled(ctx, id)
		if err != nil {
			return err
		}
		out = WithRoles{User: cur, Roles: roles, MFAEnabled: mfa}
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- delete / restore

// Delete soft-deletes an account (self-service or admin) and revokes all
// of its access in one transaction. The last active super administrator
// cannot be deleted.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	return s.DeleteWithin(ctx, id, nil)
}

// Precheck runs inside a mutation transaction before any change, after
// authz_control is locked: authorization rechecks, re-authentication
// checks. Returning an error rolls the mutation back.
type Precheck func(ctx context.Context, tx pgx.Tx) error

// DeleteWithin is Delete with a precheck run in the same transaction.
func (s *Service) DeleteWithin(ctx context.Context, id uuid.UUID, precheck Precheck) error {
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		r := s.repo.WithTx(tx)
		if err := r.LockAuthzControl(ctx); err != nil {
			return err
		}
		if precheck != nil {
			if err := precheck(ctx, tx); err != nil {
				return err
			}
		}
		cur, err := r.LockByID(ctx, id)
		if err != nil {
			return err
		}
		roles, err := r.Roles(ctx, id)
		if err != nil {
			return err
		}
		if (WithRoles{User: cur, Roles: roles}).HasRole(roleSuperAdmin) && cur.Status == StatusActive {
			if err := ensureAnotherSuperAdmin(ctx, r, id); err != nil {
				return err
			}
		}
		if err := r.SoftDelete(ctx, id); err != nil {
			return err
		}
		if err := r.RevokeAllAccess(ctx, id, reasonUserDeleted); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "user.deleted", TargetType: audit.TargetUser, TargetID: &id,
			Before: audit.Fields{"email": cur.Email, "full_name": cur.FullName, "status": string(cur.Status), "roles": RoleNames(roles)},
		})
	})
}

// Restore undoes a soft delete. If the e-mail now belongs to another live
// account it returns ErrEmailTaken: ownership is never moved or merged.
// Sessions revoked at deletion stay revoked.
func (s *Service) Restore(ctx context.Context, id uuid.UUID) (User, error) {
	var out User
	err := database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		r := s.repo.WithTx(tx)
		if _, err := r.GetByIDIncludingDeleted(ctx, id); err != nil {
			return err
		}
		u, err := r.Restore(ctx, id)
		out = u
		return err
	})
	return out, err
}

func ensureAnotherSuperAdmin(ctx context.Context, r *Repository, id uuid.UUID) error {
	n, err := r.OtherActiveSuperAdmins(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLastSuperAdmin
	}
	return nil
}
