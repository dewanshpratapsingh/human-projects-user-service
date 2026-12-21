package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/audit"
	"backend/internal/platform/apperr"
	"backend/internal/platform/database"
	"backend/internal/store"
	"backend/internal/user"
)

// ErrAlreadyBootstrapped means a super administrator already exists
// (active or disabled); further ones are granted through the API.
var ErrAlreadyBootstrapped = errors.New("auth: a super administrator already exists")

// Bootstrapper creates the first super administrator (cmd/admin
// bootstrap-admin). It is the only way to grant super_admin outside the
// delegation rules, so it refuses once any super_admin exists.
type Bootstrapper struct {
	DB     DB
	Hasher *Hasher
	Breach BreachChecker // optional
	Log    *slog.Logger  // optional; screening outages are logged
}

// BootstrapInput is the first administrator's account.
type BootstrapInput struct {
	Email    string
	FullName string
	Password string
}

// Run validates the input, then in one transaction serialized on
// authz_control: checks that no super administrator exists, creates the
// account (e-mail verified: the operator vouches for it) with the user and
// super_admin roles, and records an audit row. The new administrator must
// enroll MFA before privileged changes (they require it).
func (b Bootstrapper) Run(ctx context.Context, in BootstrapInput) (uuid.UUID, error) {
	var v apperr.Validator
	email, err := user.NormalizeEmail(in.Email)
	v.Merge(err)
	name, err := user.NormalizeFullName(in.FullName)
	v.Merge(err)
	v.Merge(ValidatePassword("/password", in.Password, email))
	if err := v.Err(); err != nil {
		return uuid.Nil, err
	}
	if b.Breach != nil {
		if err := CheckBreached(ctx, b.Breach, "/password", in.Password); err != nil {
			if apperr.IsValidation(err) {
				return uuid.Nil, err
			}
			if b.Log != nil {
				b.Log.Warn("breach screening unavailable; accepting password", slog.String("error", err.Error()))
			}
		}
	}
	hash, err := b.Hasher.Hash(ctx, in.Password)
	if err != nil {
		return uuid.Nil, err
	}

	id := uuid.Must(uuid.NewV7())
	err = database.WithTx(ctx, b.DB, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		if _, err := q.LockAuthzControl(ctx); err != nil {
			return fmt.Errorf("auth: lock authz_control: %w", err)
		}
		n, err := q.CountSuperAdminHolders(ctx)
		if err != nil {
			return fmt.Errorf("auth: count super admins: %w", err)
		}
		if n > 0 {
			return ErrAlreadyBootstrapped
		}
		if _, err := q.CreateUser(ctx, store.CreateUserParams{ID: id, Email: email, PasswordHash: hash, FullName: name}); err != nil {
			if database.ConstraintError(err, database.CodeUniqueViolation, "") {
				return apperr.Invalid("/email", apperr.CodeInvalidValue, "an account with this e-mail already exists")
			}
			return fmt.Errorf("auth: create user: %w", err)
		}
		for _, role := range []string{"user", "super_admin"} {
			r, err := q.GetRoleByName(ctx, role)
			if err != nil {
				return fmt.Errorf("auth: role %s: %w", role, err)
			}
			if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: id, RoleID: r.ID}); err != nil {
				return fmt.Errorf("auth: assign %s: %w", role, err)
			}
		}
		if _, err := q.MarkEmailVerified(ctx, id); err != nil {
			return fmt.Errorf("auth: verify e-mail: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{Action: "user.bootstrapped", TargetType: audit.TargetUser, TargetID: &id,
			After:    audit.Fields{"email": email, "full_name": name, "status": "active", "roles": []string{"super_admin", "user"}},
			Metadata: audit.Fields{"reason": "bootstrap-admin"}})
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}
