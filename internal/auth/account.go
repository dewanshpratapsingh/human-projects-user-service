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
	"backend/internal/rbac"
	"backend/internal/store"
)

// ErrReauthFailed means the current password given to confirm a sensitive
// action was wrong (403 AUTH_REAUTH_REQUIRED). It is deliberately not a
// 401: the session itself is still valid.
var ErrReauthFailed = errors.New("auth: current password is incorrect")

const reasonPasswordChanged = "password_changed"

// reauthenticate checks the caller's current password. Attempts draw from
// the same per-account budget as sign-in, so a stolen access token cannot
// be used to guess the password faster than sign-in allows. It returns
// the verified hash so the mutation can detect a concurrent change.
func (s *Service) reauthenticate(ctx context.Context, userID uuid.UUID, password string) (store.User, error) {
	u, err := store.New(s.db).GetUserByID(ctx, userID)
	if database.IsNoRows(err) {
		return store.User{}, ErrAccountUnavailable
	}
	if err != nil {
		return store.User{}, fmt.Errorf("auth: load user: %w", err)
	}
	if s.throttle != nil {
		if err := s.throttle.AllowSignin(ctx, u.Email); err != nil {
			return store.User{}, err
		}
	}
	if !CheckPasswordLength(password) {
		return store.User{}, ErrReauthFailed
	}
	match, _, err := s.hasher.Verify(ctx, password, u.PasswordHash)
	if errors.Is(err, ErrMalformedHash) {
		s.log.Error("stored password hash is malformed", slog.String("user_id", u.ID.String()))
		return store.User{}, ErrReauthFailed
	}
	if err != nil {
		return store.User{}, err
	}
	if !match {
		return store.User{}, ErrReauthFailed
	}
	return u, nil
}

// lockUnchanged re-reads the caller under a row lock and fails if the
// password changed since it was verified (a concurrent change or reset).
func lockUnchanged(ctx context.Context, q *store.Queries, verified store.User) error {
	cur, err := q.GetUserByIDForUpdate(ctx, verified.ID)
	if database.IsNoRows(err) {
		return ErrAccountUnavailable
	}
	if err != nil {
		return fmt.Errorf("auth: lock user: %w", err)
	}
	if cur.PasswordHash != verified.PasswordHash {
		return ErrReauthFailed
	}
	return nil
}

// ChangePasswordInput is the self-service password change.
type ChangePasswordInput struct {
	UserID          uuid.UUID
	CurrentPassword string
	NewPassword     string
}

// ChangePassword verifies the current password, applies the password
// policy and breach screening to the new one, and in one transaction
// stores it and signs the user out everywhere (token_version and
// authorization_version are bumped; every session and refresh token is
// revoked, including the caller's).
func (s *Service) ChangePassword(ctx context.Context, in ChangePasswordInput) error {
	var v apperr.Validator
	if in.CurrentPassword == "" {
		v.Add("/current_password", apperr.CodeRequired, "current_password is required")
	}
	if in.NewPassword == "" {
		v.Add("/new_password", apperr.CodeRequired, "new_password is required")
	}
	if err := v.Err(); err != nil {
		return err
	}

	u, err := s.reauthenticate(ctx, in.UserID, in.CurrentPassword)
	if err != nil {
		return err
	}
	if err := ValidatePassword("/new_password", in.NewPassword, u.Email); err != nil {
		return err
	}
	if in.NewPassword == in.CurrentPassword {
		return apperr.Invalid("/new_password", apperr.CodeInvalidValue, "new_password must differ from the current password")
	}
	if err := s.screen(ctx, "/new_password", in.NewPassword); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(ctx, in.NewPassword)
	if err != nil {
		return err
	}

	return database.WithTx(ctx, s.db, database.TxOptions{MaxRetries: 2}, func(ctx context.Context, tx pgx.Tx) error {
		if err := rbac.RecheckTx(ctx, tx, in.UserID, rbac.UsersWriteSelf); err != nil {
			return err
		}
		q := store.New(tx)
		if err := lockUnchanged(ctx, q, u); err != nil {
			return err
		}
		if err := q.UpdateUserPassword(ctx, store.UpdateUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return fmt.Errorf("auth: update password: %w", err)
		}
		n, err := q.RevokeAllSessions(ctx, store.RevokeAllSessionsParams{UserID: u.ID, Reason: reasonPasswordChanged})
		if err != nil {
			return fmt.Errorf("auth: revoke sessions: %w", err)
		}
		if _, err := q.RevokeUserRefreshTokens(ctx, u.ID); err != nil {
			return fmt.Errorf("auth: revoke refresh tokens: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "user.password.changed", TargetType: audit.TargetUser, TargetID: &u.ID,
			Metadata: audit.Fields{"sessions_revoked": n, "self_service": true},
		})
	})
}

// DeleteAccount verifies the current password and soft-deletes the
// caller's account, revoking all access (user.Service.Delete rules apply,
// including the last-super-admin guard).
func (s *Service) DeleteAccount(ctx context.Context, userID uuid.UUID, currentPassword string) error {
	if currentPassword == "" {
		return apperr.Invalid("/current_password", apperr.CodeRequired, "current_password is required")
	}
	u, err := s.reauthenticate(ctx, userID, currentPassword)
	if err != nil {
		return err
	}
	return s.users.DeleteWithin(ctx, userID, func(ctx context.Context, tx pgx.Tx) error {
		if err := rbac.RecheckTx(ctx, tx, userID, rbac.UsersDeleteSelf); err != nil {
			return err
		}
		return lockUnchanged(ctx, store.New(tx), u)
	})
}
