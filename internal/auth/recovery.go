package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/audit"
	"backend/internal/mail"
	"backend/internal/platform/apperr"
	"backend/internal/platform/database"
	"backend/internal/store"
	"backend/internal/user"
)

// ErrOneTimeTokenInvalid covers unknown, used and expired e-mail tokens
// alike (400 AUTH_ONE_TIME_TOKEN_INVALID).
var ErrOneTimeTokenInvalid = errors.New("auth: one-time token invalid, used or expired")

const (
	verificationTTL      = 24 * time.Hour
	resetTTL             = 30 * time.Minute
	reasonPasswordReset  = "password_reset"
	minOneTimeTokenChars = 32
	maxOneTimeTokenChars = 256
)

// newOneTimeToken returns a random URL-safe token (256 bits) and its
// stored form, the hex SHA-256. Only the hash reaches the database.
func newOneTimeToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("auth: token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, hashOneTimeToken(raw), nil
}

func hashOneTimeToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func checkTokenShape(field, raw string) error {
	if n := len(raw); n < minOneTimeTokenChars || n > maxOneTimeTokenChars {
		return apperr.Invalid(field, apperr.CodeInvalidFormat, "token must be 32 to 256 characters")
	}
	return nil
}

// ---------------------------------------------------------------- verification

// issueVerification replaces any unused verification token and mails a
// new one, in the caller's transaction.
func (s *Service) issueVerification(ctx context.Context, q *store.Queries, tx store.DBTX, userID uuid.UUID, email string) error {
	raw, hash, err := newOneTimeToken()
	if err != nil {
		return err
	}
	if err := q.DeleteUnusedEmailVerificationTokens(ctx, userID); err != nil {
		return fmt.Errorf("auth: clear verification tokens: %w", err)
	}
	if err := q.CreateEmailVerificationToken(ctx, store.CreateEmailVerificationTokenParams{
		ID: uuid.Must(uuid.NewV7()), UserID: userID, TokenHash: hash, ExpiresAt: time.Now().Add(verificationTTL),
	}); err != nil {
		return fmt.Errorf("auth: verification token: %w", err)
	}
	return s.mailer.Send(ctx, tx, mail.Message{Kind: mail.KindVerifyEmail, To: email, Token: raw})
}

// notifyAccountExists tells the owner of an already registered address that
// someone tried to sign up with it. The signup response is the same either
// way, so the endpoint reveals nothing.
func (s *Service) notifyAccountExists(ctx context.Context, email string) error {
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		return s.mailer.Send(ctx, tx, mail.Message{Kind: mail.KindAccountExists, To: email})
	})
}

// ResendVerification mails a new verification link to an unverified,
// active account. Unknown, verified or disabled addresses, and repeats
// within a minute, are silently ignored.
func (s *Service) ResendVerification(ctx context.Context, rawEmail string) error {
	email, err := user.NormalizeEmail(rawEmail)
	if err != nil {
		return err
	}
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		u, err := q.GetUserByEmail(ctx, email)
		if database.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("auth: load user: %w", err)
		}
		if u.EmailVerifiedAt != nil || u.Status != string(user.StatusActive) {
			return nil
		}
		if _, err := q.GetUserByIDForUpdate(ctx, u.ID); err != nil { // serialize concurrent resends
			return fmt.Errorf("auth: lock user: %w", err)
		}
		recent, err := q.HasRecentEmailVerificationToken(ctx, u.ID)
		if err != nil {
			return fmt.Errorf("auth: cooldown: %w", err)
		}
		if recent {
			return nil
		}
		return s.issueVerification(ctx, q, tx, u.ID, u.Email)
	})
}

// VerifyEmail consumes a verification token and marks the address verified.
func (s *Service) VerifyEmail(ctx context.Context, raw string) error {
	if err := checkTokenShape("/token", raw); err != nil {
		return err
	}
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		t, err := q.GetEmailVerificationTokenForUpdate(ctx, hashOneTimeToken(raw))
		if database.IsNoRows(err) {
			return ErrOneTimeTokenInvalid
		}
		if err != nil {
			return fmt.Errorf("auth: verification token: %w", err)
		}
		if n, err := q.UseEmailVerificationToken(ctx, t.ID); err != nil || n == 0 {
			if err != nil {
				return fmt.Errorf("auth: use verification token: %w", err)
			}
			return ErrOneTimeTokenInvalid
		}
		n, err := q.MarkEmailVerified(ctx, t.UserID)
		if err != nil {
			return fmt.Errorf("auth: mark verified: %w", err)
		}
		if n == 0 {
			return ErrOneTimeTokenInvalid // account deleted, or already verified
		}
		return audit.Record(ctx, tx, audit.Event{Action: "user.email.verified", Actor: &t.UserID,
			TargetType: audit.TargetUser, TargetID: &t.UserID, After: audit.Fields{"email_verified": true}})
	})
}

// ---------------------------------------------------------------- password reset

// ForgotPassword mails a reset link to an active account. Unknown or
// disabled addresses, and repeats within a minute, are silently ignored.
func (s *Service) ForgotPassword(ctx context.Context, rawEmail string) error {
	email, err := user.NormalizeEmail(rawEmail)
	if err != nil {
		return err
	}
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		u, err := q.GetUserByEmail(ctx, email)
		if database.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("auth: load user: %w", err)
		}
		if u.Status != string(user.StatusActive) {
			return nil
		}
		if _, err := q.GetUserByIDForUpdate(ctx, u.ID); err != nil {
			return fmt.Errorf("auth: lock user: %w", err)
		}
		recent, err := q.HasRecentPasswordResetToken(ctx, u.ID)
		if err != nil {
			return fmt.Errorf("auth: cooldown: %w", err)
		}
		if recent {
			return nil
		}
		raw, hash, err := newOneTimeToken()
		if err != nil {
			return err
		}
		if err := q.DeleteUnusedPasswordResetTokens(ctx, u.ID); err != nil {
			return fmt.Errorf("auth: clear reset tokens: %w", err)
		}
		if err := q.CreatePasswordResetToken(ctx, store.CreatePasswordResetTokenParams{
			ID: uuid.Must(uuid.NewV7()), UserID: u.ID, TokenHash: hash, ExpiresAt: time.Now().Add(resetTTL),
		}); err != nil {
			return fmt.Errorf("auth: reset token: %w", err)
		}
		return s.mailer.Send(ctx, tx, mail.Message{Kind: mail.KindPasswordReset, To: u.Email, Token: raw})
	})
}

// ResetPassword sets a new password with a reset token. The new password
// is checked before the token is consumed, so a rejected password does
// not waste the link. Success signs the account out everywhere and, since
// the link arrived by e-mail, marks the address verified.
func (s *Service) ResetPassword(ctx context.Context, raw, newPassword string) error {
	var v apperr.Validator
	v.Merge(checkTokenShape("/token", raw))
	if newPassword == "" {
		v.Add("/new_password", apperr.CodeRequired, "new_password is required")
	}
	if err := v.Err(); err != nil {
		return err
	}
	q := store.New(s.db)
	t, err := q.GetPasswordResetTokenByHash(ctx, hashOneTimeToken(raw))
	if database.IsNoRows(err) {
		return ErrOneTimeTokenInvalid
	}
	if err != nil {
		return fmt.Errorf("auth: reset token: %w", err)
	}
	if t.UsedAt != nil || !t.ExpiresAt.After(time.Now()) {
		return ErrOneTimeTokenInvalid
	}
	u, err := q.GetUserByID(ctx, t.UserID)
	if database.IsNoRows(err) {
		return ErrOneTimeTokenInvalid
	}
	if err != nil {
		return fmt.Errorf("auth: load user: %w", err)
	}
	if err := ValidatePassword("/new_password", newPassword, u.Email); err != nil {
		return err
	}
	if err := s.screen(ctx, "/new_password", newPassword); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}

	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		if _, err := q.GetPasswordResetTokenForUpdate(ctx, t.TokenHash); err != nil {
			return ErrOneTimeTokenInvalid
		}
		if n, err := q.UsePasswordResetToken(ctx, t.ID); err != nil || n == 0 {
			if err != nil {
				return fmt.Errorf("auth: use reset token: %w", err)
			}
			return ErrOneTimeTokenInvalid // used or expired meanwhile
		}
		cur, err := q.GetUserByIDForUpdate(ctx, t.UserID)
		if database.IsNoRows(err) || (err == nil && cur.Status != string(user.StatusActive)) {
			return ErrOneTimeTokenInvalid
		}
		if err != nil {
			return fmt.Errorf("auth: lock user: %w", err)
		}
		if err := q.UpdateUserPassword(ctx, store.UpdateUserPasswordParams{ID: cur.ID, PasswordHash: hash}); err != nil {
			return fmt.Errorf("auth: update password: %w", err)
		}
		n, err := q.RevokeAllSessions(ctx, store.RevokeAllSessionsParams{UserID: cur.ID, Reason: reasonPasswordReset})
		if err != nil {
			return fmt.Errorf("auth: revoke sessions: %w", err)
		}
		if _, err := q.RevokeUserRefreshTokens(ctx, cur.ID); err != nil {
			return fmt.Errorf("auth: revoke tokens: %w", err)
		}
		if err := q.DeleteUnusedPasswordResetTokens(ctx, cur.ID); err != nil {
			return fmt.Errorf("auth: clear reset tokens: %w", err)
		}
		if _, err := q.MarkEmailVerified(ctx, cur.ID); err != nil {
			return fmt.Errorf("auth: mark verified: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{Action: "user.password.reset", Actor: &cur.ID,
			TargetType: audit.TargetUser, TargetID: &cur.ID, Metadata: audit.Fields{"sessions_revoked": n}})
	})
}

// CheckPassword re-verifies the caller's current password for a sensitive
// action (throttled like sign-in). Wrong password: ErrReauthFailed.
func (s *Service) CheckPassword(ctx context.Context, userID uuid.UUID, password string) error {
	if password == "" {
		return apperr.Invalid("/current_password", apperr.CodeRequired, "current_password is required")
	}
	_, err := s.reauthenticate(ctx, userID, password)
	return err
}

// ---------------------------------------------------------------- MFA sign-in

// SecondFactor verifies a factor at sign-in (implemented by mfa.Service).
type SecondFactor interface {
	VerifyLogin(ctx context.Context, userID uuid.UUID, code, recoveryCode string) error
}

// ErrMFAInvalidCode is returned for a wrong, replayed or used code
// (401 AUTH_MFA_INVALID_CODE).
var ErrMFAInvalidCode = errors.New("auth: invalid second factor")

// WithSecondFactor installs the MFA verifier and returns s.
func (s *Service) WithSecondFactor(f SecondFactor, invalid error) *Service {
	s.mfa, s.mfaInvalid = f, invalid
	return s
}

// CompleteMFAInput finishes a sign-in that returned an MFA challenge.
type CompleteMFAInput struct {
	ChallengeToken string
	Code           string
	RecoveryCode   string
	Client         ClientInfo
}

// CompleteMFA checks the challenge token (still matching the account's
// token_version), then the code, and opens the session.
func (s *Service) CompleteMFA(ctx context.Context, in CompleteMFAInput) (TokenPair, error) {
	var v apperr.Validator
	if (in.Code == "") == (in.RecoveryCode == "") {
		v.Add("/", apperr.CodeRequired, "exactly one of code or recovery_code is required")
	}
	if in.ChallengeToken == "" {
		v.Add("/mfa_token", apperr.CodeRequired, "mfa_token is required")
	}
	if err := v.Err(); err != nil {
		return TokenPair{}, err
	}
	client, err := in.Client.normalize()
	if err != nil {
		return TokenPair{}, err
	}
	claims, err := s.tokens.VerifyMFAChallenge(in.ChallengeToken)
	if err != nil {
		return TokenPair{}, err
	}
	u, err := store.New(s.db).GetUserByID(ctx, claims.UserID)
	if database.IsNoRows(err) || (err == nil && (u.TokenVersion != claims.TokenVersion || u.Status != string(user.StatusActive))) {
		return TokenPair{}, ErrTokenInvalid
	}
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: load user: %w", err)
	}
	if s.mfa == nil {
		return TokenPair{}, errors.New("auth: MFA verifier not configured")
	}
	if err := s.mfa.VerifyLogin(ctx, u.ID, in.Code, in.RecoveryCode); err != nil {
		if s.mfaInvalid != nil && errors.Is(err, s.mfaInvalid) {
			return TokenPair{}, ErrMFAInvalidCode
		}
		return TokenPair{}, err
	}
	pair, err := s.sessions.Start(ctx, u.ID, client)
	if errors.Is(err, ErrAccountUnavailable) {
		return TokenPair{}, ErrTokenInvalid
	}
	return pair, err
}
