package mfa

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/audit"
	"backend/internal/platform/database"
	"backend/internal/store"
)

// Errors. The HTTP layer maps them:
//
//	ErrAlreadyEnabled  -> 409 MFA_ALREADY_ENABLED
//	ErrNotEnabled      -> 409 MFA_NOT_ENABLED
//	ErrInvalidCode     -> 400 AUTH_MFA_INVALID_CODE (401 at sign-in)
//	ErrRequiredForRole -> 409 RBAC_MFA_REQUIRED_FOR_ROLE
var (
	ErrAlreadyEnabled  = errors.New("mfa: already enabled")
	ErrNotEnabled      = errors.New("mfa: not enabled")
	ErrInvalidCode     = errors.New("mfa: invalid code")
	ErrRequiredForRole = errors.New("mfa: required while holding a privileged role")
)

const (
	factorTOTP          = "totp"
	reasonMFAEnabled    = "mfa_enabled"
	errAccountUnusable  = "mfa: account not found"
	maxSecretPlainBytes = 64
)

// DB is what the service needs from the database handle.
type DB interface {
	database.Beginner
	store.DBTX
}

// Throttle limits code attempts per account (the sign-in budget), so codes
// cannot be guessed faster than passwords. It returns nil or the throttle
// error to pass back to the HTTP layer.
type Throttle interface {
	AllowSignin(ctx context.Context, email string) error
}

// Service manages TOTP factors and recovery codes.
type Service struct {
	db       DB
	keys     *Keyring
	issuer   string
	now      func() time.Time
	throttle Throttle // nil = unthrottled
}

// NewService returns the MFA service. now may be nil (time.Now).
func NewService(db DB, keys *Keyring, issuer string, now func() time.Time, throttle Throttle) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, keys: keys, issuer: issuer, now: now, throttle: throttle}
}

// Enrollment is a pending factor; Secret and URI are shown once.
type Enrollment struct {
	FactorID uuid.UUID
	Secret   string
	URI      string
}

// Begin creates a pending TOTP factor, replacing any earlier pending one.
func (s *Service) Begin(ctx context.Context, userID uuid.UUID) (Enrollment, error) {
	var out Enrollment
	err := database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		u, err := q.GetUserByIDForUpdate(ctx, userID)
		if err != nil {
			return fmt.Errorf("mfa: load user: %w", err)
		}
		live, err := q.GetLiveMFAFactorForUpdate(ctx, store.GetLiveMFAFactorForUpdateParams{UserID: userID, FactorType: factorTOTP})
		switch {
		case err == nil && live.VerifiedAt != nil:
			return ErrAlreadyEnabled
		case err == nil:
			if _, err := q.RevokeMFAFactor(ctx, live.ID); err != nil {
				return fmt.Errorf("mfa: replace pending: %w", err)
			}
		case !database.IsNoRows(err):
			return fmt.Errorf("mfa: live factor: %w", err)
		}
		secret, err := NewSecret()
		if err != nil {
			return err
		}
		id := uuid.Must(uuid.NewV7())
		sealed, ver, err := s.keys.Seal([]byte(secret), aad(userID, id))
		if err != nil {
			return fmt.Errorf("mfa: seal: %w", err)
		}
		if _, err := q.CreateMFAFactor(ctx, store.CreateMFAFactorParams{
			ID: id, UserID: userID, FactorType: factorTOTP, EncryptedSecret: sealed, EncryptionKeyVersion: int32(ver),
		}); err != nil {
			return fmt.Errorf("mfa: create factor: %w", err)
		}
		out = Enrollment{FactorID: id, Secret: secret, URI: URI(s.issuer, u.Email, secret)}
		return audit.Record(ctx, tx, audit.Event{Action: "user.mfa.enrollment_started", TargetType: audit.TargetUser, TargetID: &userID})
	})
	return out, err
}

// Activate confirms the pending factor with a code, issues recovery codes
// and signs out every session except keepSession: afterwards every live
// session of the account has proven the second factor.
func (s *Service) Activate(ctx context.Context, userID, keepSession uuid.UUID, code string) ([]string, error) {
	if err := s.throttleUser(ctx, userID); err != nil {
		return nil, err
	}
	var codes []string
	err := database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		f, err := q.GetLiveMFAFactorForUpdate(ctx, store.GetLiveMFAFactorForUpdateParams{UserID: userID, FactorType: factorTOTP})
		if database.IsNoRows(err) {
			return ErrNotEnabled
		}
		if err != nil {
			return fmt.Errorf("mfa: pending factor: %w", err)
		}
		if f.VerifiedAt != nil {
			return ErrAlreadyEnabled
		}
		step, err := s.check(f, code)
		if err != nil {
			return err
		}
		if n, err := q.ActivateMFAFactor(ctx, store.ActivateMFAFactorParams{ID: f.ID, Step: step}); err != nil || n != 1 {
			return fmt.Errorf("mfa: activate: rows=%d %w", n, err)
		}
		if codes, err = s.replaceCodes(ctx, q, f.ID); err != nil {
			return err
		}
		n, err := q.RevokeOtherSessions(ctx, store.RevokeOtherSessionsParams{UserID: userID, KeepSessionID: keepSession, Reason: reasonMFAEnabled})
		if err != nil {
			return fmt.Errorf("mfa: revoke sessions: %w", err)
		}
		if _, err := q.RevokeOtherSessionsRefreshTokens(ctx, store.RevokeOtherSessionsRefreshTokensParams{UserID: userID, KeepSessionID: keepSession}); err != nil {
			return fmt.Errorf("mfa: revoke tokens: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{Action: "user.mfa.enabled", TargetType: audit.TargetUser, TargetID: &userID,
			Metadata: audit.Fields{"sessions_revoked": n}})
	})
	return codes, err
}

// RotateRecoveryCodes replaces every recovery code after a valid TOTP code.
func (s *Service) RotateRecoveryCodes(ctx context.Context, userID uuid.UUID, code string) ([]string, error) {
	if err := s.throttleUser(ctx, userID); err != nil {
		return nil, err
	}
	var codes []string
	err := database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		f, err := s.useTOTP(ctx, q, userID, code)
		if err != nil {
			return err
		}
		if err := q.DeleteRecoveryCodes(ctx, f.ID); err != nil {
			return fmt.Errorf("mfa: delete codes: %w", err)
		}
		if codes, err = s.replaceCodes(ctx, q, f.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Action: "user.mfa.recovery_codes.rotated", TargetType: audit.TargetUser, TargetID: &userID})
	})
	return codes, err
}

// Disable removes the factor after a valid code. The caller re-verifies the
// password first. Holders of privileged roles cannot disable MFA; the check
// runs under authz_control, the lock role assignment also takes.
func (s *Service) Disable(ctx context.Context, userID uuid.UUID, code string) error {
	if err := s.throttleUser(ctx, userID); err != nil {
		return err
	}
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		if _, err := q.LockAuthzControl(ctx); err != nil {
			return fmt.Errorf("mfa: lock authz_control: %w", err)
		}
		f, err := s.useTOTP(ctx, q, userID, code)
		if err != nil {
			return err
		}
		privileged, err := q.UserHoldsPrivilegedRole(ctx, userID)
		if err != nil {
			return fmt.Errorf("mfa: privileged roles: %w", err)
		}
		if privileged {
			return ErrRequiredForRole
		}
		if _, err := q.RevokeMFAFactor(ctx, f.ID); err != nil {
			return fmt.Errorf("mfa: revoke factor: %w", err)
		}
		if err := q.DeleteRecoveryCodes(ctx, f.ID); err != nil {
			return fmt.Errorf("mfa: delete codes: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{Action: "user.mfa.disabled", TargetType: audit.TargetUser, TargetID: &userID})
	})
}

// VerifyLogin checks the second factor at sign-in: a TOTP code (each
// time-step accepted once) or an unused recovery code (consumed).
func (s *Service) VerifyLogin(ctx context.Context, userID uuid.UUID, code, recoveryCode string) error {
	if err := s.throttleUser(ctx, userID); err != nil {
		return err
	}
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		if code != "" {
			_, err := s.useTOTP(ctx, q, userID, code)
			if errors.Is(err, ErrNotEnabled) {
				return ErrInvalidCode
			}
			return err
		}
		f, err := q.GetActiveMFAFactorForUpdate(ctx, userID)
		if database.IsNoRows(err) {
			return ErrInvalidCode
		}
		if err != nil {
			return fmt.Errorf("mfa: factor: %w", err)
		}
		n, err := q.UseRecoveryCode(ctx, store.UseRecoveryCodeParams{FactorID: f.ID, CodeHash: HashRecoveryCode(recoveryCode)})
		if err != nil {
			return fmt.Errorf("mfa: recovery code: %w", err)
		}
		if n == 0 {
			return ErrInvalidCode
		}
		left, err := q.CountUnusedRecoveryCodes(ctx, f.ID)
		if err != nil {
			return fmt.Errorf("mfa: count codes: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{Action: "user.mfa.recovery_code_used", Actor: &userID,
			TargetType: audit.TargetUser, TargetID: &userID, Metadata: audit.Fields{"remaining": left}})
	})
}

// ---------------------------------------------------------------- helpers

// useTOTP locks the active factor, checks code and records its time-step,
// so the same code is never accepted twice.
func (s *Service) useTOTP(ctx context.Context, q *store.Queries, userID uuid.UUID, code string) (store.UserMFAFactor, error) {
	f, err := q.GetActiveMFAFactorForUpdate(ctx, userID)
	if database.IsNoRows(err) {
		return store.UserMFAFactor{}, ErrNotEnabled
	}
	if err != nil {
		return store.UserMFAFactor{}, fmt.Errorf("mfa: factor: %w", err)
	}
	step, err := s.check(f, code)
	if err != nil {
		return store.UserMFAFactor{}, err
	}
	n, err := q.AcceptTOTPStep(ctx, store.AcceptTOTPStepParams{ID: f.ID, Step: step})
	if err != nil {
		return store.UserMFAFactor{}, fmt.Errorf("mfa: accept step: %w", err)
	}
	if n == 0 {
		return store.UserMFAFactor{}, ErrInvalidCode // replayed or older step
	}
	return f, nil
}

// check decrypts the factor's secret and verifies code against it.
func (s *Service) check(f store.UserMFAFactor, code string) (int64, error) {
	secret, err := s.keys.Open(f.EncryptedSecret, int(f.EncryptionKeyVersion), aad(f.UserID, f.ID))
	if err != nil || len(secret) > maxSecretPlainBytes {
		return 0, fmt.Errorf("mfa: factor %s: %w", f.ID, ErrDecrypt)
	}
	step, ok := Verify(string(secret), code, s.now())
	if !ok {
		return 0, ErrInvalidCode
	}
	if f.LastUsedStep != nil && step <= *f.LastUsedStep {
		return 0, ErrInvalidCode
	}
	return step, nil
}

func (s *Service) replaceCodes(ctx context.Context, q *store.Queries, factorID uuid.UUID) ([]string, error) {
	codes, err := NewRecoveryCodes()
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, len(codes))
	hashes := make([]string, len(codes))
	for i, c := range codes {
		ids[i] = uuid.Must(uuid.NewV7())
		hashes[i] = HashRecoveryCode(c)
	}
	if err := q.InsertRecoveryCodes(ctx, store.InsertRecoveryCodesParams{Ids: ids, FactorID: factorID, CodeHashes: hashes}); err != nil {
		return nil, fmt.Errorf("mfa: store codes: %w", err)
	}
	return codes, nil
}

func (s *Service) throttleUser(ctx context.Context, userID uuid.UUID) error {
	if s.throttle == nil {
		return nil
	}
	u, err := store.New(s.db).GetUserByID(ctx, userID)
	if database.IsNoRows(err) {
		return errors.New(errAccountUnusable)
	}
	if err != nil {
		return fmt.Errorf("mfa: load user: %w", err)
	}
	return s.throttle.AllowSignin(ctx, u.Email)
}

// aad binds a sealed secret to its user and factor.
func aad(userID, factorID uuid.UUID) []byte {
	return append(append([]byte("totp:"), userID[:]...), factorID[:]...)
}
