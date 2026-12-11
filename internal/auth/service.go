package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/mail"
	"backend/internal/platform/apperr"
	"backend/internal/platform/database"
	"backend/internal/store"
	"backend/internal/user"
)

// ErrInvalidCredentials is the only sign-in failure a client ever sees:
// unknown e-mail, wrong password and disabled accounts are
// indistinguishable, in body and (via VerifyDummy) in timing.
var ErrInvalidCredentials = errors.New("auth: invalid credentials")

// Service implements sign-up and sign-in on top of the user service,
// password hasher and session manager.
type Service struct {
	db         DB
	users      *user.Service
	hasher     *Hasher
	sessions   *Sessions
	tokens     *TokenService
	breach     BreachChecker  // nil = no screening
	throttle   SigninThrottle // nil = no per-account limit
	mailer     mail.Mailer
	mfa        SecondFactor
	mfaInvalid error
	log        *slog.Logger
}

// SigninThrottle limits sign-in attempts per account. It is keyed by the
// normalized e-mail and applied whether or not the account exists, so it
// reveals nothing. It returns nil or a *ThrottledError.
type SigninThrottle interface {
	AllowSignin(ctx context.Context, email string) error
}

// WithMailer sets where transactional e-mail goes and returns s.
func (s *Service) WithMailer(m mail.Mailer) *Service {
	s.mailer = m
	return s
}

// WithSigninThrottle installs a per-account sign-in limit and returns s.
func (s *Service) WithSigninThrottle(t SigninThrottle) *Service {
	s.throttle = t
	return s
}

// NewService wires the auth service. breach may be nil.
func NewService(db DB, users *user.Service, hasher *Hasher, sessions *Sessions, tokens *TokenService, breach BreachChecker, log *slog.Logger) *Service {
	return &Service{db: db, users: users, hasher: hasher, sessions: sessions, tokens: tokens, breach: breach, log: log,
		mailer: mail.Discard{Log: log}}
}

// Sessions exposes the session manager (refresh, logout).
func (s *Service) Sessions() *Sessions { return s.sessions }

// ---------------------------------------------------------------- signup

// SignupInput is the registration request.
type SignupInput struct {
	Email    string
	Password string
	FullName string
}

// Signup registers an account. It returns nil both for a new account and
// for an e-mail that is already registered, so the endpoint cannot be used
// to discover accounts; the work done (hashing) is the same either way.
// The verification / "you already have an account" e-mails arrive with the
// outbox in Stages 17-18.
func (s *Service) Signup(ctx context.Context, in SignupInput) error {
	var v apperr.Validator
	email, err := user.NormalizeEmail(in.Email)
	v.Merge(err)
	_, err = user.NormalizeFullName(in.FullName)
	v.Merge(err)
	v.Merge(ValidatePassword("/password", in.Password, email))
	if err := v.Err(); err != nil {
		return err
	}
	if err := s.screen(ctx, "/password", in.Password); err != nil {
		return err
	}

	hash, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		return err
	}
	_, err = s.users.CreateWithin(ctx, user.CreateInput{Email: email, FullName: in.FullName, PasswordHash: hash},
		func(ctx context.Context, tx pgx.Tx, u user.User) error {
			return s.issueVerification(ctx, store.New(tx), tx, u.ID, u.Email)
		})
	if errors.Is(err, user.ErrEmailTaken) {
		return s.notifyAccountExists(ctx, email)
	}
	return err
}

// screen runs breach screening and fails open: an unreachable checker is
// logged and the password accepted, so an outage never blocks sign-ups.
func (s *Service) screen(ctx context.Context, field, password string) error {
	err := CheckBreached(ctx, s.breach, field, password)
	if err == nil || apperr.IsValidation(err) {
		return err
	}
	s.log.Warn("password breach screening unavailable; accepting password", slog.String("error", err.Error()))
	return nil
}

// ---------------------------------------------------------------- signin

// SigninInput is the sign-in request.
type SigninInput struct {
	Email    string
	Password string
	Client   ClientInfo
}

// MFAChallenge is returned instead of tokens when a second factor is needed.
type MFAChallenge struct {
	Token     string
	ExpiresAt time.Time
}

// SigninResult holds exactly one of Tokens or Challenge.
type SigninResult struct {
	Tokens    *TokenPair
	Challenge *MFAChallenge
}

// Signin checks credentials and opens a session (or returns an MFA
// challenge). Every failure is ErrInvalidCredentials, except malformed
// client metadata, which is a validation error raised before any work.
func (s *Service) Signin(ctx context.Context, in SigninInput) (SigninResult, error) {
	if _, err := in.Client.normalize(); err != nil {
		return SigninResult{}, err
	}
	if !CheckPasswordLength(in.Password) {
		// Length limits are public; rejecting early reveals nothing and
		// stops megabyte "passwords" from reaching the hasher.
		return SigninResult{}, ErrInvalidCredentials
	}

	email, err := user.NormalizeEmail(in.Email)
	if err != nil {
		s.hasher.VerifyDummy(ctx, in.Password)
		return SigninResult{}, ErrInvalidCredentials
	}
	if s.throttle != nil {
		if err := s.throttle.AllowSignin(ctx, email); err != nil {
			return SigninResult{}, err
		}
	}
	q := store.New(s.db)
	u, err := q.GetUserByEmail(ctx, email)
	if database.IsNoRows(err) {
		s.hasher.VerifyDummy(ctx, in.Password)
		return SigninResult{}, ErrInvalidCredentials
	}
	if err != nil {
		return SigninResult{}, fmt.Errorf("auth: load user: %w", err)
	}

	match, rehash, err := s.hasher.Verify(ctx, in.Password, u.PasswordHash)
	if errors.Is(err, ErrMalformedHash) {
		s.log.Error("stored password hash is malformed", slog.String("user_id", u.ID.String()))
		return SigninResult{}, ErrInvalidCredentials
	}
	if err != nil {
		return SigninResult{}, err
	}
	// Status is checked after the hash so disabled accounts cost the same.
	if !match || u.Status != string(user.StatusActive) {
		return SigninResult{}, ErrInvalidCredentials
	}

	if rehash {
		s.upgradeHash(ctx, q, u.ID, u.PasswordHash, in.Password)
	}

	hasMFA, err := q.UserHasActiveMFA(ctx, u.ID)
	if err != nil {
		return SigninResult{}, fmt.Errorf("auth: mfa lookup: %w", err)
	}
	if hasMFA {
		tok, c, err := s.tokens.IssueMFAChallenge(u.ID, u.TokenVersion)
		if err != nil {
			return SigninResult{}, err
		}
		return SigninResult{Challenge: &MFAChallenge{Token: tok, ExpiresAt: c.ExpiresAt}}, nil
	}

	pair, err := s.sessions.Start(ctx, u.ID, in.Client)
	if errors.Is(err, ErrAccountUnavailable) {
		return SigninResult{}, ErrInvalidCredentials
	}
	if err != nil {
		return SigninResult{}, err
	}
	return SigninResult{Tokens: &pair}, nil
}

// upgradeHash stores a hash with the current parameters. Best effort: a
// failure is logged and sign-in continues; it will be retried next time.
func (s *Service) upgradeHash(ctx context.Context, q *store.Queries, id uuid.UUID, oldHash, password string) {
	newHash, err := s.hasher.Hash(ctx, password)
	if err == nil {
		_, err = q.RehashUserPassword(ctx, store.RehashUserPasswordParams{ID: id, NewHash: newHash, OldHash: oldHash})
	}
	if err != nil {
		s.log.Warn("password rehash failed", slog.String("user_id", id.String()), slog.String("error", err.Error()))
	}
}
