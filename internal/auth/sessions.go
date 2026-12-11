package auth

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

// DB is what the auth services need from the database handle.
type DB interface {
	database.Beginner
	store.DBTX
}

// Sessions manages auth sessions and the refresh-token chain of each.
//
// A session is created at sign-in and lives at most JWT_REFRESH_TTL
// (absolute timeout: refresh tokens never outlive their session). Every
// refresh rotates the refresh token; presenting an already-rotated token is
// treated as theft: the whole family and the session are revoked and a
// security event is audited.
type Sessions struct {
	db     DB
	tokens *TokenService
}

// NewSessions returns a Sessions service.
func NewSessions(db DB, tokens *TokenService) *Sessions {
	return &Sessions{db: db, tokens: tokens}
}

func (s *Sessions) now() time.Time { return s.tokens.now().UTC() }

// TokenPair is what sign-in and refresh return to the client.
type TokenPair struct {
	SessionID        uuid.UUID
	AccessToken      string
	AccessExpiresAt  time.Time
	RefreshToken     string
	RefreshExpiresAt time.Time
}

// Session revocation reasons recorded on auth_sessions.
const (
	reasonLogout        = "logout"
	reasonLogoutAll     = "logout_all"
	reasonRevokedByUser = "revoked_by_user"
	reasonRefreshReuse  = "refresh_token_reuse"
)

// ---------------------------------------------------------------- start

// Start opens a session for an already-authenticated user (password and,
// if required, MFA checked by the caller) and returns its first tokens.
func (s *Sessions) Start(ctx context.Context, userID uuid.UUID, client ClientInfo) (TokenPair, error) {
	client, err := client.normalize()
	if err != nil {
		return TokenPair{}, err
	}
	sessionID, err := uuid.NewV7()
	if err != nil {
		return TokenPair{}, err
	}

	var pair TokenPair
	err = database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		u, err := q.GetUserByIDForUpdate(ctx, userID)
		if database.IsNoRows(err) {
			return ErrAccountUnavailable
		}
		if err != nil {
			return fmt.Errorf("auth: load user: %w", err)
		}
		if u.Status != "active" {
			return ErrAccountUnavailable
		}

		sess, err := q.CreateSession(ctx, store.CreateSessionParams{
			ID:         sessionID,
			UserID:     userID,
			ClientType: string(client.Type),
			DeviceName: optString(client.DeviceName),
			UserAgent:  optString(client.UserAgent),
			IPAddress:  optAddr(client.IP),
			ExpiresAt:  s.now().Add(s.tokens.cfg.RefreshTTL),
		})
		if err != nil {
			return fmt.Errorf("auth: create session: %w", err)
		}
		pair, _, err = s.issuePair(ctx, q, u, sess, sessionID)
		if err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "session.created", Actor: &userID, TargetType: audit.TargetSession, TargetID: &sess.ID,
			After: audit.Fields{"client_type": string(client.Type), "device_name": client.DeviceName},
		})
	})
	if err != nil {
		return TokenPair{}, err
	}
	return pair, nil
}

// issuePair signs a refresh token (stored) and an access token for sess.
// The refresh family is the session: one chain per session.
func (s *Sessions) issuePair(ctx context.Context, q *store.Queries, u store.User, sess store.AuthSession, family uuid.UUID) (TokenPair, uuid.UUID, error) {
	rt, rc, err := s.tokens.IssueRefresh(u.ID, sess.ID, family, u.TokenVersion, sess.ExpiresAt)
	if err != nil {
		return TokenPair{}, uuid.Nil, err
	}
	rowID, err := uuid.NewV7()
	if err != nil {
		return TokenPair{}, uuid.Nil, err
	}
	if _, err := q.CreateRefreshToken(ctx, store.CreateRefreshTokenParams{
		ID: rowID, JTI: rc.JTI, UserID: u.ID, SessionID: sess.ID, FamilyID: family, ExpiresAt: rc.ExpiresAt,
	}); err != nil {
		return TokenPair{}, uuid.Nil, fmt.Errorf("auth: store refresh token: %w", err)
	}
	at, ac, err := s.tokens.IssueAccess(u.ID, sess.ID, u.TokenVersion, u.AuthorizationVersion)
	if err != nil {
		return TokenPair{}, uuid.Nil, err
	}
	return TokenPair{
		SessionID: sess.ID, AccessToken: at, AccessExpiresAt: ac.ExpiresAt,
		RefreshToken: rt, RefreshExpiresAt: rc.ExpiresAt,
	}, rowID, nil
}

// ---------------------------------------------------------------- refresh

// Refresh rotates a refresh token. Everything happens in one transaction
// with the presented token's row locked, and the new tokens are returned
// only after it commits:
//
//  1. verify the JWT (signature, claims, expiry)
//  2. lock the session, then the token row by jti; check the row belongs
//     to the claimed user, session and family and has not expired
//  3. already rotated -> reuse: revoke family and session, audit, commit,
//     return ErrRefreshReused
//  4. revoked without rotation (logout etc.) -> ErrSessionRevoked
//  5. session revoked or expired -> ErrSessionRevoked
//  6. user active, not deleted, token_version unchanged
//  7. store the new token, mark the old one replaced, touch the session
//
// Clients must serialize refresh calls and must not retry an ambiguous
// refresh automatically: the second use of a token is indistinguishable
// from theft and revokes the session.
func (s *Sessions) Refresh(ctx context.Context, refreshToken string, client ClientInfo) (TokenPair, error) {
	claims, err := s.tokens.VerifyRefresh(refreshToken)
	if errors.Is(err, ErrTokenExpired) {
		return TokenPair{}, ErrTokenExpired
	}
	if err != nil {
		return TokenPair{}, ErrRefreshInvalid
	}
	client.UserAgent = sanitizeUserAgent(client.UserAgent)

	var (
		pair   TokenPair
		reused bool
	)
	err = database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		// Lock order everywhere: session, then its refresh tokens (Logout
		// and RevokeSession update them in the same order), so concurrent
		// refresh and logout cannot deadlock. The session id comes from the
		// verified token and is cross-checked against the row below.
		sess, err := q.GetSessionForUpdate(ctx, claims.SessionID)
		if database.IsNoRows(err) {
			return ErrSessionRevoked
		}
		if err != nil {
			return fmt.Errorf("auth: load session: %w", err)
		}
		row, err := q.GetRefreshTokenByJTIForUpdate(ctx, claims.JTI)
		if database.IsNoRows(err) {
			return ErrRefreshInvalid
		}
		if err != nil {
			return fmt.Errorf("auth: load refresh token: %w", err)
		}
		if row.UserID != claims.UserID || row.SessionID != claims.SessionID || row.FamilyID != claims.FamilyID ||
			sess.UserID != claims.UserID {
			return ErrRefreshInvalid
		}
		if !row.ExpiresAt.After(s.now()) {
			return ErrTokenExpired
		}

		if row.RevokedAt != nil {
			if row.ReplacedBy == nil {
				return ErrSessionRevoked
			}
			reused = true
			return s.revokeOnReuse(ctx, tx, row)
		}
		if sess.RevokedAt != nil || !sess.ExpiresAt.After(s.now()) {
			return ErrSessionRevoked
		}

		u, err := q.GetUserByID(ctx, row.UserID)
		if database.IsNoRows(err) {
			return ErrAccountUnavailable
		}
		if err != nil {
			return fmt.Errorf("auth: load user: %w", err)
		}
		if u.Status != "active" {
			return ErrAccountUnavailable
		}
		if u.TokenVersion != claims.TokenVersion {
			return ErrSessionRevoked
		}

		next, nextRowID, err := s.issuePair(ctx, q, u, sess, row.FamilyID)
		if err != nil {
			return err
		}
		n, err := q.RotateRefreshToken(ctx, store.RotateRefreshTokenParams{ID: row.ID, ReplacedBy: &nextRowID})
		if err != nil {
			return fmt.Errorf("auth: rotate: %w", err)
		}
		if n != 1 { // cannot happen while the row is locked; fail closed
			return ErrRefreshInvalid
		}
		if err := q.TouchSession(ctx, sess.ID); err != nil {
			return fmt.Errorf("auth: touch session: %w", err)
		}
		pair = next
		return nil
	})
	if err != nil {
		return TokenPair{}, err
	}
	if reused {
		return TokenPair{}, ErrRefreshReused
	}
	return pair, nil
}

// revokeOnReuse revokes the token family and its session and records a
// security event. The caller commits, then reports ErrRefreshReused.
func (s *Sessions) revokeOnReuse(ctx context.Context, tx pgx.Tx, row store.RefreshToken) error {
	q := store.New(tx)
	if _, err := q.RevokeRefreshTokenFamily(ctx, row.FamilyID); err != nil {
		return fmt.Errorf("auth: revoke family: %w", err)
	}
	if _, err := q.RevokeSession(ctx, store.RevokeSessionParams{
		ID: row.SessionID, UserID: row.UserID, Reason: reasonRefreshReuse,
	}); err != nil {
		return fmt.Errorf("auth: revoke session: %w", err)
	}
	if err := audit.Record(ctx, tx, audit.Event{
		Action: "auth.refresh_reuse_detected", Actor: &row.UserID, TargetType: audit.TargetSession, TargetID: &row.SessionID,
		Metadata: audit.Fields{"family_id": row.FamilyID.String(), "reason": reasonRefreshReuse},
	}); err != nil {
		return fmt.Errorf("auth: audit reuse: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------- logout & sessions

// Logout revokes one session of the user and its refresh tokens. The
// access token stops working on its next request (session check).
// Revoking an already revoked session is not an error.
func (s *Sessions) Logout(ctx context.Context, userID, sessionID uuid.UUID) error {
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		n, err := q.RevokeSession(ctx, store.RevokeSessionParams{ID: sessionID, UserID: userID, Reason: reasonLogout})
		if err != nil {
			return fmt.Errorf("auth: logout: %w", err)
		}
		if n == 0 {
			return nil
		}
		if _, err := q.RevokeSessionRefreshTokens(ctx, sessionID); err != nil {
			return fmt.Errorf("auth: logout tokens: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "session.revoked", Actor: &userID, TargetType: audit.TargetSession, TargetID: &sessionID,
			Metadata: audit.Fields{"reason": reasonLogout},
		})
	})
}

// LogoutAll signs the user out everywhere: token_version is incremented
// (every issued access and refresh token stops verifying) and every session
// and refresh token is revoked.
func (s *Sessions) LogoutAll(ctx context.Context, userID uuid.UUID) error {
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		if _, err := q.IncrementTokenVersion(ctx, userID); err != nil {
			if database.IsNoRows(err) {
				return ErrAccountUnavailable
			}
			return fmt.Errorf("auth: logout all: %w", err)
		}
		n, err := q.RevokeAllSessions(ctx, store.RevokeAllSessionsParams{UserID: userID, Reason: reasonLogoutAll})
		if err != nil {
			return fmt.Errorf("auth: logout all sessions: %w", err)
		}
		if _, err := q.RevokeUserRefreshTokens(ctx, userID); err != nil {
			return fmt.Errorf("auth: logout all tokens: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "user.sessions.revoked", Actor: &userID, TargetType: audit.TargetUser, TargetID: &userID,
			Metadata: audit.Fields{"reason": reasonLogoutAll, "sessions_revoked": n},
		})
	})
}

// SessionInfo is one entry of the user's session list.
type SessionInfo struct {
	ID         uuid.UUID
	ClientType ClientType
	DeviceName *string
	UserAgent  *string
	IP         *string
	CreatedAt  time.Time
	LastUsedAt time.Time
	ExpiresAt  time.Time
	Current    bool
}

// ListSessions returns the user's active sessions, newest first, marking
// the one making the request.
func (s *Sessions) ListSessions(ctx context.Context, userID, currentSessionID uuid.UUID) ([]SessionInfo, error) {
	rows, err := store.New(s.db).ListActiveSessions(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list sessions: %w", err)
	}
	out := make([]SessionInfo, len(rows))
	for i, r := range rows {
		var ip *string
		if r.IPAddress != nil {
			v := r.IPAddress.String()
			ip = &v
		}
		out[i] = SessionInfo{
			ID: r.ID, ClientType: ClientType(r.ClientType), DeviceName: r.DeviceName, UserAgent: r.UserAgent,
			IP: ip, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, ExpiresAt: r.ExpiresAt,
			Current: r.ID == currentSessionID,
		}
	}
	return out, nil
}

// RevokeSession revokes one of the user's sessions (session list "sign out
// this device"). Another user's session, or one already revoked, is
// reported as ErrSessionNotFound so existence is never revealed.
func (s *Sessions) RevokeSession(ctx context.Context, userID, sessionID uuid.UUID) error {
	return database.WithTx(ctx, s.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		n, err := q.RevokeSession(ctx, store.RevokeSessionParams{ID: sessionID, UserID: userID, Reason: reasonRevokedByUser})
		if err != nil {
			return fmt.Errorf("auth: revoke session: %w", err)
		}
		if n == 0 {
			return ErrSessionNotFound
		}
		if _, err := q.RevokeSessionRefreshTokens(ctx, sessionID); err != nil {
			return fmt.Errorf("auth: revoke session tokens: %w", err)
		}
		return audit.Record(ctx, tx, audit.Event{
			Action: "session.revoked", Actor: &userID, TargetType: audit.TargetSession, TargetID: &sessionID,
			Metadata: audit.Fields{"reason": reasonRevokedByUser},
		})
	})
}
