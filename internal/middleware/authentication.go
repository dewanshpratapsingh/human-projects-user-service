package middleware

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"backend/internal/audit"
	"backend/internal/auth"
	"backend/internal/platform/database"
	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
	"backend/internal/store"
)

// Authenticate verifies the bearer access token and then checks the
// account and session against the database on every request, so a
// revocation committed before the request starts is always honoured:
//
//   - token signature, header and claims (TokenService.VerifyAccess)
//   - session exists, belongs to the user, not revoked, not expired
//   - user exists, not deleted, active
//   - token_version in the token equals the database value
//
// The principal carries the database authorization_version; authorization
// (Stage 11-12) resolves current scopes from it. A database failure is a
// 503: requests are never authenticated without the authoritative check.
func Authenticate(tokens *auth.TokenService, db store.DBTX) func(http.Handler) http.Handler {
	q := store.New(db)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, ok := bearerToken(r)
			if !ok {
				unauthorized(w, r, httpx.CodeTokenMissing, "Authentication required", "")
				return
			}
			claims, err := tokens.VerifyAccess(raw)
			switch {
			case errors.Is(err, auth.ErrTokenExpired):
				unauthorized(w, r, httpx.CodeTokenExpired, "Access token expired", "invalid_token")
				return
			case err != nil:
				unauthorized(w, r, httpx.CodeTokenInvalid, "Access token invalid", "invalid_token")
				return
			}

			st, err := q.GetAuthState(r.Context(), store.GetAuthStateParams{UserID: claims.UserID, SessionID: claims.SessionID})
			if database.IsNoRows(err) {
				unauthorized(w, r, httpx.CodeSessionRevoked, "Session is no longer valid", "invalid_token")
				return
			}
			if err != nil {
				logger.FromContext(r.Context()).Error("auth state lookup failed", slog.String("error", err.Error()))
				httpx.WriteProblem(w, r, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "Service unavailable", "")
				return
			}
			if st.UserDeleted || st.Status != "active" || st.TokenVersion != claims.TokenVersion ||
				st.SessionRevokedAt != nil || !st.SessionExpiresAt.After(time.Now()) {
				unauthorized(w, r, httpx.CodeSessionRevoked, "Session is no longer valid", "invalid_token")
				return
			}

			p := auth.Principal{
				UserID: claims.UserID, SessionID: claims.SessionID,
				TokenVersion: st.TokenVersion, AuthzVersion: st.AuthorizationVersion,
			}
			ctx := auth.WithPrincipal(r.Context(), p)
			setUserID(ctx, p.UserID)
			ctx = audit.WithActor(ctx, p.UserID)
			ctx = logger.WithContext(ctx, logger.FromContext(ctx).With(slog.String("user_id", p.UserID.String())))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// bearerToken extracts the token from exactly one Authorization header
// using the Bearer scheme (case-insensitive, RFC 6750).
func bearerToken(r *http.Request) (string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	scheme, tok, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

func unauthorized(w http.ResponseWriter, r *http.Request, code, title, bearerError string) {
	challenge := `Bearer realm="api"`
	if bearerError != "" {
		challenge += `, error="` + bearerError + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	httpx.WriteProblem(w, r, http.StatusUnauthorized, code, title, "")
}
