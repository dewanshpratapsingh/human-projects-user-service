package middleware

import (
	"context"
	"log/slog"
	"net/http"

	"backend/internal/auth"
	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
	"backend/internal/rbac"
)

type scopesKey struct{}

// ScopesFrom returns the effective scopes resolved for this request by
// RequireScopes, for handlers that make further (ownership, MFA) checks.
func ScopesFrom(ctx context.Context) (rbac.ScopeSet, bool) {
	s, ok := ctx.Value(scopesKey{}).(rbac.ScopeSet)
	return s, ok
}

// RequireScopes allows the request only if the authenticated principal
// holds every listed scope (deny by default). It must run after
// Authenticate, whose principal carries the authorization_version just
// read from the database, so a removed role or scope is denied (403) from
// the first request that starts after the change commits.
func RequireScopes(resolver *rbac.ScopeResolver, scopes ...string) func(http.Handler) http.Handler {
	if len(scopes) == 0 {
		panic("middleware: RequireScopes needs at least one scope")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := auth.PrincipalFrom(r.Context())
			if !ok {
				// Wiring error: authorization without authentication.
				logger.FromContext(r.Context()).Error("RequireScopes used without Authenticate")
				httpx.WriteProblem(w, r, http.StatusInternalServerError, httpx.CodeInternal, "Internal server error", "")
				return
			}
			set, err := resolver.Scopes(r.Context(), p.UserID, p.AuthzVersion)
			if err != nil {
				logger.FromContext(r.Context()).Error("scope resolution failed", slog.String("error", err.Error()))
				httpx.WriteProblem(w, r, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "Service unavailable", "")
				return
			}
			for _, s := range scopes {
				if !set.Has(s) {
					httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeInsufficientScope, "Insufficient permissions", "")
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), scopesKey{}, set)))
		})
	}
}
