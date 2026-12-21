package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"

	"backend/internal/auth"
	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
	"backend/internal/platform/metrics"
	"backend/internal/rbac"
)

type scopesKey struct{}

// ScopesFrom returns the effective scopes resolved for this request, for
// handlers that make further checks (rbac.CanAccess).
func ScopesFrom(ctx context.Context) (rbac.ScopeSet, bool) {
	s, ok := ctx.Value(scopesKey{}).(rbac.ScopeSet)
	return s, ok
}

// Guard builds the authentication + authorization chain for a route from
// its policy, so a route cannot be registered without one.
type Guard struct {
	authn   func(http.Handler) http.Handler
	authz   *rbac.Authorizer
	metrics *metrics.Metrics
}

// WithMetrics counts authorization refusals by reason and returns g.
func (g *Guard) WithMetrics(m *metrics.Metrics) *Guard {
	g.metrics = m
	return g
}

// NewGuard returns a guard using authn (Authenticate) and authz.
func NewGuard(authn func(http.Handler) http.Handler, authz *rbac.Authorizer) *Guard {
	return &Guard{authn: authn, authz: authz}
}

// Op returns the middleware for an OpenAPI operation. It panics for an
// unknown operation id: a wiring error must stop startup.
func (g *Guard) Op(operationID string) func(http.Handler) http.Handler {
	p, ok := rbac.PolicyFor(operationID)
	if !ok {
		panic("middleware: no authorization policy for operation " + operationID)
	}
	return g.Policy(p)
}

// Policy returns the middleware enforcing p.
func (g *Guard) Policy(p rbac.Policy) func(http.Handler) http.Handler {
	if p.Access == rbac.Public {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return g.authn(g.authorize(p, next))
	}
}

// authorize runs after authentication, whose principal carries the
// authorization_version just read from the database, so a removed role
// or scope is denied from the first request after the change commits.
func (g *Guard) authorize(p rbac.Policy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr, ok := auth.PrincipalFrom(r.Context())
		if !ok {
			logger.FromContext(r.Context()).Error("authorization without authentication", slog.String("operation", p.Operation))
			httpx.WriteProblem(w, r, http.StatusInternalServerError, httpx.CodeInternal, "Internal server error", "")
			return
		}
		set, err := g.authz.Check(r.Context(), rbac.Subject{UserID: pr.UserID, AuthzVersion: pr.AuthzVersion}, p)
		if err != nil {
			g.metrics.AuthzDenied(denyReason(err))
			WriteAuthzError(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), scopesKey{}, set)))
	})
}

// WriteAuthzError maps rbac errors to problem responses; handlers use it
// for errors from rbac.CanAccess and rbac.RecheckTx as well.
func WriteAuthzError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, rbac.ErrInsufficientScope):
		httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeInsufficientScope, "Insufficient permissions", "")
	case errors.Is(err, rbac.ErrResourceForbidden):
		httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeResourceForbidden, "Access to this resource is not allowed", "")
	case errors.Is(err, rbac.ErrMFARequired):
		httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeMFARequired, "Multi-factor authentication required", "")
	case errors.Is(err, rbac.ErrSubjectInactive):
		unauthorized(w, r, httpx.CodeSessionRevoked, "Session is no longer valid", "invalid_token")
	default:
		logger.FromContext(r.Context()).Error("authorization failed", slog.String("error", err.Error()))
		httpx.WriteProblem(w, r, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "Service unavailable", "")
	}
}

// Mount registers h for an operation at the method and path of its policy,
// behind extra (outermost first, e.g. a stricter rate limit) and the
// guard. Taking method and path from the policy keeps routes, policies
// and the contract in step.
func (g *Guard) Mount(r chi.Router, operationID string, h http.HandlerFunc, extra ...func(http.Handler) http.Handler) {
	p, ok := rbac.PolicyFor(operationID)
	if !ok {
		panic("middleware: no authorization policy for operation " + operationID)
	}
	r.With(slices.Concat(extra, []func(http.Handler) http.Handler{g.Policy(p)})...).Method(p.Method, p.Path, h)
}

// denyReason is the bounded metric label for an authorization error.
func denyReason(err error) string {
	switch {
	case errors.Is(err, rbac.ErrInsufficientScope):
		return "insufficient_scope"
	case errors.Is(err, rbac.ErrMFARequired):
		return "mfa_required"
	case errors.Is(err, rbac.ErrResourceForbidden):
		return "resource_forbidden"
	case errors.Is(err, rbac.ErrSubjectInactive):
		return "inactive"
	}
	return "error"
}
