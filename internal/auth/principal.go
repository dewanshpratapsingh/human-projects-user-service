package auth

import (
	"context"

	"github.com/google/uuid"
)

// Principal is the authenticated caller of a request, established by the
// authentication middleware after checking the token against the database.
// AuthzVersion is the current database value, not the token's.
type Principal struct {
	UserID       uuid.UUID
	SessionID    uuid.UUID
	TokenVersion int64
	AuthzVersion int64
}

type principalKey struct{}

// WithPrincipal stores p in ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the request's principal, if authenticated.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
