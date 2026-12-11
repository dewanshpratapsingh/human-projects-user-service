// Package middleware holds the HTTP middleware chain. Order (outermost
// first) is defined in internal/api/router.go.
package middleware

import (
	"log/slog"
	"net/http"

	"github.com/google/uuid"

	"backend/internal/audit"
	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
)

// RequestIDHeader carries the request id in both directions.
const RequestIDHeader = "X-Request-Id"

// RequestID assigns every request a UUID, echoes it in the response and
// attaches it to the request logger. An incoming id is reused only if it
// is a well-formed UUID (it ends up in logs and audit rows).
func RequestID(base *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.Header.Get(RequestIDHeader)
			if u, err := uuid.Parse(id); err != nil || u == uuid.Nil || len(id) != 36 {
				id = uuid.Must(uuid.NewV7()).String()
			}
			w.Header().Set(RequestIDHeader, id)
			ctx := httpx.WithRequestID(r.Context(), id)
			ctx = logger.WithContext(ctx, base.With(slog.String("request_id", id)))
			ctx = audit.WithUserAgent(ctx, r.UserAgent())
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
