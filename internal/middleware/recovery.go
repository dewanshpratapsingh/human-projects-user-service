package middleware

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"

	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
)

// Recover turns a handler panic into a logged 500 problem instead of a
// dropped connection. http.ErrAbortHandler is re-raised as net/http expects.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			if err, ok := p.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(p)
			}
			logger.FromContext(r.Context()).Error("panic in handler",
				slog.String("panic", fmt.Sprint(p)),
				slog.String("stack", string(debug.Stack())))
			httpx.WriteProblem(w, r, http.StatusInternalServerError, httpx.CodeInternal, "Internal server error", "")
		}()
		next.ServeHTTP(w, r)
	})
}

// BodyLimit caps every request body; DecodeJSON enforces it per handler as
// well, this is the backstop for handlers that read bodies directly.
func BodyLimit(max int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > max {
				httpx.WriteProblem(w, r, http.StatusRequestEntityTooLarge, httpx.CodeBodyTooLarge,
					"Request body too large", fmt.Sprintf("limit is %d bytes", max))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, max)
			next.ServeHTTP(w, r)
		})
	}
}
