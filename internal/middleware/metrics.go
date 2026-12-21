package middleware

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"backend/internal/platform/metrics"
)

// Metrics records request count, latency and in-flight requests. The route
// label is the matched template; unmatched requests share "unmatched", so
// scanners probing random paths cannot create unbounded series.
func Metrics(m *metrics.Metrics) func(http.Handler) http.Handler {
	if m == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			m.InFlight(1)
			rec := &statusRecorder{ResponseWriter: w}
			defer func() {
				m.InFlight(-1)
				status := rec.status
				if p := recover(); p != nil {
					m.ObserveHTTP(r.Method, routeOf(r), http.StatusInternalServerError, time.Since(start))
					panic(p)
				}
				if status == 0 {
					status = http.StatusOK
				}
				m.ObserveHTTP(r.Method, routeOf(r), status, time.Since(start))
			}()
			next.ServeHTTP(rec, r)
		})
	}
}

func routeOf(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
		return rc.RoutePattern()
	}
	return "unmatched"
}
