// Package idempotency implements the Idempotency-Key header for
// unauthenticated POSTs that send e-mail (signup, forgot-password,
// resend-verification), so a client can retry after a lost response
// without sending a second e-mail:
//
//   - first request with a key: runs, and a response below 500 is stored
//     for 24 hours (5xx: the key is released so the retry runs again)
//   - same key, same request: the stored response, with
//     Idempotent-Replayed: true; nothing runs
//   - same key, different request: 409 IDEMPOTENCY_KEY_REUSED
//   - same key while the first is still running: 409
//     IDEMPOTENCY_REQUEST_IN_PROGRESS with Retry-After
//
// The header is optional; without it requests behave as usual.
package idempotency

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"backend/internal/platform/apperr"
	"backend/internal/platform/database"
	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
	"backend/internal/store"
)

// Header is the request header.
const Header = "Idempotency-Key"

// Problem codes (contract ErrorCode).
const (
	CodeKeyReused  = "IDEMPOTENCY_KEY_REUSED"
	CodeInProgress = "IDEMPOTENCY_REQUEST_IN_PROGRESS"
)

// TTL is how long a stored response is replayed.
const TTL = 24 * time.Hour

// Middleware returns the handler wrapper for one operation; scope keeps
// keys of different operations apart.
func Middleware(db store.DBTX, scope string) func(http.Handler) http.Handler {
	q := store.New(db)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := r.Header.Get(Header)
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}
			if !validKey(key) || len(r.Header.Values(Header)) != 1 {
				httpx.WriteError(w, r, apperr.Invalid("/headers/Idempotency-Key", apperr.CodeInvalidFormat,
					"Idempotency-Key must be 16 to 128 visible ASCII characters"))
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					httpx.WriteProblem(w, r, http.StatusRequestEntityTooLarge, httpx.CodeBodyTooLarge, "Request body too large", "")
					return
				}
				httpx.WriteProblem(w, r, http.StatusBadRequest, httpx.CodeMalformed, "Request body could not be read", "")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			h := sha256.New()
			h.Write([]byte(r.Method + "\x00" + r.URL.Path + "\x00"))
			h.Write(body)
			hash := h.Sum(nil)

			ctx := r.Context()
			rec, isNew, err := begin(r, q, scope, key, hash)
			if err != nil {
				logger.FromContext(ctx).Error("idempotency lookup failed", slog.String("error", err.Error()))
				httpx.WriteProblem(w, r, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "Service unavailable", "")
				return
			}
			if !isNew {
				replay(w, r, rec, hash)
				return
			}

			cw := &captureWriter{header: http.Header{}}
			completed := false
			defer func() {
				if !completed {
					// Panic or 5xx: release the key so a retry runs again.
					_ = q.AbandonIdempotentRequest(context.WithoutCancel(ctx), rec.ID)
				}
			}()
			next.ServeHTTP(cw, r)

			status := cw.status
			if status == 0 {
				status = http.StatusOK
			}
			if status < 500 {
				var stored json.RawMessage
				if len(cw.body) > 0 && json.Valid(cw.body) {
					stored = cw.body
				}
				if _, err := q.CompleteIdempotentRequest(ctx, store.CompleteIdempotentRequestParams{
					ID: rec.ID, ResponseStatus: int32(status), ResponseBody: stored,
				}); err != nil {
					logger.FromContext(ctx).Error("idempotency store failed", slog.String("error", err.Error()))
				} else {
					completed = true
				}
			}
			for k, v := range cw.header {
				w.Header()[k] = v
			}
			w.WriteHeader(status)
			_, _ = w.Write(cw.body)
		})
	}
}

// begin claims the key, or returns the existing record. An expired record
// still holding the key is released once.
func begin(r *http.Request, q *store.Queries, scope, key string, hash []byte) (store.IdempotencyRecord, bool, error) {
	ctx := r.Context()
	for attempt := 0; attempt < 2; attempt++ {
		rec, err := q.BeginIdempotentRequest(ctx, store.BeginIdempotentRequestParams{
			ID: uuid.Must(uuid.NewV7()), ScopeKey: scope, IdempotencyKey: key, RequestHash: hash,
			ExpiresAt: time.Now().Add(TTL),
		})
		if err == nil {
			return rec, true, nil
		}
		if !database.IsNoRows(err) {
			return store.IdempotencyRecord{}, false, err
		}
		rec, err = q.GetIdempotencyRecord(ctx, store.GetIdempotencyRecordParams{ScopeKey: scope, IdempotencyKey: key})
		if err == nil {
			return rec, false, nil
		}
		if !database.IsNoRows(err) {
			return store.IdempotencyRecord{}, false, err
		}
		if err := q.DeleteExpiredIdempotencyKey(ctx, store.DeleteExpiredIdempotencyKeyParams{ScopeKey: scope, IdempotencyKey: key}); err != nil {
			return store.IdempotencyRecord{}, false, err
		}
	}
	return store.IdempotencyRecord{}, false, errors.New("idempotency: key contended")
}

func replay(w http.ResponseWriter, r *http.Request, rec store.IdempotencyRecord, hash []byte) {
	switch {
	case !bytes.Equal(rec.RequestHash, hash):
		httpx.WriteProblem(w, r, http.StatusConflict, CodeKeyReused, "Idempotency-Key was used with a different request", "")
	case rec.ResponseStatus == nil:
		w.Header().Set("Retry-After", "1")
		httpx.WriteProblem(w, r, http.StatusConflict, CodeInProgress, "A request with this Idempotency-Key is still being processed", "")
	default:
		status := int(*rec.ResponseStatus)
		w.Header().Set("Idempotent-Replayed", "true")
		if len(rec.ResponseBody) > 0 {
			ct := "application/json"
			if status >= 400 {
				ct = "application/problem+json"
			}
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write(rec.ResponseBody)
	}
}

// validKey: 16–128 visible ASCII characters, no spaces.
func validKey(k string) bool {
	if len(k) < 16 || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7e {
			return false
		}
	}
	return true
}

// captureWriter buffers the handler's response so it can be stored first.
type captureWriter struct {
	header http.Header
	status int
	body   []byte
}

func (c *captureWriter) Header() http.Header { return c.header }

func (c *captureWriter) WriteHeader(s int) {
	if c.status == 0 {
		c.status = s
	}
}

func (c *captureWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	c.body = append(c.body, b...)
	return len(b), nil
}
