// Package maintenance runs periodic housekeeping: expired tokens, sessions
// and idempotency records, and delivered e-mails past retention.
package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"backend/internal/store"
)

// SentEmailRetention keeps delivered outbox rows this long (support and
// debugging), then deletes them.
const SentEmailRetention = 7 * 24 * time.Hour

const batchSize = 1000

// Cleanup deletes expired rows in batches and returns how many per table.
// Small batches keep locks and WAL bursts short on large tables.
func Cleanup(ctx context.Context, db store.DBTX, now time.Time) (map[string]int64, error) {
	q := store.New(db)
	jobs := []struct {
		name string
		run  func() (int64, error)
	}{
		{"refresh_tokens", func() (int64, error) {
			return q.DeleteExpiredRefreshTokens(ctx, store.DeleteExpiredRefreshTokensParams{Before: now, BatchSize: batchSize})
		}},
		{"auth_sessions", func() (int64, error) {
			return q.DeleteExpiredSessions(ctx, store.DeleteExpiredSessionsParams{Before: now, BatchSize: batchSize})
		}},
		{"email_verification_tokens", func() (int64, error) {
			return q.DeleteExpiredEmailVerificationTokens(ctx, store.DeleteExpiredEmailVerificationTokensParams{Before: now, BatchSize: batchSize})
		}},
		{"password_reset_tokens", func() (int64, error) {
			return q.DeleteExpiredPasswordResetTokens(ctx, store.DeleteExpiredPasswordResetTokensParams{Before: now, BatchSize: batchSize})
		}},
		{"idempotency_records", func() (int64, error) {
			return q.DeleteExpiredIdempotencyRecords(ctx, store.DeleteExpiredIdempotencyRecordsParams{Before: now, BatchSize: batchSize})
		}},
		{"outbox_emails_sent", func() (int64, error) {
			cutoff := now.Add(-SentEmailRetention)
			return q.DeleteSentEmails(ctx, store.DeleteSentEmailsParams{Before: &cutoff, BatchSize: batchSize})
		}},
	}
	out := map[string]int64{}
	for _, j := range jobs {
		for {
			n, err := j.run()
			if err != nil {
				return out, fmt.Errorf("maintenance: %s: %w", j.name, err)
			}
			out[j.name] += n
			if n < batchSize || ctx.Err() != nil {
				break
			}
		}
	}
	return out, nil
}

// Run calls Cleanup every interval until ctx is cancelled.
func Run(ctx context.Context, db store.DBTX, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		counts, err := Cleanup(ctx, db, time.Now())
		if err != nil && ctx.Err() == nil {
			log.ErrorContext(ctx, "cleanup failed", slog.String("error", err.Error()))
		} else if err == nil {
			attrs := []any{}
			for k, v := range counts {
				if v > 0 {
					attrs = append(attrs, slog.Int64(k, v))
				}
			}
			log.InfoContext(ctx, "cleanup done", attrs...)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
