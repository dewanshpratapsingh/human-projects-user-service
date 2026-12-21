package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"backend/internal/audit"
	"backend/internal/mail"
	"backend/internal/mfa"
	"backend/internal/platform/database"
	"backend/internal/platform/metrics"
	"backend/internal/store"
)

// Sender delivers one e-mail. Return Permanent(err) for failures that a
// retry cannot fix (invalid address, rejected recipient).
type Sender interface {
	Send(ctx context.Context, e Email) error
}

type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// Permanent marks err as not worth retrying.
func Permanent(err error) error { return permanentError{err} }

// IsPermanent reports whether err was marked Permanent.
func IsPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

// DB is what the worker needs from the database handle.
type DB interface {
	database.Beginner
	store.DBTX
}

// WorkerConfig tunes delivery.
type WorkerConfig struct {
	BatchSize    int           // rows claimed per round
	Lease        time.Duration // a claimed row is re-claimable after this (crash recovery)
	SendTimeout  time.Duration // per message
	MaxAttempts  int           // then dead-lettered
	BackoffBase  time.Duration // delay after the first failure; doubles per attempt
	BackoffMax   time.Duration
	PollInterval time.Duration // idle wait between rounds (Run)
	PublicURL    string        // base of links in e-mails
}

// Worker delivers outbox rows.
type Worker struct {
	db      DB
	keys    *mfa.Keyring
	sender  Sender
	cfg     WorkerConfig
	log     *slog.Logger
	metrics *metrics.Metrics
}

// WithMetrics records delivery outcomes and queue depth and returns w.
func (w *Worker) WithMetrics(m *metrics.Metrics) *Worker {
	w.metrics = m
	return w
}

// NewWorker returns a worker.
func NewWorker(db DB, keys *mfa.Keyring, sender Sender, cfg WorkerConfig, log *slog.Logger) *Worker {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	return &Worker{db: db, keys: keys, sender: sender, cfg: cfg, log: log}
}

// Run delivers until ctx is cancelled, polling while idle.
func (w *Worker) Run(ctx context.Context) error {
	w.log.InfoContext(ctx, "outbox worker started")
	for {
		n, err := w.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			w.log.ErrorContext(ctx, "outbox round failed", slog.String("error", err.Error()))
		}
		if n > 0 && err == nil {
			continue // more may be waiting
		}
		select {
		case <-ctx.Done():
			w.log.Info("outbox worker stopped")
			return nil
		case <-time.After(w.cfg.PollInterval):
		}
	}
}

// RunOnce claims one batch and processes it. It returns the number of rows
// claimed.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	rows, err := store.New(w.db).ClaimEmails(ctx, store.ClaimEmailsParams{
		LeaseSeconds: w.cfg.Lease.Seconds(), BatchSize: int32(w.cfg.BatchSize),
	})
	if err != nil {
		return 0, fmt.Errorf("outbox: claim: %w", err)
	}
	for _, r := range rows {
		if err := w.process(ctx, r); err != nil {
			return len(rows), err
		}
	}
	w.observeQueue(ctx)
	return len(rows), nil
}

func (w *Worker) process(ctx context.Context, r store.OutboxEmail) error {
	if int(r.Attempts) > w.cfg.MaxAttempts {
		// Claimed again after crashes past the limit.
		return w.finish(ctx, r, "dead", "too many attempts")
	}
	e, err := w.render(r)
	if err != nil {
		return w.finish(ctx, r, "dead", err.Error())
	}
	sctx, cancel := context.WithTimeout(ctx, w.cfg.SendTimeout)
	err = w.sender.Send(sctx, e)
	cancel()
	switch {
	case err == nil:
		return w.finish(ctx, r, "sent", "")
	case IsPermanent(err) || int(r.Attempts) >= w.cfg.MaxAttempts:
		return w.finish(ctx, r, "dead", err.Error())
	default:
		return w.finish(ctx, r, "retry", err.Error())
	}
}

func (w *Worker) render(r store.OutboxEmail) (Email, error) {
	plain, err := w.keys.Open(r.EncryptedPayload, int(r.EncryptionKeyVersion), aad(r.ID))
	if err != nil {
		return Email{}, errors.New("payload cannot be decrypted (missing key version?)")
	}
	var p payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return Email{}, errors.New("payload is malformed")
	}
	return Render(mail.Message{Kind: p.Kind, To: p.To, Token: p.Token}, w.cfg.PublicURL)
}

// finish records the outcome. The attempts guard makes a worker whose lease
// expired (and whose row another worker re-claimed) a no-op.
func (w *Worker) finish(ctx context.Context, r store.OutboxEmail, outcome, reason string) error {
	reason = cleanError(reason)
	return database.WithTx(ctx, w.db, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		q := store.New(tx)
		var n int64
		var err error
		action := ""
		switch outcome {
		case "sent":
			n, err = q.MarkEmailSent(ctx, store.MarkEmailSentParams{ID: r.ID, Attempts: r.Attempts})
			action = "email.delivered"
		case "dead":
			n, err = q.MarkEmailDead(ctx, store.MarkEmailDeadParams{ID: r.ID, Attempts: r.Attempts, LastError: reason})
			action = "email.dead_lettered"
		default:
			n, err = q.RescheduleEmail(ctx, store.RescheduleEmailParams{
				ID: r.ID, Attempts: r.Attempts, LastError: reason, AvailableAt: time.Now().Add(w.backoff(int(r.Attempts))),
			})
		}
		if err != nil {
			return fmt.Errorf("outbox: record %s: %w", outcome, err)
		}
		if n > 0 {
			w.metrics.Outbox(outcome) // sent, dead or retry
		}
		if n == 0 {
			w.log.WarnContext(ctx, "outbox row was re-claimed by another worker", slog.String("id", r.ID.String()))
			return nil
		}
		if outcome == "dead" {
			w.log.ErrorContext(ctx, "e-mail dead-lettered", slog.String("id", r.ID.String()),
				slog.String("kind", r.EventType), slog.Int("attempts", int(r.Attempts)), slog.String("error", reason))
		}
		if action == "" {
			return nil
		}
		id := r.ID
		return audit.Record(ctx, tx, audit.Event{Action: action, TargetType: audit.TargetSystem, TargetID: &id,
			Metadata: audit.Fields{"kind": r.EventType, "attempts": int64(r.Attempts)}})
	})
}

// backoff after the given failed attempt: base·2^(attempt-1), capped,
// with ±10% jitter so failed batches spread out.
func (w *Worker) backoff(attempt int) time.Duration {
	d := w.cfg.BackoffBase
	for i := 1; i < attempt && d < w.cfg.BackoffMax; i++ {
		d *= 2
	}
	d = min(d, w.cfg.BackoffMax)
	jitter := time.Duration(rand.Int64N(int64(d)/5+1)) - d/10 //nolint:gosec // jitter, not a secret
	return d + jitter
}

// cleanError keeps provider errors short and printable for last_error.
func cleanError(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	for len(s) > 1000 || !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
		if len(s) > 1000 {
			s = s[:1000]
		}
	}
	return s
}

// observeQueue publishes the number of rows per status.
func (w *Worker) observeQueue(ctx context.Context) {
	if w.metrics == nil {
		return
	}
	rows, err := store.New(w.db).CountOutboxByStatus(ctx)
	if err != nil {
		return
	}
	counts := map[string]float64{"pending": 0, "processing": 0, "sent": 0, "dead": 0}
	for _, r := range rows {
		counts[r.Status] = float64(r.N)
	}
	for s, n := range counts {
		w.metrics.OutboxQueue(s, n)
	}
}
