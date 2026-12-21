package outbox_test

// Outbox: transactional enqueue, delivery exactly once across workers,
// retry with backoff, dead-lettering and crash recovery. These tests take
// the schema lock exclusively: claiming rows is global, so no other test
// package may enqueue or claim meanwhile.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/mail"
	"backend/internal/mfa"
	"backend/internal/outbox"
	"backend/internal/platform/database"
	"backend/internal/platform/metrics"
	"backend/internal/platform/testenv"
	"backend/internal/store"
)

type fixture struct {
	pool *pgxpool.Pool
	keys *mfa.Keyring
	m    *outbox.Mailer
	tag  string // recipient domain unique to the test
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	testenv.LockSchema(t, true)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	keys, err := mfa.GenerateKeyring(1)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{pool: pool, keys: keys, m: outbox.NewMailer(keys), tag: testenv.UniqueDomain(t)}
	clean := func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM outbox_emails WHERE recipient LIKE '%@' || $1`, f.tag)
	}
	clean()
	t.Cleanup(clean)
	t.Cleanup(func() { deleteAudit(t, f.tag) })
	return f
}

// deleteAudit removes the delivery audit rows (owner role only).
func deleteAudit(t *testing.T, tag string) {
	conn, err := pgx.Connect(context.Background(), testenv.MigrateURL(t))
	if err != nil {
		return
	}
	defer conn.Close(context.Background())
	_, _ = conn.Exec(context.Background(), `DELETE FROM audit_logs WHERE target_id IN (SELECT id FROM outbox_emails WHERE recipient LIKE '%@' || $1)`, tag)
}

func (f *fixture) enqueue(t *testing.T, n int) []string {
	t.Helper()
	var to []string
	err := database.WithTx(context.Background(), f.pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		for i := range n {
			addr := fmt.Sprintf("r%d-%s@%s", i, uuid.NewString()[:8], f.tag)
			to = append(to, addr)
			if err := f.m.Send(ctx, tx, mail.Message{Kind: mail.KindPasswordReset, To: addr, Token: "tok-" + uuid.NewString()}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return to
}

type row struct {
	Status    string
	Attempts  int
	LastError *string
	DueIn     time.Duration
	Payload   []byte
}

func (f *fixture) row(t *testing.T, to string) row {
	t.Helper()
	var r row
	var due float64
	err := f.pool.QueryRow(context.Background(), `SELECT status, attempts, last_error,
		extract(epoch FROM available_at - now()), encrypted_payload FROM outbox_emails WHERE recipient = $1`, to).
		Scan(&r.Status, &r.Attempts, &r.LastError, &due, &r.Payload)
	if err != nil {
		t.Fatal(err)
	}
	r.DueIn = time.Duration(due * float64(time.Second))
	return r
}

// fakeSender records deliveries and can be told to fail.
type fakeSender struct {
	mu    sync.Mutex
	sent  []outbox.Email
	fail  error
	calls atomic.Int32
}

func (s *fakeSender) Send(_ context.Context, e outbox.Email) error {
	s.calls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.sent = append(s.sent, e)
	return nil
}

func (s *fakeSender) count(to string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.sent {
		if e.To == to {
			n++
		}
	}
	return n
}

func cfg() outbox.WorkerConfig {
	return outbox.WorkerConfig{
		BatchSize: 10, Lease: time.Minute, SendTimeout: 2 * time.Second, MaxAttempts: 3,
		BackoffBase: 10 * time.Second, BackoffMax: time.Hour, PublicURL: "https://app.example.test",
	}
}

func (f *fixture) worker(s outbox.Sender, c outbox.WorkerConfig) *outbox.Worker {
	return outbox.NewWorker(f.pool, f.keys, s, c, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestEnqueueIsTransactionalEncryptedAndDeduplicated(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	to := "dedup@" + f.tag
	msg := mail.Message{Kind: mail.KindVerifyEmail, To: to, Token: "SECRET-TOKEN-VALUE-0123456789-abcdef"}

	// Rolled back with its transaction.
	boom := errors.New("later step failed")
	err := database.WithTx(ctx, f.pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		if err := f.m.Send(ctx, tx, msg); err != nil {
			return err
		}
		return boom
	})
	var n int
	_ = f.pool.QueryRow(ctx, `SELECT count(*) FROM outbox_emails WHERE recipient = $1`, to).Scan(&n)
	if !errors.Is(err, boom) || n != 0 {
		t.Fatalf("rollback: err=%v rows=%d", err, n)
	}
	// Committed once even when sent twice (same token = same dedup key).
	for range 2 {
		if err := database.WithTx(ctx, f.pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			return f.m.Send(ctx, tx, msg)
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.pool.QueryRow(ctx, `SELECT count(*) FROM outbox_emails WHERE recipient = $1`, to).Scan(&n)
	if n != 1 {
		t.Fatalf("dedup: %d rows", n)
	}
	r := f.row(t, to)
	if bytes.Contains(r.Payload, []byte(msg.Token)) || bytes.Contains(r.Payload, []byte("verify")) {
		t.Fatal("payload stored in plain text")
	}
	// Outside a transaction the mail could outlive a failed change.
	if err := f.m.Send(ctx, f.pool, msg); !errors.Is(err, outbox.ErrNotInTransaction) {
		t.Fatalf("outside tx: %v", err)
	}
}

func TestDeliveredExactlyOnceAcrossWorkers(t *testing.T) {
	f := newFixture(t)
	to := f.enqueue(t, 12)
	s := &fakeSender{}
	c := cfg()
	c.BatchSize = 3
	var wg sync.WaitGroup
	for range 4 {
		w := f.worker(s, c)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				n, err := w.RunOnce(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				if n == 0 {
					return
				}
			}
		}()
	}
	wg.Wait()
	for _, addr := range to {
		if got := s.count(addr); got != 1 {
			t.Errorf("%s delivered %d times", addr, got)
		}
		if r := f.row(t, addr); r.Status != "sent" || r.Attempts != 1 {
			t.Errorf("%s: %+v", addr, r)
		}
	}
	// The rendered e-mail carries a working link with the token.
	s.mu.Lock()
	e := s.sent[0]
	s.mu.Unlock()
	if !strings.Contains(e.Text, "https://app.example.test/reset-password?token=tok-") || e.Subject == "" {
		t.Fatalf("rendered: %+v", e)
	}
}

func TestRetryWithBackoffThenDeadLetter(t *testing.T) {
	f := newFixture(t)
	to := f.enqueue(t, 1)[0]
	s := &fakeSender{fail: errors.New("smtp: 421 try again later")}
	w := f.worker(s, cfg())
	ctx := context.Background()

	if n, err := w.RunOnce(ctx); n != 1 || err != nil {
		t.Fatalf("first run: %d %v", n, err)
	}
	r := f.row(t, to)
	if r.Status != "pending" || r.Attempts != 1 || r.LastError == nil || r.DueIn < 5*time.Second || r.DueIn > 15*time.Second {
		t.Fatalf("after first failure: %+v", r)
	}
	if strings.Contains(*r.LastError, "tok-") {
		t.Fatal("last_error contains the token")
	}
	// Not due yet: nothing is claimed.
	if n, _ := w.RunOnce(ctx); n != 0 {
		t.Fatalf("claimed before due: %d", n)
	}
	due := func() {
		if _, err := f.pool.Exec(ctx, `UPDATE outbox_emails SET available_at = now() - interval '1 second' WHERE recipient = $1`, to); err != nil {
			t.Fatal(err)
		}
	}
	due()
	w.RunOnce(ctx)
	r = f.row(t, to)
	if r.Status != "pending" || r.Attempts != 2 || r.DueIn < 15*time.Second || r.DueIn > 25*time.Second {
		t.Fatalf("second failure (backoff doubles): %+v", r)
	}
	due()
	w.RunOnce(ctx)
	if r = f.row(t, to); r.Status != "dead" || r.Attempts != 3 {
		t.Fatalf("after max attempts: %+v", r)
	}
	due()
	if n, _ := w.RunOnce(ctx); n != 0 || s.calls.Load() != 3 {
		t.Fatalf("dead row retried: n=%d calls=%d", n, s.calls.Load())
	}

	// A permanent failure is dead-lettered at once.
	to2 := f.enqueue(t, 1)[0]
	s.fail = outbox.Permanent(errors.New("550 mailbox unavailable"))
	_ = to2
	w.RunOnce(ctx)
	if r := f.row(t, to2); r.Status != "dead" || r.Attempts != 1 {
		t.Fatalf("permanent failure: %+v", r)
	}
}

// A worker that claimed rows and crashed: after the lease expires another
// worker delivers them, and the crashed worker can no longer finish them.
func TestCrashRecoveryAfterLeaseExpiry(t *testing.T) {
	f := newFixture(t)
	to := f.enqueue(t, 2)
	ctx := context.Background()
	q := store.New(f.pool)

	claimed, err := q.ClaimEmails(ctx, store.ClaimEmailsParams{LeaseSeconds: 60, BatchSize: 10})
	if err != nil || len(claimed) < 2 {
		t.Fatalf("crashed worker claim: %d %v", len(claimed), err)
	}
	s := &fakeSender{}
	w := f.worker(s, cfg())
	if n, _ := w.RunOnce(ctx); n != 0 {
		t.Fatalf("leased rows stolen: %d", n)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE outbox_emails SET locked_at = now() - interval '10 minutes' WHERE recipient = ANY($1)`, to); err != nil {
		t.Fatal(err)
	}
	if n, err := w.RunOnce(ctx); n != 2 || err != nil {
		t.Fatalf("recovery: %d %v", n, err)
	}
	for _, addr := range to {
		if r := f.row(t, addr); r.Status != "sent" || r.Attempts != 2 || s.count(addr) != 1 {
			t.Fatalf("%s: %+v sent=%d", addr, r, s.count(addr))
		}
	}
	// The crashed worker's stale completion is refused (attempts moved on).
	for _, c := range claimed {
		if n, err := q.MarkEmailSent(ctx, store.MarkEmailSentParams{ID: c.ID, Attempts: c.Attempts}); err != nil || n != 0 {
			t.Fatalf("stale completion accepted: %d %v", n, err)
		}
	}
}

func TestRenderedMessages(t *testing.T) {
	base := "https://app.example.test/"
	for _, m := range []mail.Message{
		{Kind: mail.KindVerifyEmail, To: "a@example.test", Token: "a+b/c"},
		{Kind: mail.KindPasswordReset, To: "a@example.test", Token: "xyz"},
		{Kind: mail.KindAccountExists, To: "a@example.test"},
	} {
		e, err := outbox.Render(m, base)
		if err != nil || e.To != m.To || e.Subject == "" || e.Text == "" {
			t.Fatalf("%s: %+v %v", m.Kind, e, err)
		}
		switch m.Kind {
		case mail.KindVerifyEmail:
			if !strings.Contains(e.Text, "https://app.example.test/verify-email?token=a%2Bb%2Fc") {
				t.Errorf("verify link: %s", e.Text)
			}
		case mail.KindPasswordReset:
			if !strings.Contains(e.Text, "https://app.example.test/reset-password?token=xyz") {
				t.Errorf("reset link: %s", e.Text)
			}
		case mail.KindAccountExists:
			if strings.Contains(e.Text, "token=") {
				t.Errorf("account-exists mail has a token: %s", e.Text)
			}
		}
	}
	if _, err := outbox.Render(mail.Message{Kind: "nope", To: "a@example.test"}, base); err == nil {
		t.Fatal("unknown kind rendered")
	}
}

func TestWorkerMetrics(t *testing.T) {
	f := newFixture(t)
	f.enqueue(t, 2)
	m := metrics.New()
	w := f.worker(&fakeSender{}, cfg()).WithMetrics(m)
	if n, err := w.RunOnce(context.Background()); n != 2 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	text := rec.Body.String()
	for _, want := range []string{`outbox_emails_total{result="sent"} 2`, `outbox_emails{status="pending"} 0`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s", want)
		}
	}
}
