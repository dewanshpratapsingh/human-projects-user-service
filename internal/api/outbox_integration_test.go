package api_test

// Stage 18: Idempotency-Key on signup, forgot-password and
// resend-verification, and the outbox end to end.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"backend/internal/mail"
	"backend/internal/outbox"
)

func idem(key string) map[string]string { return map[string]string{"Idempotency-Key": key} }

func TestIdempotencyKeys(t *testing.T) {
	e := newMFAEnv(t)
	key := e.key("signup-key")
	body := map[string]string{"email": e.email("idem"), "password": "idem-password-123", "full_name": "Idem"}

	r1 := e.do("POST", "/v1/auth/signup", body, idem(key))
	expect(t, r1, http.StatusAccepted, "")
	if r1.header.Get("Idempotent-Replayed") != "" {
		t.Fatal("first request marked as replay")
	}
	// Same key, same body: the stored response, nothing re-run.
	r2 := e.do("POST", "/v1/auth/signup", body, idem(key))
	expect(t, r2, http.StatusAccepted, "")
	// Same JSON (jsonb normalizes whitespace, so bytes may differ).
	if r2.header.Get("Idempotent-Replayed") != "true" || !reflect.DeepEqual(r2.body, r1.body) {
		t.Fatalf("replay: %v %s", r2.header, r2.raw)
	}
	if n := e.mailCount(mail.KindAccountExists, "idem"); n != 0 {
		t.Fatalf("replay re-ran signup (%d account-exists mails)", n)
	}
	// Same key, different body: refused.
	other := map[string]string{"email": e.email("idem2"), "password": "idem-password-123", "full_name": "Idem"}
	expect(t, e.do("POST", "/v1/auth/signup", other, idem(key)), http.StatusConflict, "IDEMPOTENCY_KEY_REUSED")
	// Keys are per operation.
	expect(t, e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": e.email("nobody")}, idem(key)), http.StatusAccepted, "")

	// Forgot-password retried with the same key sends one e-mail.
	fk := e.key("forgot-key")
	// (The 60 s cooldown would also limit mails; the replay header proves the
	// retries never ran.)
	for i := range 3 {
		r := e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": e.email("idem")}, idem(fk))
		expect(t, r, http.StatusAccepted, "")
		if replayed := r.header.Get("Idempotent-Replayed") == "true"; replayed != (i > 0) {
			t.Fatalf("attempt %d replayed=%v", i, replayed)
		}
	}
	if n := e.mailCount(mail.KindPasswordReset, "idem"); n != 1 {
		t.Fatalf("%d reset mails", n)
	}

	// Client errors are replayed too (the request was understood).
	bad := map[string]string{"email": "not-an-email", "password": "x", "full_name": ""}
	bk := e.key("bad-request-key")
	b1 := e.do("POST", "/v1/auth/signup", bad, idem(bk))
	expect(t, b1, http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	if b2 := e.do("POST", "/v1/auth/signup", bad, idem(bk)); b2.header.Get("Idempotent-Replayed") != "true" || b2.status != 400 {
		t.Fatalf("400 not replayed: %d %v", b2.status, b2.header)
	}

	// Malformed keys.
	for _, k := range []string{"short", strings.Repeat("x", 129), "has space in it......"} {
		expect(t, e.do("POST", "/v1/auth/signup", body, idem(k)), http.StatusBadRequest, "REQUEST_VALIDATION_FAILED")
	}
	// No key: plain, non-idempotent behaviour.
	expect(t, e.do("POST", "/v1/auth/resend-verification", map[string]string{"email": e.email("idem")}, nil), http.StatusAccepted, "")
}

// While the first request with a key is running, a retry is told so.
func TestIdempotencyInProgress(t *testing.T) {
	e := newMFAEnv(t)
	key := e.key("inflight-key")
	// Simulate a request still in flight: a record with no response yet.
	if _, err := e.pool.Exec(context.Background(), `INSERT INTO idempotency_records (id, scope_key, idempotency_key, request_hash, expires_at)
		VALUES (gen_random_uuid(), 'forgotPassword', $1, decode(repeat('00', 32), 'hex'), now() + interval '1 hour')`, key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.pool.Exec(context.Background(), `DELETE FROM idempotency_records WHERE idempotency_key = $1`, key)
	})
	expect(t, e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": e.email("x")}, idem(key)), http.StatusConflict, "")

	// Concurrent identical requests: exactly one runs.
	ck := e.key("concurrent-key")
	expect(t, e.signup("conc", "conc-password-123"), http.StatusAccepted, "")
	var wg sync.WaitGroup
	replies := make([]reply, 5)
	for i := range replies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replies[i] = e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": e.email("conc")}, idem(ck))
		}()
	}
	wg.Wait()
	codes, fresh := make([]int, len(replies)), 0
	for i, r := range replies {
		codes[i] = r.status
		if r.status == http.StatusAccepted && r.header.Get("Idempotent-Replayed") != "true" {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatalf("%d requests ran (codes %v)", fresh, codes)
	}
	if n := e.mailCount(mail.KindPasswordReset, "conc"); n != 1 {
		t.Fatalf("%d reset mails from concurrent retries (codes %v)", n, codes)
	}
	for _, c := range codes {
		if c != http.StatusAccepted && c != http.StatusConflict {
			t.Fatalf("codes %v", codes)
		}
	}
}

type captureSender struct {
	mu   sync.Mutex
	sent []outbox.Email
}

func (c *captureSender) Send(_ context.Context, m outbox.Email) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, m)
	return nil
}

// Forgot-password through the real outbox and worker, then reset with the
// link from the delivered e-mail.
func TestPasswordResetThroughOutbox(t *testing.T) {
	e := newEnvWith(t, map[string]string{"_MAILER": "outbox", "RATE_LIMIT_AUTH_PER_MINUTE": "1000"})
	expect(t, e.signup("ob", "outbox-password-1"), http.StatusAccepted, "")
	expect(t, e.do("POST", "/v1/auth/forgot-password", map[string]string{"email": e.email("ob")}, nil), http.StatusAccepted, "")

	s := &captureSender{}
	w := outbox.NewWorker(e.pool, e.keys, s, outbox.WorkerConfig{
		BatchSize: 50, Lease: time.Minute, SendTimeout: time.Second, MaxAttempts: 3,
		BackoffBase: time.Second, BackoffMax: time.Minute, PublicURL: "https://app.example.test",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for {
		n, err := w.RunOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	var link string
	s.mu.Lock()
	for _, m := range s.sent {
		if m.To == e.email("ob") && strings.Contains(m.Text, "/reset-password?token=") {
			link = m.Text[strings.Index(m.Text, "https://"):]
			link = strings.Fields(link)[0]
		}
	}
	s.mu.Unlock()
	if link == "" {
		t.Fatal("no reset e-mail delivered")
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("POST", "/v1/auth/reset-password", map[string]string{"token": u.Query().Get("token"), "new_password": "after-outbox-123"}, nil), http.StatusNoContent, "")
	e.session("ob", "after-outbox-123", "mobile")
}

// key returns an Idempotency-Key unique to this test run and removes the
// stored records when the test ends.
func (e *env) key(name string) string {
	e.t.Helper()
	run := strings.SplitN(e.domain, ".", 2)[0]
	k := name + "-" + run
	e.t.Cleanup(func() {
		_, _ = e.pool.Exec(context.Background(), `DELETE FROM idempotency_records WHERE idempotency_key = $1`, k)
	})
	return k
}
