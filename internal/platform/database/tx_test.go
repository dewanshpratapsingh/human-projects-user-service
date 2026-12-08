package database

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// fakeTx implements pgx.Tx for the methods WithTx uses; anything else
// panics through the nil embedded interface, which would fail the test.
type fakeTx struct {
	pgx.Tx
	commitErr  error
	committed  bool
	rolledBack bool
}

func (f *fakeTx) Commit(context.Context) error {
	if f.committed || f.rolledBack {
		return pgx.ErrTxClosed
	}
	if f.commitErr != nil {
		f.rolledBack = true // a failed commit ends the transaction
		return f.commitErr
	}
	f.committed = true
	return nil
}

func (f *fakeTx) Rollback(context.Context) error {
	if f.committed || f.rolledBack {
		return pgx.ErrTxClosed
	}
	f.rolledBack = true
	return nil
}

type fakeDB struct {
	txs        []*fakeTx
	beginErr   error
	commitErrs []error // per attempt
	gotOpts    []pgx.TxOptions
}

func (d *fakeDB) BeginTx(_ context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	d.gotOpts = append(d.gotOpts, opts)
	if d.beginErr != nil {
		return nil, d.beginErr
	}
	tx := &fakeTx{}
	if i := len(d.txs); i < len(d.commitErrs) {
		tx.commitErr = d.commitErrs[i]
	}
	d.txs = append(d.txs, tx)
	return tx, nil
}

var errBoom = errors.New("boom")

func serializationErr() error { return &pgconn.PgError{Code: CodeSerializationFailure} }

func TestWithTxCommits(t *testing.T) {
	db := &fakeDB{}
	err := WithTx(context.Background(), db, TxOptions{}, func(ctx context.Context, _ pgx.Tx) error {
		if !InTx(ctx) {
			t.Error("callback ctx not marked as in-transaction")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(db.txs) != 1 || !db.txs[0].committed || db.txs[0].rolledBack {
		t.Fatalf("want one committed tx, got %+v", db.txs)
	}
}

func TestWithTxRollsBackOnError(t *testing.T) {
	db := &fakeDB{}
	err := WithTx(context.Background(), db, TxOptions{}, func(context.Context, pgx.Tx) error { return errBoom })
	if !errors.Is(err, errBoom) {
		t.Fatalf("err = %v, want boom", err)
	}
	if db.txs[0].committed || !db.txs[0].rolledBack {
		t.Fatal("expected rollback, no commit")
	}
}

func TestWithTxRollsBackAndRepanics(t *testing.T) {
	db := &fakeDB{}
	defer func() {
		if r := recover(); r != "kaboom" {
			t.Fatalf("recovered %v, want kaboom", r)
		}
		if !db.txs[0].rolledBack || db.txs[0].committed {
			t.Fatal("panic did not roll back")
		}
	}()
	_ = WithTx(context.Background(), db, TxOptions{}, func(context.Context, pgx.Tx) error { panic("kaboom") })
	t.Fatal("panic was swallowed")
}

func TestWithTxRejectsNesting(t *testing.T) {
	db := &fakeDB{}
	var inner error
	err := WithTx(context.Background(), db, TxOptions{}, func(ctx context.Context, _ pgx.Tx) error {
		inner = WithTx(ctx, db, TxOptions{}, func(context.Context, pgx.Tx) error { return nil })
		return inner
	})
	if !errors.Is(inner, ErrNestedTx) || !errors.Is(err, ErrNestedTx) {
		t.Fatalf("inner=%v outer=%v, want ErrNestedTx", inner, err)
	}
	if len(db.txs) != 1 {
		t.Fatalf("nested call began a transaction: %d txs", len(db.txs))
	}
}

func TestWithTxBeginError(t *testing.T) {
	db := &fakeDB{beginErr: errBoom}
	called := false
	err := WithTx(context.Background(), db, TxOptions{}, func(context.Context, pgx.Tx) error { called = true; return nil })
	if !errors.Is(err, errBoom) || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

func TestWithTxPassesOptions(t *testing.T) {
	db := &fakeDB{}
	_ = WithTx(context.Background(), db, TxOptions{IsoLevel: pgx.Serializable, ReadOnly: true},
		func(context.Context, pgx.Tx) error { return nil })
	got := db.gotOpts[0]
	if got.IsoLevel != pgx.Serializable || got.AccessMode != pgx.ReadOnly {
		t.Fatalf("options not passed through: %+v", got)
	}
}

func TestWithTxRetriesSerializationFailure(t *testing.T) {
	db := &fakeDB{}
	calls := 0
	err := WithTx(context.Background(), db, TxOptions{MaxRetries: 3}, func(context.Context, pgx.Tx) error {
		calls++
		if calls < 3 {
			return serializationErr()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(db.txs) != 3 || !db.txs[2].committed {
		t.Fatalf("calls=%d txs=%d", calls, len(db.txs))
	}
	for _, tx := range db.txs[:2] {
		if !tx.rolledBack {
			t.Fatal("failed attempt not rolled back")
		}
	}
}

func TestWithTxRetriesFailedCommit(t *testing.T) {
	db := &fakeDB{commitErrs: []error{&pgconn.PgError{Code: CodeDeadlockDetected}}}
	err := WithTx(context.Background(), db, TxOptions{MaxRetries: 1}, func(context.Context, pgx.Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(db.txs) != 2 || !db.txs[1].committed {
		t.Fatalf("commit failure not retried: %d txs", len(db.txs))
	}
}

func TestWithTxNoRetryByDefault(t *testing.T) {
	db := &fakeDB{}
	err := WithTx(context.Background(), db, TxOptions{}, func(context.Context, pgx.Tx) error { return serializationErr() })
	if !IsRetryable(err) || len(db.txs) != 1 {
		t.Fatalf("err=%v txs=%d", err, len(db.txs))
	}
}

func TestWithTxNoRetryForOtherErrors(t *testing.T) {
	db := &fakeDB{}
	err := WithTx(context.Background(), db, TxOptions{MaxRetries: 5}, func(context.Context, pgx.Tx) error {
		return &pgconn.PgError{Code: "23505"} // unique_violation
	})
	if err == nil || len(db.txs) != 1 {
		t.Fatalf("non-retryable error retried: txs=%d", len(db.txs))
	}
}

func TestWithTxRetriesExhausted(t *testing.T) {
	db := &fakeDB{}
	err := WithTx(context.Background(), db, TxOptions{MaxRetries: 2}, func(context.Context, pgx.Tx) error { return serializationErr() })
	if !IsRetryable(err) || len(db.txs) != 3 {
		t.Fatalf("err=%v txs=%d, want 3 attempts", err, len(db.txs))
	}
}

func TestWithTxStopsRetryingWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	db := &fakeDB{}
	err := WithTx(ctx, db, TxOptions{MaxRetries: 10}, func(context.Context, pgx.Tx) error {
		cancel()
		return serializationErr()
	})
	if err == nil || len(db.txs) != 1 {
		t.Fatalf("retried after cancellation: txs=%d", len(db.txs))
	}
}

func TestBackoffBounded(t *testing.T) {
	for attempt := range 100 {
		if d := backoff(attempt); d <= 0 || d > retryMaxDelay+1e6 {
			t.Fatalf("backoff(%d) = %v", attempt, d)
		}
	}
}
