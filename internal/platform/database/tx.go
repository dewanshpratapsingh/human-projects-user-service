package database

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Beginner starts transactions. *pgxpool.Pool, *pgxpool.Conn and *pgx.Conn
// all satisfy it.
type Beginner interface {
	BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
}

// TxOptions controls a transaction. The zero value is a read-write
// transaction at the server default isolation (READ COMMITTED), no retries.
type TxOptions struct {
	IsoLevel pgx.TxIsoLevel
	ReadOnly bool
	// MaxRetries re-runs fn after a serialization failure (40001) or
	// deadlock (40P01). Only opt in when fn has no side effects outside the
	// database: it may run up to MaxRetries+1 times.
	MaxRetries int
}

// ErrNestedTx is returned when WithTx is called with a context that is
// already inside a WithTx callback. Pass the existing pgx.Tx down instead.
var ErrNestedTx = errors.New("database: nested transaction not allowed")

type txCtxKey struct{}

// InTx reports whether ctx was handed out by WithTx.
func InTx(ctx context.Context) bool {
	v, _ := ctx.Value(txCtxKey{}).(bool)
	return v
}

const (
	rollbackTimeout = 5 * time.Second
	retryBaseDelay  = 10 * time.Millisecond
	retryMaxDelay   = 250 * time.Millisecond
)

// WithTx runs fn inside a transaction. It commits when fn returns nil and
// rolls back when fn returns an error or panics (the panic is re-raised).
// Rollback runs even if ctx is already cancelled. The ctx passed to fn is
// marked so that a nested WithTx call fails with ErrNestedTx.
func WithTx(ctx context.Context, db Beginner, opts TxOptions, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if InTx(ctx) {
		return ErrNestedTx
	}
	if opts.MaxRetries < 0 {
		opts.MaxRetries = 0
	}

	for attempt := 0; ; attempt++ {
		err := runTx(ctx, db, opts, fn)
		if err == nil {
			return nil
		}
		if attempt >= opts.MaxRetries || !IsRetryable(err) || ctx.Err() != nil {
			return err
		}
		if waitErr := sleepCtx(ctx, backoff(attempt)); waitErr != nil {
			return errors.Join(err, waitErr)
		}
	}
}

func runTx(ctx context.Context, db Beginner, opts TxOptions, fn func(context.Context, pgx.Tx) error) (err error) {
	access := pgx.ReadWrite
	if opts.ReadOnly {
		access = pgx.ReadOnly
	}
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: opts.IsoLevel, AccessMode: access})
	if err != nil {
		return fmt.Errorf("database: begin: %w", err)
	}

	defer func() {
		if p := recover(); p != nil {
			_ = rollback(ctx, tx)
			panic(p)
		}
		if err != nil {
			if rbErr := rollback(ctx, tx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
				err = errors.Join(err, fmt.Errorf("database: rollback: %w", rbErr))
			}
		}
	}()

	if err = fn(context.WithValue(ctx, txCtxKey{}, true), tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("database: commit: %w", err)
	}
	return nil
}

// rollback uses a context detached from cancellation so a cancelled request
// still releases its locks promptly.
func rollback(ctx context.Context, tx pgx.Tx) error {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	return tx.Rollback(rctx)
}

// PostgreSQL error codes treated as safely retryable.
const (
	CodeSerializationFailure = "40001"
	CodeDeadlockDetected     = "40P01"
)

// IsRetryable reports whether err is a serialization failure or deadlock.
func IsRetryable(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return pgErr.Code == CodeSerializationFailure || pgErr.Code == CodeDeadlockDetected
}

// backoff returns exponential delay with full jitter.
func backoff(attempt int) time.Duration {
	d := retryBaseDelay << attempt
	if d <= 0 || d > retryMaxDelay {
		d = retryMaxDelay
	}
	return time.Duration(rand.Int64N(int64(d))) + time.Millisecond //nolint:gosec // retry jitter, not a secret
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
