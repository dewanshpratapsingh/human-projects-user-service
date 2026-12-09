// Package ratelimit implements GCRA (generic cell rate algorithm) limiting:
// a distributed limiter in Redis shared by every API instance, a bounded
// in-process limiter, and Fallback, which serves from the local limiter
// while Redis is unavailable.
//
// GCRA keeps one timestamp per key (the theoretical arrival time), allows
// Burst requests at once and then one every Period/Rate. Unlike fixed
// windows it has no boundary bursts, and unlike sliding logs it is O(1).
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Limit is Rate requests per Period with up to Burst at once.
type Limit struct {
	Rate   int
	Period time.Duration
	Burst  int
}

// PerMinute returns n per minute with a burst of n.
func PerMinute(n int) Limit { return Limit{Rate: n, Period: time.Minute, Burst: n} }

// Valid reports whether l can be enforced.
func (l Limit) Valid() bool {
	return l.Rate > 0 && l.Burst > 0 && l.Period >= time.Millisecond && l.Period/time.Duration(l.Rate) > 0
}

func (l Limit) emission() time.Duration  { return l.Period / time.Duration(l.Rate) }
func (l Limit) tolerance() time.Duration { return l.emission() * time.Duration(l.Burst) }

// Result is one limiting decision.
type Result struct {
	Allowed    bool
	Limit      int           // the burst size, reported as RateLimit-Limit
	Remaining  int           // requests left right now
	RetryAfter time.Duration // when denied: wait at least this long
	ResetAfter time.Duration // until the bucket is full again
	Degraded   bool          // decided by the local fallback, not Redis
}

// Limiter decides whether a request identified by key may proceed.
type Limiter interface {
	Allow(ctx context.Context, key string, l Limit) (Result, error)
}

// ErrExhausted means the local limiter has no room to track another key.
var ErrExhausted = errors.New("ratelimit: local limiter exhausted")

var errInvalidLimit = errors.New("ratelimit: invalid limit")

// gcra applies one request at now to the stored theoretical arrival time
// (zero = unseen). It returns the decision and the new TAT to store (zero
// when denied, nothing changes).
func gcra(tat, now time.Time, l Limit) (Result, time.Time) {
	if tat.Before(now) {
		tat = now
	}
	em, tol := l.emission(), l.tolerance()
	newTAT := tat.Add(em)
	allowAt := newTAT.Add(-tol)
	if now.Before(allowAt) {
		return Result{Limit: l.Burst, RetryAfter: allowAt.Sub(now), ResetAfter: tat.Sub(now)}, time.Time{}
	}
	return Result{
		Allowed:    true,
		Limit:      l.Burst,
		Remaining:  int((tol - newTAT.Sub(now)) / em),
		ResetAfter: newTAT.Sub(now),
	}, newTAT
}

func checkLimit(l Limit) error {
	if !l.Valid() {
		return fmt.Errorf("%w: %+v", errInvalidLimit, l)
	}
	return nil
}
