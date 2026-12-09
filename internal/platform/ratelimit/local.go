package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Local is an in-process GCRA limiter holding at most maxKeys keys, so an
// attacker rotating keys cannot grow memory without bound. When it is full
// and no key has expired, Allow returns ErrExhausted and the caller decides
// whether to fail open or closed.
type Local struct {
	mu      sync.Mutex
	maxKeys int
	tats    map[string]time.Time
	now     func() time.Time
}

// NewLocal returns a local limiter tracking up to maxKeys keys.
func NewLocal(maxKeys int) *Local {
	if maxKeys < 1 {
		maxKeys = 1
	}
	return &Local{maxKeys: maxKeys, tats: make(map[string]time.Time), now: time.Now}
}

// SetClock replaces the time source. Tests only.
func (l *Local) SetClock(now func() time.Time) { l.now = now }

// Allow implements Limiter.
func (l *Local) Allow(_ context.Context, key string, lim Limit) (Result, error) {
	if err := checkLimit(lim); err != nil {
		return Result{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	tat, seen := l.tats[key]
	if !seen && len(l.tats) >= l.maxKeys {
		l.sweep(now)
		if len(l.tats) >= l.maxKeys {
			return Result{}, ErrExhausted
		}
	}
	res, newTAT := gcra(tat, now, lim)
	if res.Allowed {
		l.tats[key] = newTAT
	}
	return res, nil
}

// sweep drops keys whose bucket is full again (TAT in the past): they are
// indistinguishable from unseen keys. Caller holds mu.
func (l *Local) sweep(now time.Time) {
	for k, tat := range l.tats {
		if !tat.After(now) {
			delete(l.tats, k)
		}
	}
}
