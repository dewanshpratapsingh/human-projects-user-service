// Package rbac resolves and evaluates permissions: users → user_roles →
// roles → role_scopes → scopes. PostgreSQL is authoritative; Redis holds a
// cache keyed by the user's authorization_version, so a permission change
// (which bumps the version in the same transaction) can never be served
// from a stale entry.
package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"backend/internal/platform/database"
	"backend/internal/platform/metrics"
	"backend/internal/store"
)

// ScopeSet is a user's effective scopes.
type ScopeSet map[string]struct{}

// Has reports whether s contains scope.
func (s ScopeSet) Has(scope string) bool { _, ok := s[scope]; return ok }

// Names returns the scopes sorted.
func (s ScopeSet) Names() []string {
	out := make([]string, 0, len(s))
	for n := range s {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// DB is what the resolver needs from the database handle.
type DB interface {
	database.Beginner
	store.DBTX
}

// ResolverOptions tunes the cache. Zero values use the defaults.
type ResolverOptions struct {
	TTL          time.Duration // default 10m: bounds memory, not correctness
	Metrics      *metrics.Metrics
	RedisTimeout time.Duration // default 50ms
}

// ScopeResolver returns a user's effective scopes at a given
// authorization_version.
type ScopeResolver struct {
	db        DB
	rdb       *redis.Client // nil = no cache
	log       *slog.Logger
	opts      ResolverOptions
	lastWarnN atomic.Int64
}

// NewScopeResolver returns a resolver. rdb may be nil.
func NewScopeResolver(db DB, rdb *redis.Client, log *slog.Logger, opts ResolverOptions) *ScopeResolver {
	if opts.TTL <= 0 {
		opts.TTL = 10 * time.Minute
	}
	if opts.RedisTimeout <= 0 {
		opts.RedisTimeout = 50 * time.Millisecond
	}
	return &ScopeResolver{db: db, rdb: rdb, log: log, opts: opts}
}

// CacheKey is the Redis key for a user's scopes at version av.
func CacheKey(userID uuid.UUID, av int64) string {
	return "authorization:" + userID.String() + ":" + strconv.FormatInt(av, 10)
}

// Scopes returns the user's effective scopes. av must be the
// authorization_version read from the database on this request (the
// authentication middleware does that); the token's claim is never used.
//
// Cache miss, corrupt entry or Redis outage fall back to PostgreSQL.
func (r *ScopeResolver) Scopes(ctx context.Context, userID uuid.UUID, av int64) (ScopeSet, error) {
	if set, ok := r.fromCache(ctx, userID, av); ok {
		return set, nil
	}
	dbAV, names, err := r.fromDB(ctx, userID)
	if err != nil {
		return nil, err
	}
	// The snapshot may be newer than the version checked at authentication
	// (a change committed in between): it is cached under its own version
	// and used, because later committed state is the authoritative one.
	r.store(ctx, userID, dbAV, names)
	return toSet(names), nil
}

func (r *ScopeResolver) fromCache(ctx context.Context, userID uuid.UUID, av int64) (ScopeSet, bool) {
	if r.rdb == nil {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, r.opts.RedisTimeout)
	defer cancel()
	raw, err := r.rdb.Get(cctx, CacheKey(userID, av)).Bytes()
	if errors.Is(err, redis.Nil) {
		r.opts.Metrics.ScopeCache("miss")
		return nil, false
	}
	if err != nil {
		r.warn(ctx, "scope cache read failed", err)
		r.opts.Metrics.ScopeCache("error")
		return nil, false
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil {
		r.warn(ctx, "scope cache entry corrupt", err)
		r.opts.Metrics.ScopeCache("error")
		return nil, false
	}
	r.opts.Metrics.ScopeCache("hit")
	return toSet(names), true
}

// fromDB reads the version and the scopes in one REPEATABLE READ snapshot,
// so the pair is consistent: permission changes bump the version in the
// same transaction as the change.
func (r *ScopeResolver) fromDB(ctx context.Context, userID uuid.UUID) (int64, []string, error) {
	var av int64
	var names []string
	err := database.WithTx(ctx, r.db, database.TxOptions{IsoLevel: pgx.RepeatableRead, ReadOnly: true},
		func(ctx context.Context, tx pgx.Tx) error {
			q := store.New(tx)
			v, err := q.GetAuthorizationVersion(ctx, userID)
			if database.IsNoRows(err) {
				return nil // deleted meanwhile: no scopes
			}
			if err != nil {
				return err
			}
			rows, err := q.ListUserScopes(ctx, userID)
			if err != nil {
				return err
			}
			av = v
			names = make([]string, len(rows))
			for i, row := range rows {
				names[i] = row.Name
			}
			return nil
		})
	if err != nil {
		return 0, nil, err
	}
	return av, names, nil
}

func (r *ScopeResolver) store(ctx context.Context, userID uuid.UUID, av int64, names []string) {
	if r.rdb == nil || av == 0 {
		return
	}
	raw, err := json.Marshal(names)
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, r.opts.RedisTimeout)
	defer cancel()
	if err := r.rdb.Set(cctx, CacheKey(userID, av), raw, r.opts.TTL).Err(); err != nil {
		r.warn(ctx, "scope cache write failed", err)
	}
}

// warn logs cache problems at most once every 30 seconds.
func (r *ScopeResolver) warn(ctx context.Context, msg string, err error) {
	now := time.Now().UnixNano()
	last := r.lastWarnN.Load()
	if now-last < int64(30*time.Second) || !r.lastWarnN.CompareAndSwap(last, now) {
		return
	}
	r.log.WarnContext(ctx, msg, slog.String("error", err.Error()))
}

func toSet(names []string) ScopeSet {
	s := make(ScopeSet, len(names))
	for _, n := range names {
		s[n] = struct{}{}
	}
	return s
}
