package middleware_test

// Revocation contract (docs/ARCHITECTURE.md): a change committed before a
// request starts is honoured by that request.
//
//	role removed / required scope removed                  -> 403
//	session revoked, logout-all, disabled, deleted, reset  -> 401
//
// Every case runs with the Redis scope cache (warmed first, so a stale
// entry would be served if the cache were keyed wrongly) and without Redis.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"backend/internal/auth"
	"backend/internal/middleware"
	"backend/internal/platform/database"
	"backend/internal/platform/testenv"
	"backend/internal/rbac"
	"backend/internal/store"
)

var (
	roleAdmin = uuid.MustParse("01900000-0000-7000-8000-000000000002")
	roleUser  = uuid.MustParse("01900000-0000-7000-8000-000000000003")
)

const (
	probeScope = "users:read"
	fakeHash   = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
)

type revEnv struct {
	t        *testing.T
	pool     *pgxpool.Pool
	q        *store.Queries
	sessions *auth.Sessions
	handler  http.Handler
	guard    *middleware.Guard
	domain   string
	n        int
}

func newRevEnv(t *testing.T, withRedis bool) *revEnv {
	t.Helper()
	testenv.LockSchema(t, false)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	var rdb *redis.Client
	if withRedis {
		opt, err := redis.ParseURL(testenv.RedisURL(t))
		if err != nil {
			t.Fatal(err)
		}
		rdb = redis.NewClient(opt)
		t.Cleanup(func() { _ = rdb.Close() })
	}

	keys, err := auth.GenerateKeyring("rev")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := auth.NewTokenService(keys, auth.TokenConfig{
		Issuer: "test", AccessAudience: "api", RefreshAudience: "refresh", MFAAudience: "mfa",
		AccessTTL: 10 * time.Minute, RefreshTTL: time.Hour, MFAChallengeTTL: 5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	resolver := rbac.NewScopeResolver(pool, rdb, log, rbac.ResolverOptions{})
	guard := middleware.NewGuard(middleware.Authenticate(tokens, pool), rbac.NewAuthorizer(pool, resolver))

	r := chi.NewRouter()
	r.With(guard.Policy(rbac.Policy{Operation: "probe", Access: rbac.Scoped, Scopes: []rbac.Scope{probeScope}})).
		Get("/probe", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	domain := testenv.UniqueDomain(t)
	e := &revEnv{t: t, pool: pool, q: store.New(pool), sessions: auth.NewSessions(pool, tokens), handler: r, guard: guard, domain: domain}
	// Cleanups run last-in first-out: users (and their role links) go
	// before the roles this test created.
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(),
			`DELETE FROM role_scopes WHERE role_id IN (SELECT id FROM roles WHERE name LIKE $1)`, rolePrefix(domain)+"%")
		_, _ = pool.Exec(context.Background(), `DELETE FROM roles WHERE name LIKE $1`, rolePrefix(domain)+"%")
	})
	testenv.CleanupUsers(t, domain)
	return e
}

// with returns a copy of e reporting failures on t (a subtest).
func (e *revEnv) with(t *testing.T) *revEnv { c := *e; c.t = t; return &c }

func rolePrefix(domain string) string { return "test_" + strings.SplitN(domain, ".", 2)[0] + "_" }

// newUser creates an active user holding roleIDs and signs them in.
func (e *revEnv) newUser(roleIDs ...uuid.UUID) (uuid.UUID, auth.TokenPair) {
	e.t.Helper()
	ctx := context.Background()
	e.n++
	u, err := e.q.CreateUser(ctx, store.CreateUserParams{
		ID: uuid.Must(uuid.NewV7()), Email: "u" + uuid.NewString()[:8] + "@" + e.domain,
		PasswordHash: fakeHash, FullName: "Rev Test",
	})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, id := range roleIDs {
		if err := e.q.AssignRole(ctx, store.AssignRoleParams{UserID: u.ID, RoleID: id}); err != nil {
			e.t.Fatal(err)
		}
	}
	pair, err := e.sessions.Start(ctx, u.ID, auth.ClientInfo{Type: auth.ClientMobile})
	if err != nil {
		e.t.Fatal(err)
	}
	return u.ID, pair
}

// newRole creates a non-system role granting scopes.
func (e *revEnv) newRole(scopes ...string) uuid.UUID {
	e.t.Helper()
	ctx := context.Background()
	role, err := e.q.CreateRole(ctx, store.CreateRoleParams{ID: uuid.Must(uuid.NewV7()), Name: rolePrefix(e.domain) + uuid.NewString()[:8]})
	if err != nil {
		e.t.Fatal(err)
	}
	rows, err := e.q.GetScopesByNames(ctx, scopes)
	if err != nil || len(rows) != len(scopes) {
		e.t.Fatalf("scopes %v: %v", scopes, err)
	}
	ids := make([]uuid.UUID, len(rows))
	for i, s := range rows {
		ids[i] = s.ID
	}
	if err := e.q.InsertRoleScopes(ctx, store.InsertRoleScopesParams{RoleID: role.ID, ScopeIds: ids}); err != nil {
		e.t.Fatal(err)
	}
	return role.ID
}

func (e *revEnv) probe(access string) (int, string) {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (e *revEnv) expect(access string, status int, code string) {
	e.t.Helper()
	got, body := e.probe(access)
	if got != status || (code != "" && !strings.Contains(body, `"code":"`+code+`"`)) {
		e.t.Fatalf("want %d %s, got %d %s", status, code, got, body)
	}
}

// tx runs fn in a committed transaction, as the services do.
func (e *revEnv) tx(fn func(q *store.Queries) error) {
	e.t.Helper()
	err := database.WithTx(context.Background(), e.pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		return fn(store.New(tx))
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func TestRevocationContract(t *testing.T) {
	for _, withRedis := range []bool{true, false} {
		name := "postgres_only"
		if withRedis {
			name = "redis_cache"
		}
		t.Run(name, func(t *testing.T) {
			e := newRevEnv(t, withRedis)
			ctx := context.Background()

			cases := []struct {
				name   string
				roles  func(e *revEnv) []uuid.UUID
				revoke func(e *revEnv, userID uuid.UUID, pair auth.TokenPair, roles []uuid.UUID)
				status int
				code   string
			}{
				{
					name:  "role removed",
					roles: func(e *revEnv) []uuid.UUID { return []uuid.UUID{roleAdmin, roleUser} },
					revoke: func(e *revEnv, id uuid.UUID, _ auth.TokenPair, _ []uuid.UUID) {
						e.tx(func(q *store.Queries) error {
							if err := q.DeleteUserRoles(ctx, id); err != nil {
								return err
							}
							if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: id, RoleID: roleUser}); err != nil {
								return err
							}
							_, err := q.IncrementAuthorizationVersion(ctx, id)
							return err
						})
					},
					status: http.StatusForbidden, code: "RBAC_INSUFFICIENT_SCOPE",
				},
				{
					name:  "required scope removed from role",
					roles: func(e *revEnv) []uuid.UUID { return []uuid.UUID{e.newRole(probeScope, "audit:read")} },
					revoke: func(e *revEnv, _ uuid.UUID, _ auth.TokenPair, roles []uuid.UUID) {
						e.tx(func(q *store.Queries) error {
							if err := q.DeleteRoleScopes(ctx, roles[0]); err != nil {
								return err
							}
							rows, err := q.GetScopesByNames(ctx, []string{"audit:read"})
							if err != nil {
								return err
							}
							if err := q.InsertRoleScopes(ctx, store.InsertRoleScopesParams{RoleID: roles[0], ScopeIds: []uuid.UUID{rows[0].ID}}); err != nil {
								return err
							}
							holders, err := q.ListRoleHolderIDs(ctx, roles[0])
							if err != nil {
								return err
							}
							if _, err := q.LockUsersForUpdate(ctx, holders); err != nil {
								return err
							}
							_, err = q.IncrementAuthorizationVersionForUsers(ctx, holders)
							return err
						})
					},
					status: http.StatusForbidden, code: "RBAC_INSUFFICIENT_SCOPE",
				},
				{
					name:  "session revoked",
					roles: func(e *revEnv) []uuid.UUID { return []uuid.UUID{roleAdmin} },
					revoke: func(e *revEnv, id uuid.UUID, p auth.TokenPair, _ []uuid.UUID) {
						if err := e.sessions.Logout(ctx, id, p.SessionID); err != nil {
							e.t.Fatal(err)
						}
					},
					status: http.StatusUnauthorized, code: "AUTH_SESSION_REVOKED",
				},
				{
					name:  "logout all",
					roles: func(e *revEnv) []uuid.UUID { return []uuid.UUID{roleAdmin} },
					revoke: func(e *revEnv, id uuid.UUID, _ auth.TokenPair, _ []uuid.UUID) {
						if err := e.sessions.LogoutAll(ctx, id); err != nil {
							e.t.Fatal(err)
						}
					},
					status: http.StatusUnauthorized, code: "AUTH_SESSION_REVOKED",
				},
				{
					name:  "user disabled",
					roles: func(e *revEnv) []uuid.UUID { return []uuid.UUID{roleAdmin} },
					revoke: func(e *revEnv, id uuid.UUID, _ auth.TokenPair, _ []uuid.UUID) {
						e.tx(func(q *store.Queries) error {
							u, err := q.GetUserByIDForUpdate(ctx, id)
							if err != nil {
								return err
							}
							_, err = q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{ID: id, Status: "disabled", ExpectedRowVersion: u.RowVersion})
							return err
						})
					},
					status: http.StatusUnauthorized, code: "AUTH_SESSION_REVOKED",
				},
				{
					name:  "user deleted",
					roles: func(e *revEnv) []uuid.UUID { return []uuid.UUID{roleAdmin} },
					revoke: func(e *revEnv, id uuid.UUID, _ auth.TokenPair, _ []uuid.UUID) {
						e.tx(func(q *store.Queries) error { _, err := q.SoftDeleteUser(ctx, id); return err })
					},
					status: http.StatusUnauthorized, code: "AUTH_SESSION_REVOKED",
				},
				{
					name:  "password reset",
					roles: func(e *revEnv) []uuid.UUID { return []uuid.UUID{roleAdmin} },
					revoke: func(e *revEnv, id uuid.UUID, _ auth.TokenPair, _ []uuid.UUID) {
						e.tx(func(q *store.Queries) error {
							return q.UpdateUserPassword(ctx, store.UpdateUserPasswordParams{ID: id, PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$bmV3c2FsdG5ld3NhbHQ$bmV3aGFzaG5ld2hhc2huZXdoYXNobmV3aGFzaG5ldw"})
						})
					},
					status: http.StatusUnauthorized, code: "AUTH_SESSION_REVOKED",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					e := e.with(t)
					roles := tc.roles(e)
					id, pair := e.newUser(roles...)
					// Twice: the second request is served from the cache when Redis is on.
					e.expect(pair.AccessToken, http.StatusNoContent, "")
					e.expect(pair.AccessToken, http.StatusNoContent, "")
					tc.revoke(e, id, pair, roles)
					e.expect(pair.AccessToken, tc.status, tc.code)
				})
			}

			t.Run("missing scope is denied by default", func(t *testing.T) {
				e := e.with(t)
				_, pair := e.newUser(roleUser)
				e.expect(pair.AccessToken, http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
			})
			t.Run("role granted takes effect on the next request", func(t *testing.T) {
				e := e.with(t)
				id, pair := e.newUser(roleUser)
				e.expect(pair.AccessToken, http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
				e.tx(func(q *store.Queries) error {
					if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: id, RoleID: roleAdmin}); err != nil {
						return err
					}
					_, err := q.IncrementAuthorizationVersion(ctx, id)
					return err
				})
				e.expect(pair.AccessToken, http.StatusNoContent, "")
			})
		})
	}
}

// A stale cache entry under an old version is never read: the key carries
// the database authorization_version checked on this request.
func TestScopeCacheIsKeyedByAuthorizationVersion(t *testing.T) {
	e := newRevEnv(t, true)
	ctx := context.Background()
	id, pair := e.newUser(roleUser)

	opt, _ := redis.ParseURL(testenv.RedisURL(t))
	rdb := redis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })

	// Plant a forged entry for a version the user is not at.
	st, err := e.q.GetAuthState(ctx, store.GetAuthStateParams{UserID: id, SessionID: pair.SessionID})
	if err != nil {
		t.Fatal(err)
	}
	stale := rbac.CacheKey(id, st.AuthorizationVersion+1)
	if err := rdb.Set(ctx, stale, `["users:read"]`, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rdb.Del(context.Background(), stale) })
	e.expect(pair.AccessToken, http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")

	// A corrupt entry at the current version is ignored and rebuilt from PostgreSQL.
	cur := rbac.CacheKey(id, st.AuthorizationVersion)
	if err := rdb.Set(ctx, cur, `not json`, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rdb.Del(context.Background(), cur) })
	e.expect(pair.AccessToken, http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE")
	if v, _ := rdb.Get(ctx, cur).Result(); v == "not json" {
		t.Fatal("corrupt cache entry was not replaced")
	}
}

// Redis being unreachable never changes an authorization decision.
func TestScopeResolutionWithRedisDown(t *testing.T) {
	testenv.LockSchema(t, false)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	dead := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 50 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = dead.Close() })
	res := rbac.NewScopeResolver(pool, dead, slog.New(slog.NewTextHandler(io.Discard, nil)), rbac.ResolverOptions{})

	domain := testenv.UniqueDomain(t)
	testenv.CleanupUsers(t, domain)
	q := store.New(pool)
	u, err := q.CreateUser(ctx, store.CreateUserParams{ID: uuid.Must(uuid.NewV7()), Email: "down@" + domain, PasswordHash: fakeHash, FullName: "Down"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: u.ID, RoleID: roleAdmin}); err != nil {
		t.Fatal(err)
	}
	set, err := res.Scopes(ctx, u.ID, u.AuthorizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Has("users:read") || set.Has("roles:create") {
		t.Fatalf("admin scopes wrong: %v", set.Names())
	}
}
