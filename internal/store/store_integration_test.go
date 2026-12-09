package store_test

// Tests for the queries with real logic in their SQL. Each test runs as the
// application role inside a transaction that is rolled back.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"backend/internal/platform/testenv"
	"backend/internal/store"
)

const testHash = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"

var (
	roleSuperAdmin = uuid.MustParse("01900000-0000-7000-8000-000000000001")
	roleAdmin      = uuid.MustParse("01900000-0000-7000-8000-000000000002")
	roleUser       = uuid.MustParse("01900000-0000-7000-8000-000000000003")
)

// txQueries returns Queries bound to a transaction that is rolled back
// when the test ends.
func txQueries(t *testing.T) (*store.Queries, pgx.Tx) {
	t.Helper()
	testenv.LockSchema(t, false)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback(context.Background()) })
	return store.New(tx), tx
}

func newID(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func createUser(t *testing.T, q *store.Queries, email string) store.User {
	t.Helper()
	u, err := q.CreateUser(context.Background(), store.CreateUserParams{
		ID: newID(t), Email: email, PasswordHash: testHash, FullName: "Test " + email,
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func createSession(t *testing.T, q *store.Queries, userID uuid.UUID) store.AuthSession {
	t.Helper()
	s, err := q.CreateSession(context.Background(), store.CreateSessionParams{
		ID: newID(t), UserID: userID, ClientType: "web", ExpiresAt: time.Now().Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func randomJTI(t *testing.T) string {
	t.Helper()
	return (newID(t).String() + newID(t).String())[:43]
}

func TestAuthStateReflectsRevocation(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	u := createUser(t, q, "state@example.com")
	s := createSession(t, q, u.ID)

	st, err := q.GetAuthState(ctx, store.GetAuthStateParams{UserID: u.ID, SessionID: s.ID})
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "active" || st.TokenVersion != 1 || st.AuthorizationVersion != 1 || st.UserDeleted || st.SessionRevokedAt != nil {
		t.Fatalf("unexpected initial state %+v", st)
	}

	if _, err := q.IncrementTokenVersion(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := q.RevokeSession(ctx, store.RevokeSessionParams{ID: s.ID, UserID: u.ID, Reason: "logout"}); err != nil || n != 1 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	if n, err := q.SoftDeleteUser(ctx, u.ID); err != nil || n != 1 {
		t.Fatalf("soft delete: %d %v", n, err)
	}

	st, err = q.GetAuthState(ctx, store.GetAuthStateParams{UserID: u.ID, SessionID: s.ID})
	if err != nil {
		t.Fatal(err)
	}
	if st.TokenVersion != 3 || st.AuthorizationVersion != 2 || !st.UserDeleted || st.SessionRevokedAt == nil {
		t.Fatalf("revocation not visible: %+v", st)
	}

	// Another user's session never matches.
	other := createUser(t, q, "other@example.com")
	if _, err := q.GetAuthState(ctx, store.GetAuthStateParams{UserID: other.ID, SessionID: s.ID}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-user session lookup: %v", err)
	}
}

func TestRevokeSessionRequiresOwnership(t *testing.T) {
	q, _ := txQueries(t)
	a := createUser(t, q, "a@example.com")
	b := createUser(t, q, "b@example.com")
	s := createSession(t, q, a.ID)
	n, err := q.RevokeSession(context.Background(), store.RevokeSessionParams{ID: s.ID, UserID: b.ID, Reason: "logout"})
	if err != nil || n != 0 {
		t.Fatalf("revoked someone else's session: %d %v", n, err)
	}
}

func TestOptimisticConcurrency(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	u := createUser(t, q, "occ@example.com")

	stale := u.RowVersion
	updated, err := q.UpdateUserFullName(ctx, store.UpdateUserFullNameParams{ID: u.ID, FullName: "New", ExpectedRowVersion: &stale})
	if err != nil || updated.RowVersion != stale+1 {
		t.Fatalf("first update: %+v %v", updated, err)
	}
	if _, err := q.UpdateUserFullName(ctx, store.UpdateUserFullNameParams{ID: u.ID, FullName: "Again", ExpectedRowVersion: &stale}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("stale version accepted: %v", err)
	}
	if _, err := q.UpdateUserFullName(ctx, store.UpdateUserFullNameParams{ID: u.ID, FullName: "Self"}); err != nil {
		t.Fatalf("update without version check: %v", err)
	}

	disabled, err := q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{ID: u.ID, Status: "disabled", ExpectedRowVersion: stale + 2})
	if err != nil {
		t.Fatal(err)
	}
	if disabled.TokenVersion != 2 || disabled.AuthorizationVersion != 2 {
		t.Fatalf("disabling must bump token and authorization versions: %+v", disabled)
	}
}

func TestListUsersKeysetPagination(t *testing.T) {
	q, tx := txQueries(t)
	ctx := context.Background()
	// Other test packages commit users concurrently, so every list call is
	// scoped to a prefix unique to this run instead of assuming an empty table.
	prefix := "pg" + strings.ReplaceAll(newID(t).String()[24:], "-", "")

	var ids []uuid.UUID
	base := time.Now().Add(-time.Hour).UTC()
	for i := range 5 {
		u := createUser(t, q, prefix+string(rune('a'+i))+"@example.com")
		// Two users share a timestamp so the id tie-breaker is exercised.
		ts := base.Add(time.Duration(i/2) * time.Minute)
		if _, err := tx.Exec(ctx, "UPDATE users SET created_at = $1 WHERE id = $2", ts, u.ID); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}

	var got []uuid.UUID
	var cursorAt *time.Time
	var cursorID *uuid.UUID
	for {
		page, err := q.ListUsersNewestFirst(ctx, store.ListUsersNewestFirstParams{
			Q: &prefix, CursorCreatedAt: cursorAt, CursorID: cursorID, PageSize: 2,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range page {
			got = append(got, u.ID)
		}
		if len(page) < 2 {
			break
		}
		last := page[len(page)-1]
		cursorAt, cursorID = &last.CreatedAt, &last.ID
	}
	if len(got) != 5 {
		t.Fatalf("paged %d users, want 5 (duplicates or gaps): %v", len(got), got)
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range got {
		if seen[id] {
			t.Fatalf("user %s returned twice", id)
		}
		seen[id] = true
	}

	asc, err := q.ListUsersOldestFirst(ctx, store.ListUsersOldestFirstParams{Q: &prefix, PageSize: 10})
	if err != nil || len(asc) != 5 {
		t.Fatalf("oldest-first: %d rows, %v", len(asc), err)
	}
	for i := range asc {
		if asc[i].ID != got[len(got)-1-i] {
			t.Fatal("oldest-first is not the reverse of newest-first")
		}
	}

	// Filters.
	if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: ids[0], RoleID: roleAdmin}); err != nil {
		t.Fatal(err)
	}
	role := "admin"
	admins, err := q.ListUsersNewestFirst(ctx, store.ListUsersNewestFirstParams{Q: &prefix, Role: &role, PageSize: 10})
	if err != nil || len(admins) != 1 || admins[0].ID != ids[0] {
		t.Fatalf("role filter: %v %v", admins, err)
	}
	upper := strings.ToUpper(prefix + "c")
	byPrefix, err := q.ListUsersNewestFirst(ctx, store.ListUsersNewestFirstParams{Q: &upper, PageSize: 10})
	if err != nil || len(byPrefix) != 1 || byPrefix[0].ID != ids[2] {
		t.Fatalf("case-insensitive prefix filter: %v %v", byPrefix, err)
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	u := createUser(t, q, "rot@example.com")
	s := createSession(t, q, u.ID)
	exp := time.Now().Add(24 * time.Hour)

	t1, err := q.CreateRefreshToken(ctx, store.CreateRefreshTokenParams{ID: newID(t), JTI: randomJTI(t), UserID: u.ID, SessionID: s.ID, FamilyID: s.ID, ExpiresAt: exp})
	if err != nil {
		t.Fatal(err)
	}
	locked, err := q.GetRefreshTokenByJTIForUpdate(ctx, t1.JTI)
	if err != nil || locked.ID != t1.ID {
		t.Fatalf("lock by jti: %v", err)
	}
	t2, err := q.CreateRefreshToken(ctx, store.CreateRefreshTokenParams{ID: newID(t), JTI: randomJTI(t), UserID: u.ID, SessionID: s.ID, FamilyID: s.ID, ExpiresAt: exp})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := q.RotateRefreshToken(ctx, store.RotateRefreshTokenParams{ID: t1.ID, ReplacedBy: &t2.ID}); err != nil || n != 1 {
		t.Fatalf("rotate: %d %v", n, err)
	}
	// Second rotation of the same token = reuse.
	if n, err := q.RotateRefreshToken(ctx, store.RotateRefreshTokenParams{ID: t1.ID, ReplacedBy: &t2.ID}); err != nil || n != 0 {
		t.Fatalf("reused token rotated again: %d %v", n, err)
	}
	if n, err := q.RevokeRefreshTokenFamily(ctx, s.ID); err != nil || n != 1 {
		t.Fatalf("family revoke should hit the one live token: %d %v", n, err)
	}
}

func TestTOTPStepCannotBeReplayed(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	u := createUser(t, q, "totp@example.com")
	f, err := q.CreateMFAFactor(ctx, store.CreateMFAFactorParams{
		ID: newID(t), UserID: u.ID, FactorType: "totp",
		EncryptedSecret: make([]byte, 32), EncryptionKeyVersion: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := q.AcceptTOTPStep(ctx, store.AcceptTOTPStepParams{ID: f.ID, Step: 100}); n != 0 {
		t.Fatal("pending factor accepted a code")
	}
	if n, err := q.ActivateMFAFactor(ctx, store.ActivateMFAFactorParams{ID: f.ID, Step: 100}); err != nil || n != 1 {
		t.Fatalf("activate: %d %v", n, err)
	}
	for _, c := range []struct {
		step int64
		want int64
	}{{100, 0}, {99, 0}, {101, 1}, {101, 0}, {102, 1}} {
		n, err := q.AcceptTOTPStep(ctx, store.AcceptTOTPStepParams{ID: f.ID, Step: c.step})
		if err != nil || n != c.want {
			t.Fatalf("step %d: rows=%d want %d (%v)", c.step, n, c.want, err)
		}
	}
	has, err := q.UserHasActiveMFA(ctx, u.ID)
	if err != nil || !has {
		t.Fatalf("UserHasActiveMFA = %v, %v", has, err)
	}
}

func TestRecoveryCodesSingleUse(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	u := createUser(t, q, "rc@example.com")
	f, err := q.CreateMFAFactor(ctx, store.CreateMFAFactorParams{ID: newID(t), UserID: u.ID, FactorType: "totp", EncryptedSecret: make([]byte, 32), EncryptionKeyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	hashes := []string{"0123456789abcdef0123456789abcdef-1", "0123456789abcdef0123456789abcdef-2"}
	if err := q.InsertRecoveryCodes(ctx, store.InsertRecoveryCodesParams{Ids: []uuid.UUID{newID(t), newID(t)}, FactorID: f.ID, CodeHashes: hashes}); err != nil {
		t.Fatal(err)
	}
	if n, err := q.CountUnusedRecoveryCodes(ctx, f.ID); err != nil || n != 2 {
		t.Fatalf("count = %d %v", n, err)
	}
	use := store.UseRecoveryCodeParams{FactorID: f.ID, CodeHash: hashes[0]}
	if n, _ := q.UseRecoveryCode(ctx, use); n != 1 {
		t.Fatal("first use rejected")
	}
	if n, _ := q.UseRecoveryCode(ctx, use); n != 0 {
		t.Fatal("recovery code used twice")
	}
}

func TestEffectiveScopesAndDelegation(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	u := createUser(t, q, "scopes@example.com")
	for _, r := range []uuid.UUID{roleUser, roleAdmin} {
		if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: u.ID, RoleID: r}); err != nil {
			t.Fatal(err)
		}
	}
	scopes, err := q.ListUserScopes(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range scopes {
		names = append(names, s.Name)
	}
	// Union of user + admin, no duplicates.
	for _, want := range []string{"users:read:self", "users:read", "roles:assign", "audit:read"} {
		if !slices.Contains(names, want) {
			t.Errorf("missing %s in %v", want, names)
		}
	}
	if slices.Contains(names, "roles:manage_permissions") {
		t.Error("admin must not have roles:manage_permissions")
	}
	if len(names) != len(slices.Compact(slices.Clone(names))) {
		t.Errorf("duplicate scopes: %v", names)
	}

	grantable, err := q.ListGrantableRoleIDs(ctx, u.ID)
	if err != nil || len(grantable) != 1 || grantable[0] != roleUser {
		t.Fatalf("admin may grant only user: %v %v", grantable, err)
	}
}

func TestCountActiveSuperAdmins(t *testing.T) {
	q, tx := txQueries(t)
	ctx := context.Background()
	if _, err := q.LockAuthzControl(ctx); err != nil {
		t.Fatal(err)
	}
	// Start from a known state inside this transaction.
	if _, err := tx.Exec(ctx, "DELETE FROM user_roles WHERE role_id = $1", roleSuperAdmin); err != nil {
		t.Fatal(err)
	}
	a := createUser(t, q, "sa1@example.com")
	b := createUser(t, q, "sa2@example.com")
	for _, id := range []uuid.UUID{a.ID, b.ID} {
		if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: id, RoleID: roleSuperAdmin}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(excl *uuid.UUID) int64 {
		n, err := q.CountActiveSuperAdmins(ctx, excl)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(nil) != 2 || count(&a.ID) != 1 {
		t.Fatalf("counts: all=%d excluding a=%d", count(nil), count(&a.ID))
	}
	if _, err := q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{ID: b.ID, Status: "disabled", ExpectedRowVersion: b.RowVersion}); err != nil {
		t.Fatal(err)
	}
	if count(&a.ID) != 0 {
		t.Fatal("disabled super admin still counted")
	}
}

func TestRoleDeleteWhileAssigned(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	r, err := q.CreateRole(ctx, store.CreateRoleParams{ID: newID(t), Name: "support_agent"})
	if err != nil {
		t.Fatal(err)
	}
	u := createUser(t, q, "agent@example.com")
	if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: u.ID, RoleID: r.ID}); err != nil {
		t.Fatal(err)
	}
	_, err = q.DeleteRole(ctx, r.ID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23001" {
		t.Fatalf("want restrict_violation, got %v", err)
	}
}

func TestSystemRoleCannotBeDeletedOrRenamed(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	if n, err := q.DeleteRole(ctx, roleUser); err != nil || n != 0 {
		t.Fatalf("system role deleted: %d %v", n, err)
	}
	cur, err := q.GetRoleWithScopes(ctx, roleUser)
	if err != nil {
		t.Fatal(err)
	}
	r, err := q.UpdateRole(ctx, store.UpdateRoleParams{ID: roleUser, Name: "renamed", ExpectedRowVersion: cur.RowVersion})
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "user" {
		t.Fatalf("system role renamed to %q", r.Name)
	}
	if len(cur.ScopeNames) != 3 {
		t.Fatalf("user role scopes = %v", cur.ScopeNames)
	}
}

func TestOutboxClaimLeaseAndFencing(t *testing.T) {
	q, tx := txQueries(t)
	ctx := context.Background()
	enq := store.EnqueueEmailParams{
		ID: newID(t), EventType: "email.verify", DedupKey: "verify:" + newID(t).String(),
		Recipient: "x@example.com", EncryptedPayload: []byte{1, 2, 3}, EncryptionKeyVersion: 1,
	}
	if n, err := q.EnqueueEmail(ctx, enq); err != nil || n != 1 {
		t.Fatalf("enqueue: %d %v", n, err)
	}
	dup := enq
	dup.ID = newID(t)
	if n, err := q.EnqueueEmail(ctx, dup); err != nil || n != 0 {
		t.Fatalf("duplicate dedup key enqueued: %d %v", n, err)
	}

	claimed, err := q.ClaimEmails(ctx, store.ClaimEmailsParams{LeaseSeconds: 60, BatchSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	var mine *store.OutboxEmail
	for i := range claimed {
		if claimed[i].ID == enq.ID {
			mine = &claimed[i]
		}
	}
	if mine == nil || mine.Status != "processing" || mine.Attempts != 1 {
		t.Fatalf("not claimed: %+v", claimed)
	}
	// Lease still valid: not claimable again.
	again, _ := q.ClaimEmails(ctx, store.ClaimEmailsParams{LeaseSeconds: 60, BatchSize: 10})
	for _, e := range again {
		if e.ID == enq.ID {
			t.Fatal("claimed twice within lease")
		}
	}
	// Simulate a crashed worker: lease expired -> re-claimed with attempts 2.
	if _, err := tx.Exec(ctx, "UPDATE outbox_emails SET locked_at = now() - interval '2 minutes' WHERE id = $1", enq.ID); err != nil {
		t.Fatal(err)
	}
	reclaimed, _ := q.ClaimEmails(ctx, store.ClaimEmailsParams{LeaseSeconds: 60, BatchSize: 10})
	found := false
	for _, e := range reclaimed {
		if e.ID == enq.ID && e.Attempts == 2 {
			found = true
		}
	}
	if !found {
		t.Fatal("expired lease not re-claimed")
	}
	// The original (stale) worker cannot mark it sent.
	if n, _ := q.MarkEmailSent(ctx, store.MarkEmailSentParams{ID: enq.ID, Attempts: 1}); n != 0 {
		t.Fatal("stale worker marked email sent")
	}
	if n, _ := q.MarkEmailSent(ctx, store.MarkEmailSentParams{ID: enq.ID, Attempts: 2}); n != 1 {
		t.Fatal("current worker could not mark email sent")
	}
}

func TestIdempotencyRecord(t *testing.T) {
	q, _ := txQueries(t)
	ctx := context.Background()
	p := store.BeginIdempotentRequestParams{
		ID: newID(t), ScopeKey: "signup", IdempotencyKey: "key-" + newID(t).String(),
		RequestHash: make([]byte, 32), ExpiresAt: time.Now().Add(24 * time.Hour),
	}
	rec, err := q.BeginIdempotentRequest(ctx, p)
	if err != nil || rec.ResponseStatus != nil {
		t.Fatalf("begin: %+v %v", rec, err)
	}
	p2 := p
	p2.ID = newID(t)
	if _, err := q.BeginIdempotentRequest(ctx, p2); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("second begin with same key: %v", err)
	}
	if n, err := q.CompleteIdempotentRequest(ctx, store.CompleteIdempotentRequestParams{ID: rec.ID, ResponseStatus: 202, ResponseBody: []byte(`{"status":"accepted"}`)}); err != nil || n != 1 {
		t.Fatalf("complete: %d %v", n, err)
	}
	got, err := q.GetIdempotencyRecord(ctx, store.GetIdempotencyRecordParams{ScopeKey: p.ScopeKey, IdempotencyKey: p.IdempotencyKey})
	if err != nil || got.ResponseStatus == nil || *got.ResponseStatus != 202 {
		t.Fatalf("get: %+v %v", got, err)
	}
}

func TestCleanupDeletesOnlyExpired(t *testing.T) {
	q, tx := txQueries(t)
	ctx := context.Background()
	u := createUser(t, q, "cleanup@example.com")
	live := createSession(t, q, u.ID)
	old := createSession(t, q, u.ID)
	if _, err := tx.Exec(ctx, "UPDATE auth_sessions SET created_at = now() - interval '3 days', expires_at = now() - interval '1 day' WHERE id = $1", old.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.DeleteExpiredSessions(ctx, store.DeleteExpiredSessionsParams{Before: time.Now(), BatchSize: 1000}); err != nil {
		t.Fatal(err)
	}
	sessions, err := q.ListActiveSessions(ctx, u.ID)
	if err != nil || len(sessions) != 1 || sessions[0].ID != live.ID {
		t.Fatalf("live session affected: %v %v", sessions, err)
	}
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM auth_sessions WHERE id = $1", old.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired session not deleted: %d %v", n, err)
	}
}
