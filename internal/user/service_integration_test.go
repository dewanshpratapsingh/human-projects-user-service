package user

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/platform/apperr"
	"backend/internal/platform/testenv"
	"backend/internal/store"
)

const fakeHash = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"

// fixture gives each test a service on the app role and a unique e-mail
// domain; cleanup removes everything under that domain as the owner role.
type fixture struct {
	svc    *Service
	pool   *pgxpool.Pool
	q      *store.Queries
	domain string
}

func newFixture(t *testing.T, exclusive bool) *fixture {
	t.Helper()
	testenv.LockSchema(t, exclusive)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	domain := "t" + strings.ReplaceAll(uuid.NewString()[:8], "-", "") + ".svc-test.example"
	ownerURL := testenv.MigrateURL(t)
	t.Cleanup(func() { cleanupDomain(t, ownerURL, domain) })
	return &fixture{svc: NewService(pool), pool: pool, q: store.New(pool), domain: domain}
}

func cleanupDomain(t *testing.T, ownerURL, domain string) {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Logf("cleanup: %v", err)
		return
	}
	defer conn.Close(ctx)
	ids := `(SELECT id FROM users WHERE email LIKE '%@' || $1)`
	for _, stmt := range []string{
		"DELETE FROM refresh_tokens WHERE user_id IN " + ids,
		"DELETE FROM auth_sessions  WHERE user_id IN " + ids,
		"DELETE FROM user_roles     WHERE user_id IN " + ids,
		"DELETE FROM users          WHERE email LIKE '%@' || $1",
	} {
		if _, err := conn.Exec(ctx, stmt, domain); err != nil {
			t.Logf("cleanup %q: %v", stmt, err)
		}
	}
}

func (f *fixture) email(local string) string { return local + "@" + f.domain }

func (f *fixture) create(t *testing.T, local, name string) User {
	t.Helper()
	u, err := f.svc.Create(context.Background(), CreateInput{Email: f.email(local), FullName: name, PasswordHash: fakeHash})
	if err != nil {
		t.Fatalf("create %s: %v", local, err)
	}
	return u
}

func (f *fixture) grant(t *testing.T, id uuid.UUID, role string) {
	t.Helper()
	ctx := context.Background()
	r, err := f.q.GetRoleByName(ctx, role)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.q.AssignRole(ctx, store.AssignRoleParams{UserID: id, RoleID: r.ID}); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) session(t *testing.T, userID uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	if _, err := f.q.CreateSession(context.Background(), store.CreateSessionParams{
		ID: id, UserID: userID, ClientType: "web", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCreate(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	u, err := f.svc.Create(ctx, CreateInput{
		Email: "  Jane.Doe@" + strings.ToUpper(f.domain) + " ", FullName: "  Jane   Doe ", PasswordHash: fakeHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "Jane.Doe@"+f.domain || u.FullName != "Jane Doe" || u.Status != StatusActive || u.EmailVerified() {
		t.Fatalf("not normalized: %+v", u)
	}
	wr, err := f.svc.GetWithRoles(ctx, u.ID)
	if err != nil || len(wr.Roles) != 1 || wr.Roles[0].Name != "user" {
		t.Fatalf("default role: %+v %v", wr.Roles, err)
	}

	_, err = f.svc.Create(ctx, CreateInput{Email: "JANE.DOE@" + f.domain, FullName: "Other", PasswordHash: fakeHash})
	if !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("case-insensitive duplicate: %v", err)
	}

	_, err = f.svc.Create(ctx, CreateInput{Email: "not-an-email", FullName: "  ", PasswordHash: fakeHash})
	var ve *apperr.ValidationError
	if !errors.As(err, &ve) || len(ve.Fields) != 2 {
		t.Fatalf("want 2 field errors, got %v", err)
	}
}

func TestUpdateProfile(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	u := f.create(t, "p", "Before")

	name := "After"
	got, err := f.svc.UpdateProfile(ctx, u.ID, UpdateProfileInput{FullName: &name})
	if err != nil || got.FullName != "After" || got.RowVersion != u.RowVersion+1 {
		t.Fatalf("update: %+v %v", got, err)
	}
	if _, err := f.svc.UpdateProfile(ctx, uuid.Must(uuid.NewV7()), UpdateProfileInput{FullName: &name}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	if _, err := f.svc.UpdateProfile(ctx, u.ID, UpdateProfileInput{}); !apperr.IsValidation(err) {
		t.Fatalf("empty patch: %v", err)
	}
}

func TestAdminUpdateVersioningAndDisable(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	u := f.create(t, "a", "Admin Target")
	sess := f.session(t, u.ID)

	name := "Renamed"
	if _, err := f.svc.AdminUpdate(ctx, u.ID, u.RowVersion+5, AdminUpdateInput{FullName: &name}); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale If-Match: %v", err)
	}
	renamed, err := f.svc.AdminUpdate(ctx, u.ID, u.RowVersion, AdminUpdateInput{FullName: &name})
	if err != nil || renamed.FullName != name || renamed.RowVersion != u.RowVersion+1 {
		t.Fatalf("rename: %+v %v", renamed, err)
	}

	disabled := StatusDisabled
	got, err := f.svc.AdminUpdate(ctx, u.ID, renamed.RowVersion, AdminUpdateInput{Status: &disabled})
	if err != nil || got.Status != StatusDisabled {
		t.Fatalf("disable: %+v %v", got, err)
	}
	st, err := f.q.GetAuthState(ctx, store.GetAuthStateParams{UserID: u.ID, SessionID: sess})
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "disabled" || st.TokenVersion != 2 || st.AuthorizationVersion != 2 || st.SessionRevokedAt == nil {
		t.Fatalf("disable did not revoke access: %+v", st)
	}

	bad := Status("banned")
	if _, err := f.svc.AdminUpdate(ctx, u.ID, got.RowVersion, AdminUpdateInput{Status: &bad}); !apperr.IsValidation(err) {
		t.Fatalf("invalid status: %v", err)
	}
}

func TestConcurrentAdminUpdatesSameVersion(t *testing.T) {
	f := newFixture(t, false)
	u := f.create(t, "race", "Race")

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("Writer %d", i)
			_, errs[i] = f.svc.AdminUpdate(context.Background(), u.ID, u.RowVersion, AdminUpdateInput{FullName: &name})
		}()
	}
	wg.Wait()
	ok, conflict := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrVersionConflict):
			conflict++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("want one winner and one conflict, got ok=%d conflict=%d", ok, conflict)
	}
}

func TestDeleteRestoreAndEmailReuse(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	u := f.create(t, "d", "Deleted")
	sess := f.session(t, u.ID)

	if err := f.svc.Delete(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Get(ctx, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted user visible: %v", err)
	}
	if err := f.svc.Delete(ctx, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete: %v", err)
	}
	st, err := f.q.GetAuthState(ctx, store.GetAuthStateParams{UserID: u.ID, SessionID: sess})
	if err != nil || !st.UserDeleted || st.SessionRevokedAt == nil {
		t.Fatalf("delete did not revoke access: %+v %v", st, err)
	}

	// The e-mail is free again; restoring the old account now conflicts.
	reuse := f.create(t, "d", "New Owner")
	if _, err := f.svc.Restore(ctx, u.ID); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("restore with taken e-mail: %v", err)
	}
	if err := f.svc.Delete(ctx, reuse.ID); err != nil {
		t.Fatal(err)
	}
	restored, err := f.svc.Restore(ctx, u.ID)
	if err != nil || restored.DeletedAt != nil {
		t.Fatalf("restore: %+v %v", restored, err)
	}
	if _, err := f.svc.Restore(ctx, u.ID); !errors.Is(err, ErrNotDeleted) {
		t.Fatalf("restore live account: %v", err)
	}
	// Old sessions stay revoked after restore.
	st, _ = f.q.GetAuthState(ctx, store.GetAuthStateParams{UserID: u.ID, SessionID: sess})
	if st.SessionRevokedAt == nil {
		t.Fatal("restore revived a session")
	}
}

func TestLastSuperAdminProtected(t *testing.T) {
	f := newFixture(t, true) // exclusive: counts depend on global state
	ctx := context.Background()

	var others int64
	if err := f.pool.QueryRow(ctx, `
		SELECT count(*) FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
		WHERE r.name = 'super_admin' AND u.status = 'active' AND u.deleted_at IS NULL`).Scan(&others); err != nil {
		t.Fatal(err)
	}
	if others != 0 {
		t.Fatalf("backend_test already has %d active super admins; this test needs none", others)
	}

	a := f.create(t, "sa1", "Super One")
	f.grant(t, a.ID, "super_admin")

	disabled := StatusDisabled
	if _, err := f.svc.AdminUpdate(ctx, a.ID, a.RowVersion, AdminUpdateInput{Status: &disabled}); !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("disable last super admin: %v", err)
	}
	if err := f.svc.Delete(ctx, a.ID); !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("delete last super admin: %v", err)
	}

	// With two, concurrent deletes of both must leave exactly one.
	b := f.create(t, "sa2", "Super Two")
	f.grant(t, b.ID, "super_admin")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, id := range []uuid.UUID{a.ID, b.ID} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = f.svc.Delete(context.Background(), id)
		}()
	}
	wg.Wait()
	deleted, blocked := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			deleted++
		case errors.Is(err, ErrLastSuperAdmin):
			blocked++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if deleted != 1 || blocked != 1 {
		t.Fatalf("invariant broken: deleted=%d blocked=%d", deleted, blocked)
	}
}

func TestListPagingFiltersAndValidation(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	prefix := "Lst" + strings.ToUpper(f.domain[1:7]) // unique per run
	var ids []uuid.UUID
	for i := range 5 {
		u := f.create(t, fmt.Sprintf("l%d", i), fmt.Sprintf("%s %d", prefix, i))
		ids = append(ids, u.ID)
	}
	f.grant(t, ids[0], "admin")

	q := prefix
	var seen []uuid.UUID
	p := ListParams{Query: &q, Limit: 2}
	for pages := 0; ; pages++ {
		page, err := f.svc.List(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range page.Users {
			seen = append(seen, u.ID)
			if u.Roles == nil {
				t.Fatal("roles must be an empty slice, not nil")
			}
		}
		if page.NextCursor == "" {
			break
		}
		if pages > 5 {
			t.Fatal("pagination does not terminate")
		}
		p.Cursor = page.NextCursor
	}
	if len(seen) != 5 {
		t.Fatalf("listed %d users, want 5", len(seen))
	}
	for i := range 5 { // newest first = reverse creation order (UUIDv7, created_at)
		if seen[i] != ids[4-i] {
			t.Fatalf("order mismatch at %d", i)
		}
	}

	role := "admin"
	page, err := f.svc.List(ctx, ListParams{Query: &q, Role: &role})
	if err != nil || len(page.Users) != 1 || page.Users[0].ID != ids[0] || !page.Users[0].HasRole("admin") {
		t.Fatalf("role filter: %+v %v", page, err)
	}

	wild := prefix[:2] + "%"
	page, err = f.svc.List(ctx, ListParams{Query: &wild})
	if err != nil || len(page.Users) != 0 {
		t.Fatalf("%% must match literally, got %d users (%v)", len(page.Users), err)
	}

	// Validation.
	bad := []ListParams{
		{Limit: 101},
		{Limit: -1},
		{Sort: "email"},
		{Cursor: "not-a-cursor"},
		{Query: ptr("a")},
		{Role: ptr("Bad Role")},
		{Status: (*Status)(ptr("gone"))},
	}
	for _, b := range bad {
		if _, err := f.svc.List(ctx, b); !apperr.IsValidation(err) {
			t.Errorf("List(%+v): want validation error, got %v", b, err)
		}
	}
	// A cursor from one sort order is rejected for the other.
	page, _ = f.svc.List(ctx, ListParams{Query: &q, Limit: 1})
	if _, err := f.svc.List(ctx, ListParams{Query: &q, Sort: SortOldestFirst, Cursor: page.NextCursor}); !apperr.IsValidation(err) {
		t.Fatalf("cross-sort cursor accepted: %v", err)
	}
}

func ptr(s string) *string { return &s }
