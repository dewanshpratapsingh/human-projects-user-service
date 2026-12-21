package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/platform/apperr"
	"backend/internal/platform/testenv"
	"backend/internal/store"
)

// The first super administrator: created once, transactionally, audited.
// The schema lock is exclusive because the "no super admin exists" check
// is database-wide.
func TestBootstrapSuperAdmin(t *testing.T) {
	testenv.LockSchema(t, true)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	q := store.New(pool)
	if n, err := q.CountSuperAdminHolders(ctx); err != nil || n != 0 {
		t.Skipf("test database already has %d super admins (err=%v)", n, err)
	}
	domain := testenv.UniqueDomain(t)
	testenv.CleanupUsers(t, domain)
	hasher, err := NewHasher(19456, 2, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	b := Bootstrapper{DB: pool, Hasher: hasher}

	// Validation happens before anything is written.
	if _, err := b.Run(ctx, BootstrapInput{Email: "root@" + domain, FullName: "Root", Password: "short"}); !apperr.IsValidation(err) {
		t.Fatalf("weak password: %v", err)
	}
	if _, err := b.Run(ctx, BootstrapInput{Email: "not-an-email", FullName: "Root", Password: "a-long-enough-password"}); !apperr.IsValidation(err) {
		t.Fatalf("bad e-mail: %v", err)
	}

	id, err := b.Run(ctx, BootstrapInput{Email: "Root@" + domain, FullName: "  Root  Admin ", Password: "a-long-enough-password"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := q.GetUserByID(ctx, id)
	if err != nil || u.EmailVerifiedAt == nil || u.FullName != "Root Admin" || u.Status != "active" {
		t.Fatalf("user: %+v %v", u, err)
	}
	roles, _ := q.ListUserRoles(ctx, id)
	names := map[string]bool{}
	for _, r := range roles {
		names[r.Name] = true
	}
	if len(roles) != 2 || !names["super_admin"] || !names["user"] {
		t.Fatalf("roles: %v", names)
	}
	var audited int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'user.bootstrapped' AND target_id = $1 AND actor_id IS NULL`, id).Scan(&audited)
	if audited != 1 {
		t.Fatalf("audit rows: %d", audited)
	}

	// Never again while a super administrator exists — even a disabled one.
	if _, err := b.Run(ctx, BootstrapInput{Email: "second@" + domain, FullName: "Second", Password: "another-long-password"}); !errors.Is(err, ErrAlreadyBootstrapped) {
		t.Fatalf("second bootstrap: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'disabled', row_version = row_version + 1 WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Run(ctx, BootstrapInput{Email: "third@" + domain, FullName: "Third", Password: "another-long-password"}); !errors.Is(err, ErrAlreadyBootstrapped) {
		t.Fatalf("bootstrap with a disabled super admin present: %v", err)
	}
	if n, _ := q.CountSuperAdminHolders(ctx); n != 1 {
		t.Fatalf("super admins: %d", n)
	}
}
