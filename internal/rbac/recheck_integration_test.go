package rbac_test

// Authorization is rechecked inside mutation transactions (TOCTOU): the
// recheck share-locks the caller's user row, so a concurrent permission
// change (which must update that row to bump authorization_version) waits
// until the mutation commits, and a change committed first is seen.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/platform/database"
	"backend/internal/platform/testenv"
	"backend/internal/rbac"
	"backend/internal/store"
)

var roleAdmin = uuid.MustParse("01900000-0000-7000-8000-000000000002")

const fakeHash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"

func setup(t *testing.T) (*pgxpool.Pool, *store.Queries, uuid.UUID) {
	t.Helper()
	testenv.LockSchema(t, false)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	domain := testenv.UniqueDomain(t)
	testenv.CleanupUsers(t, domain)
	q := store.New(pool)
	u, err := q.CreateUser(ctx, store.CreateUserParams{ID: uuid.Must(uuid.NewV7()), Email: "admin@" + domain, PasswordHash: fakeHash, FullName: "A"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: u.ID, RoleID: roleAdmin}); err != nil {
		t.Fatal(err)
	}
	return pool, q, u.ID
}

func removeAdmin(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	q := store.New(tx)
	if _, err := q.LockUsersForUpdate(ctx, []uuid.UUID{id}); err != nil {
		return err
	}
	if err := q.DeleteUserRoles(ctx, id); err != nil {
		return err
	}
	_, err := q.IncrementAuthorizationVersion(ctx, id)
	return err
}

func TestRecheckSeesCommittedChanges(t *testing.T) {
	pool, q, id := setup(t)
	ctx := context.Background()
	recheck := func(scopes ...rbac.Scope) error {
		return database.WithTx(ctx, pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			return rbac.RecheckTx(ctx, tx, id, scopes...)
		})
	}
	if err := recheck(rbac.UsersRead, rbac.UsersWrite); err != nil {
		t.Fatalf("admin recheck: %v", err)
	}
	if err := recheck(rbac.RolesCreate); !errors.Is(err, rbac.ErrInsufficientScope) {
		t.Fatalf("admin has no roles:create: %v", err)
	}
	if err := database.WithTx(ctx, pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		return removeAdmin(ctx, tx, id)
	}); err != nil {
		t.Fatal(err)
	}
	if err := recheck(rbac.UsersRead); !errors.Is(err, rbac.ErrInsufficientScope) {
		t.Fatalf("after role removal: %v", err)
	}

	u, _ := q.GetUserByID(ctx, id)
	if _, err := q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{ID: id, Status: "disabled", ExpectedRowVersion: u.RowVersion}); err != nil {
		t.Fatal(err)
	}
	if err := recheck(); !errors.Is(err, rbac.ErrSubjectInactive) {
		t.Fatalf("disabled caller: %v", err)
	}
	if _, err := q.SoftDeleteUser(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := recheck(); !errors.Is(err, rbac.ErrSubjectInactive) {
		t.Fatalf("deleted caller: %v", err)
	}
	if err := recheck(rbac.Scope("users:*")); err == nil {
		t.Fatal("unregistered scope accepted")
	}
}

func TestRecheckBlocksConcurrentRevocation(t *testing.T) {
	pool, _, id := setup(t)
	ctx := context.Background()

	inMutation := make(chan struct{})
	release := make(chan struct{})
	mutationDone := make(chan error, 1)
	go func() {
		mutationDone <- database.WithTx(ctx, pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			if err := rbac.RecheckTx(ctx, tx, id, rbac.UsersWrite); err != nil {
				return err
			}
			close(inMutation)
			<-release // the privileged write would happen here
			return nil
		})
	}()
	<-inMutation

	revoked := make(chan error, 1)
	go func() {
		revoked <- database.WithTx(ctx, pool, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			return removeAdmin(ctx, tx, id)
		})
	}()
	select {
	case err := <-revoked:
		t.Fatalf("revocation committed during the mutation (err=%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-mutationDone; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revocation never completed")
	}
}
