package audit_test

import (
	"context"
	"errors"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/audit"
	"backend/internal/platform/database"
	"backend/internal/platform/testenv"
)

// No allowlisted field may look like secret material.
func TestAllowlistHasNoSecretFields(t *testing.T) {
	secret := regexp.MustCompile(`(?i)pass|hash|token|secret|otp|code|key|salt|cookie|csrf|session_id`)
	for _, f := range audit.AllowedFields() {
		if secret.MatchString(f) {
			t.Errorf("allowlisted field %q looks like secret material", f)
		}
	}
}

func TestSanitizeRejectsUnlistedFieldsAndValues(t *testing.T) {
	cases := []struct {
		name string
		ev   audit.Event
	}{
		{"secret in state", audit.Event{Action: "user.updated", TargetType: audit.TargetUser,
			After: audit.Fields{"password_hash": "$argon2id$..."}}},
		{"unknown state field", audit.Event{Action: "user.updated", TargetType: audit.TargetUser,
			After: audit.Fields{"nickname": "x"}}},
		{"role field on user", audit.Event{Action: "user.updated", TargetType: audit.TargetUser,
			After: audit.Fields{"scopes": []string{"users:read"}}}},
		{"secret in metadata", audit.Event{Action: "user.updated", TargetType: audit.TargetUser,
			Metadata: audit.Fields{"refresh_token": "abc"}}},
		{"nested object", audit.Event{Action: "user.updated", TargetType: audit.TargetUser,
			After: audit.Fields{"full_name": map[string]any{"x": 1}}}},
		{"bad action", audit.Event{Action: "UserUpdated", TargetType: audit.TargetUser}},
		{"unknown target type", audit.Event{Action: "user.updated", TargetType: "secrets"}},
	}
	for _, tc := range cases {
		if _, err := audit.Sanitize(tc.ev); !errors.Is(err, audit.ErrInvalidEvent) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	ok := audit.Event{Action: "user.updated", TargetType: audit.TargetUser,
		Before:   audit.Fields{"status": "active", "roles": []string{"user"}},
		After:    audit.Fields{"status": "disabled", "roles": []string{"user"}},
		Metadata: audit.Fields{"reason": "admin"}}
	if _, err := audit.Sanitize(ok); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
}

func pool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	testenv.LockSchema(t, false)
	p, err := pgxpool.New(context.Background(), testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func count(t *testing.T, p *pgxpool.Pool, target uuid.UUID) int {
	t.Helper()
	var n int
	if err := p.QueryRow(context.Background(), `SELECT count(*) FROM audit_logs WHERE target_id = $1`, target).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The audit row is written in the mutation's transaction: it exists only
// if the transaction commits.
func TestAuditRowFollowsTheTransaction(t *testing.T) {
	p := pool(t)
	ctx := context.Background()
	target := uuid.New() // a role id that never exists: no FK on target_id
	t.Cleanup(func() { deleteAudit(t, target) })
	ev := audit.Event{Action: "role.deleted", TargetType: audit.TargetRole, TargetID: &target,
		Before: audit.Fields{"name": "x_role"}}

	boom := errors.New("later step failed")
	err := database.WithTx(ctx, p, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		if err := audit.Record(ctx, tx, ev); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) || count(t, p, target) != 0 {
		t.Fatalf("rolled back: err=%v rows=%d", err, count(t, p, target))
	}
	if err := database.WithTx(ctx, p, database.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		return audit.Record(ctx, tx, ev)
	}); err != nil || count(t, p, target) != 1 {
		t.Fatalf("committed: err=%v rows=%d", err, count(t, p, target))
	}
	// Outside a transaction it refuses, so an audit row can never outlive
	// a failed change or be written without one.
	if err := audit.Record(ctx, p, ev); !errors.Is(err, audit.ErrNotInTransaction) {
		t.Fatalf("outside tx: %v", err)
	}
	// Append-only: the app role cannot change or delete audit rows.
	if _, err := p.Exec(ctx, `UPDATE audit_logs SET action = 'x.y' WHERE target_id = $1`, target); err == nil {
		t.Fatal("audit row updated")
	}
	if _, err := p.Exec(ctx, `DELETE FROM audit_logs WHERE target_id = $1`, target); err == nil {
		t.Fatal("audit row deleted by the app role")
	}
}

func deleteAudit(t *testing.T, target uuid.UUID) {
	conn, err := pgx.Connect(context.Background(), testenv.MigrateURL(t))
	if err != nil {
		return
	}
	defer conn.Close(context.Background())
	_, _ = conn.Exec(context.Background(), `DELETE FROM audit_logs WHERE target_id = $1`, target)
}
