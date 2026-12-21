package maintenance_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/maintenance"
	"backend/internal/platform/testenv"
)

// Expired rows go; live ones stay.
func TestCleanup(t *testing.T) {
	testenv.LockSchema(t, false)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	run := uuid.NewString()[:8]
	ins := `INSERT INTO idempotency_records (id, scope_key, idempotency_key, request_hash, created_at, expires_at)
		VALUES (gen_random_uuid(), 'test', $1, decode(repeat('00', 32), 'hex'), now() - interval '2 days', now() + $2::interval)`
	for k, ttl := range map[string]string{"expired-" + run + "-key": "-1 day", "live-" + run + "-keyyy": "1 day"} {
		if _, err := pool.Exec(ctx, ins, k, ttl); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM idempotency_records WHERE idempotency_key LIKE '%-' || $1 || '-%'`, run)
	})

	counts, err := maintenance.Cleanup(ctx, pool, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if counts["idempotency_records"] < 1 {
		t.Fatalf("counts %v", counts)
	}
	var left []string
	rows, _ := pool.Query(ctx, `SELECT idempotency_key FROM idempotency_records WHERE idempotency_key LIKE '%-' || $1 || '-%'`, run)
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		left = append(left, k)
	}
	if len(left) != 1 || left[0] != "live-"+run+"-keyyy" {
		t.Fatalf("left %v", left)
	}
}
