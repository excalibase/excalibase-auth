package ratelimit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A replica whose few connections are all in use is not a store that is down.
func TestIntegration_ABusyPoolIsNotAStoreOutage(t *testing.T) {
	setup(t)
	pool, err := pgxpool.New(context.Background(), db.limiter+"&pool_max_conns=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	held, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	budget := ratelimit.NewPostgres(pool).Budget(loginScope, 5, time.Minute)
	_, allowErr := budget.Allow(context.Background(), clientIP)
	_, peekErr := budget.Exhausted(context.Background(), clientIP)
	resetErr := budget.Reset(context.Background(), clientIP)
	_, reserveErr := budget.Reserve(context.Background(), clientIP)
	for name, got := range map[string]error{"allow": allowErr, "exhausted": peekErr, "reset": resetErr, "reserve": reserveErr} {
		if !errors.Is(got, ratelimit.ErrStoreBusy) {
			t.Errorf("%s: %v, want ErrStoreBusy", name, got)
		}
	}
}

// A store that answers slowly, but inside its own limit, may not add up: the
// calls of one request share one allowance.
func TestIntegration_OneRequestWaitsForASlowStoreOnlySoLong(t *testing.T) {
	setup(t)
	const slow = `CREATE FUNCTION slow_hit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$;
		CREATE TRIGGER slow_hit BEFORE INSERT ON shared_rate_limits FOR EACH ROW EXECUTE FUNCTION slow_hit();`
	if _, err := db.admin.Exec(context.Background(), slow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.admin.Exec(context.Background(), "DROP FUNCTION slow_hit() CASCADE"); err != nil {
			t.Error(err)
		}
	})
	budget := replicaStore(t).Budget(loginScope, 50, time.Minute)
	ctx := ratelimit.WithStoreTime(context.Background())
	start := time.Now()
	var errs []error
	for range 6 {
		_, err := budget.Allow(ctx, clientIP)
		errs = append(errs, err)
	}
	if waited := time.Since(start); waited > 1600*time.Millisecond {
		t.Fatalf("one request waited %s for the store", waited)
	}
	if errs[0] != nil {
		t.Fatalf("the first call, inside the store's limit: %v", errs[0])
	}
	if last := errs[len(errs)-1]; !errors.Is(last, ratelimit.ErrOutOfTime) {
		t.Fatalf("the last call: %v, want ErrOutOfTime", last)
	}
	// Another request has its own allowance.
	if _, err := budget.Allow(ratelimit.WithStoreTime(context.Background()), clientIP); err != nil {
		t.Fatalf("a later request: %v", err)
	}
}
