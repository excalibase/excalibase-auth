package ratelimit_test

import (
	"context"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	failureScope = "auth.login_failures"
	// pastTheRetry is longer than the background try waits for the store.
	pastTheRetry = 2500 * time.Millisecond
)

// smallStore is one replica as it runs, with two connections that hold takes.
func smallStore(t *testing.T, limit int) (ratelimit.Budget, func() (release func())) {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), db.limiter+"&pool_max_conns=2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := ratelimit.NewPostgres(pool)
	fallback := ratelimit.NewFallback(store.Budget, ratelimit.MemoryFactory(), ratelimit.FallbackHooks{
		Probe: store.Probe, Logf: t.Logf, State: func(bool) {},
	})
	hold := func() func() {
		var held []*pgxpool.Conn
		for range 2 {
			conn, err := pool.Acquire(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, conn)
		}
		return func() {
			for _, conn := range held {
				conn.Release()
			}
		}
	}
	return fallback.Budget(failureScope, limit, time.Hour), hold
}

// shared reads the account's recorded failures and the places still held.
func shared(t *testing.T) (failures, places int) {
	t.Helper()
	err := db.admin.QueryRow(context.Background(), `SELECT
  COALESCE(sum(hits) FILTER (WHERE key = $1), 0), count(*) FILTER (WHERE key <> $1)
FROM shared_rate_limits WHERE expires_at > now()`, ratelimit.StoredKey(failureScope, "identity")).
		Scan(&failures, &places)
	if err != nil {
		t.Fatal(err)
	}
	return failures, places
}

func waitForShared(t *testing.T, failures, places int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		gotFailures, gotPlaces := shared(t)
		if gotFailures == failures && gotPlaces == places {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("shared store: %d failures and %d places, want %d and %d", gotFailures, gotPlaces, failures, places)
		}
	}
}

func settle(t *testing.T, outcome func(context.Context) error) {
	t.Helper()
	if err := outcome(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestIntegration_ResultsReachTheSharedStore(t *testing.T) {
	setup(t)
	budget, hold := smallStore(t, 5)

	wrong := reserve(t, budget).Check
	release := hold()
	settle(t, wrong.Wrong)
	release()
	waitForShared(t, 1, 0)

	right := reserve(t, budget).Check
	release = hold()
	settle(t, right.Right)
	release()
	waitForShared(t, 0, 0)
}

// A replica holds an account to what it counted itself.
func TestIntegration_AReplicaHoldsToItsOwnCount(t *testing.T) {
	setup(t)
	const limit = 3
	budget, hold := smallStore(t, limit)
	admitted := 0
	for range limit + 3 {
		admission := reserve(t, budget)
		if admission.Check == nil {
			if admission.Busy || admission.RetryAfter <= 0 || admission.RetryAfter > time.Hour {
				t.Fatalf("refusal: %+v", admission)
			}
			continue
		}
		admitted++
		release := hold()
		settle(t, admission.Check.Wrong)
		time.Sleep(pastTheRetry)
		release()
		// The place's lease ends.
		if _, err := db.admin.Exec(context.Background(), "UPDATE shared_rate_limits SET expires_at = now()"); err != nil {
			t.Fatal(err)
		}
	}
	if admitted != limit {
		t.Fatalf("admitted %d checks, want %d", admitted, limit)
	}
}

func TestIntegration_ResultsReachASlowStore(t *testing.T) {
	setup(t)
	budget, _ := smallStore(t, 5)
	check := reserve(t, budget).Check
	const slow = `CREATE FUNCTION slow_hit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.8); RETURN NEW; END $$;
		CREATE TRIGGER slow_hit BEFORE INSERT ON shared_rate_limits FOR EACH ROW EXECUTE FUNCTION slow_hit();`
	if _, err := db.admin.Exec(context.Background(), slow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.admin.Exec(context.Background(), "DROP FUNCTION slow_hit() CASCADE"); err != nil {
			t.Error(err)
		}
	})
	settle(t, check.Wrong)
	waitForShared(t, 1, 0)
}
