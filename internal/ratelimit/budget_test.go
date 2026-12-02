package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestStoredKeyHashesScopeBarKey(t *testing.T) {
	sum := sha256.Sum256([]byte("auth.login_ip|203.0.113.7"))
	want := hex.EncodeToString(sum[:])
	got := StoredKey("auth.login_ip", "203.0.113.7")
	if got != want {
		t.Fatalf("StoredKey = %s, want sha256(scope|key) %s", got, want)
	}
	if strings.Contains(got, "203.0.113.7") {
		t.Fatal("the stored key carries the raw key")
	}
	if StoredKey("auth.login_ip", "k") == StoredKey("auth.token_ip", "k") {
		t.Fatal("two scopes share one stored key")
	}
}

func TestMemoryBudgetKeepsTheLimiterSemantics(t *testing.T) {
	clock := newFakeClock()
	budget := MemoryFactory(WithClock(clock.Now))("auth.login_ip", 2, time.Minute)
	ctx := context.Background()

	first, err := budget.Allow(ctx, "k")
	if err != nil || !first.Allowed {
		t.Fatalf("first: %+v %v", first, err)
	}
	if _, err := budget.Allow(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if peek, _ := budget.Exhausted(ctx, "k"); peek.Allowed {
		t.Fatal("Exhausted reports budget left after the limit was spent")
	}
	if err := budget.Refund(ctx, "k", first); err != nil {
		t.Fatal(err)
	}
	if again, _ := budget.Allow(ctx, "k"); !again.Allowed {
		t.Fatal("a refunded token was not given back")
	}
	if blocked, _ := budget.Allow(ctx, "k"); blocked.Allowed {
		t.Fatal("allowed past the limit")
	}
	if err := budget.Reset(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if fresh, _ := budget.Allow(ctx, "k"); !fresh.Allowed {
		t.Fatal("Reset did not restore the budget")
	}
}

// A misconfigured shared budget (zero limit or window) refuses without
// asking the store, the same as the in-process limiter's zero limit.
func TestSharedBudgetWithNothingToSpendRefusesWithoutTheStore(t *testing.T) {
	store := NewPostgres(nil)
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		limit  int
		window time.Duration
	}{
		{"zero limit", 0, time.Minute},
		{"zero window", 5, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget := store.Budget("auth.login_ip", tc.limit, tc.window)
			decision, err := budget.Allow(ctx, "k")
			if err != nil || decision.Allowed || decision.RetryAfter <= 0 {
				t.Fatalf("Allow = %+v, %v; want a refusal with Retry-After", decision, err)
			}
			peek, err := budget.Exhausted(ctx, "k")
			if err != nil || peek.Allowed {
				t.Fatalf("Exhausted = %+v, %v; want blocked", peek, err)
			}
		})
	}
}

// closedPool is a pool that can never answer: closed, and pointed at a port
// nothing listens on.
func closedPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://nobody:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	return pool
}

func TestSharedBudgetReportsAnErrorAndNeverAllowsWhenTheStoreIsDown(t *testing.T) {
	budget := NewPostgres(closedPool(t)).Budget("auth.login_ip", 5, time.Minute)
	ctx := context.Background()

	decision, err := budget.Allow(ctx, "k")
	if err == nil || decision.Allowed {
		t.Fatalf("Allow on a dead store = %+v, %v; want an error and no admission", decision, err)
	}
	peek, err := budget.Exhausted(ctx, "k")
	if err == nil || peek.Allowed {
		t.Fatalf("Exhausted on a dead store = %+v, %v; want an error and blocked", peek, err)
	}
	if err := budget.Reset(ctx, "k"); err == nil {
		t.Fatal("Reset on a dead store reported success")
	}
	if err := budget.Refund(ctx, "k", Decision{Allowed: true, WindowStart: time.Now()}); err == nil {
		t.Fatal("Refund on a dead store reported success")
	}
	if err := NewPostgres(closedPool(t)).Check(ctx); err == nil {
		t.Fatal("Check on a dead store reported success")
	}
}

func TestRefundOfAHitWithNoWindowIsANoOp(t *testing.T) {
	budget := NewPostgres(closedPool(t)).Budget("auth.login_ip", 5, time.Minute)
	if err := budget.Refund(context.Background(), "k", Decision{}); err != nil {
		t.Fatalf("a refund naming no window must not reach the store: %v", err)
	}
}

func TestCauseNamesTheFailureWithoutDetail(t *testing.T) {
	_, err := NewPostgres(closedPool(t)).Budget("auth.login_ip", 5, time.Minute).Allow(context.Background(), "k")
	if got := Cause(err); got != "unreachable" {
		t.Fatalf("Cause(closed pool) = %q", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	if got := Cause(ctx.Err()); got != "timeout" {
		t.Fatalf("Cause(deadline) = %q", got)
	}
	if got := Cause(context.Canceled); got != "canceled" {
		t.Fatalf("Cause(canceled) = %q", got)
	}
}
