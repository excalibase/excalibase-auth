package ratelimit_test

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// platformTable is the control plane's migration 000133_shared_rate_limits,
// which auth never runs itself.
const platformTable = `CREATE TABLE shared_rate_limits (
    key          TEXT        PRIMARY KEY,
    hits         INT         NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX shared_rate_limits_expires_at_idx ON shared_rate_limits (expires_at);`

// leastPrivilege is the role docs/rate-limit-keys.md tells operators to make.
const leastPrivilege = `CREATE ROLE auth_ratelimit LOGIN PASSWORD 'limiter';
GRANT SELECT, INSERT, UPDATE, DELETE ON shared_rate_limits TO auth_ratelimit;`

const (
	loginScope = "auth.login_ip"
	clientIP   = "203.0.113.7"
)

type sharedDB struct {
	admin   *pgxpool.Pool
	limiter string // DSN of the least-privilege role
}

var (
	dbContainer *postgres.PostgresContainer
	dbOnce      sync.Once
	db          sharedDB
	dbErr       error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if db.admin != nil {
		db.admin.Close()
	}
	if dbContainer != nil {
		_ = dbContainer.Terminate(context.Background())
	}
	os.Exit(code)
}

func startDB() (sharedDB, error) {
	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("platform"), postgres.WithUsername("platform"), postgres.WithPassword("platform"),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		return sharedDB{}, err
	}
	dbContainer = container
	host, err := container.Host(ctx)
	if err != nil {
		return sharedDB{}, err
	}
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return sharedDB{}, err
	}
	dsn := func(user, password string) string {
		return fmt.Sprintf("postgres://%s:%s@%s:%s/platform?sslmode=disable", user, password, host, port.Port())
	}
	admin, err := pgxpool.New(ctx, dsn("platform", "platform"))
	if err != nil {
		return sharedDB{}, err
	}
	if _, err := admin.Exec(ctx, platformTable+leastPrivilege); err != nil {
		return sharedDB{}, err
	}
	return sharedDB{admin: admin, limiter: dsn("auth_ratelimit", "limiter")}, nil
}

// replicaStore is a limiter store on its own pool, connected as the
// least-privilege role, so each call stands for one auth replica.
func replicaStore(t *testing.T) *ratelimit.Postgres {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), db.limiter)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return ratelimit.NewPostgres(pool)
}

func setup(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("integration")
	}
	dbOnce.Do(func() { db, dbErr = startDB() })
	if dbErr != nil {
		t.Fatal(dbErr)
	}
	if _, err := db.admin.Exec(context.Background(), "TRUNCATE shared_rate_limits"); err != nil {
		t.Fatal(err)
	}
}

func TestIntegration_TwoReplicasShareOneBudget(t *testing.T) {
	setup(t)
	const limit = 5
	replicas := []ratelimit.Budget{
		replicaStore(t).Budget(loginScope, limit, time.Minute),
		replicaStore(t).Budget(loginScope, limit, time.Minute),
	}
	allowed := 0
	for i := range 12 {
		decision, err := replicas[i%2].Allow(context.Background(), clientIP)
		if err != nil {
			t.Fatal(err)
		}
		if decision.Allowed {
			allowed++
		} else if decision.RetryAfter <= 0 || decision.RetryAfter > time.Minute {
			t.Fatalf("refusal Retry-After %v, want (0, 1m]", decision.RetryAfter)
		}
	}
	if allowed != limit {
		t.Fatalf("12 hits over 2 replicas allowed %d, want %d", allowed, limit)
	}
}

func TestIntegration_ConcurrentHitsFromTwoReplicasNeverPassTheLimit(t *testing.T) {
	setup(t)
	const limit = 7
	replicas := []ratelimit.Budget{
		replicaStore(t).Budget(loginScope, limit, time.Minute),
		replicaStore(t).Budget(loginScope, limit, time.Minute),
	}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := range 80 {
		wg.Go(func() {
			decision, err := replicas[i%2].Allow(context.Background(), clientIP)
			if err != nil {
				t.Error(err)
				return
			}
			if decision.Allowed {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != limit {
		t.Fatalf("80 concurrent hits allowed %d, want %d", allowed.Load(), limit)
	}
}

func TestIntegration_ScopesAndKeysAreSeparateBudgets(t *testing.T) {
	setup(t)
	store := replicaStore(t)
	login := store.Budget(loginScope, 1, time.Minute)
	token := store.Budget("auth.token_ip", 1, time.Minute)
	ctx := context.Background()
	for _, hit := range []struct {
		budget ratelimit.Budget
		key    string
	}{{login, clientIP}, {token, clientIP}, {login, "198.51.100.1"}} {
		if decision, err := hit.budget.Allow(ctx, hit.key); err != nil || !decision.Allowed {
			t.Fatalf("first hit of a fresh budget: %+v %v", decision, err)
		}
	}
	var stored string
	if err := db.admin.QueryRow(ctx, "SELECT key FROM shared_rate_limits WHERE key = $1", ratelimit.StoredKey(loginScope, clientIP)).Scan(&stored); err != nil {
		t.Fatalf("the row is not under sha256(scope|key): %v", err)
	}
}

func TestIntegration_ExhaustedPeeksWithoutSpending(t *testing.T) {
	setup(t)
	replicaA := replicaStore(t).Budget("auth.login_failures", 2, time.Minute)
	replicaB := replicaStore(t).Budget("auth.login_failures", 2, time.Minute)
	ctx := context.Background()
	for range 5 {
		if peek, err := replicaB.Exhausted(ctx, "identity"); err != nil || !peek.Allowed {
			t.Fatalf("peek of an unspent budget: %+v %v", peek, err)
		}
	}
	for range 2 {
		if decision, _ := replicaA.Allow(ctx, "identity"); !decision.Allowed {
			t.Fatal("peeks spent the budget")
		}
	}
	peek, err := replicaB.Exhausted(ctx, "identity")
	if err != nil || peek.Allowed {
		t.Fatalf("peek after another replica spent the budget: %+v %v", peek, err)
	}
	if peek.RetryAfter <= 0 || peek.RetryAfter > time.Minute {
		t.Fatalf("peek Retry-After %v, want (0, 1m]", peek.RetryAfter)
	}
}

func TestIntegration_RefundGivesBackOneHitOfItsOwnWindowOnly(t *testing.T) {
	setup(t)
	store := replicaStore(t)
	budget := store.Budget(loginScope, 2, time.Minute)
	ctx := context.Background()
	first, _ := budget.Allow(ctx, clientIP)
	second, _ := budget.Allow(ctx, clientIP)
	if !first.Allowed || !second.Allowed || first.WindowStart.IsZero() {
		t.Fatalf("hits within the budget: %+v %+v", first, second)
	}
	if err := budget.Refund(ctx, clientIP, second); err != nil {
		t.Fatal(err)
	}
	if decision, _ := budget.Allow(ctx, clientIP); !decision.Allowed {
		t.Fatal("the refunded hit was not given back")
	}
	refused, _ := budget.Allow(ctx, clientIP)
	if refused.Allowed {
		t.Fatal("allowed past the limit after one refund")
	}

	expireWindows(t)
	fresh, _ := budget.Allow(ctx, clientIP)
	if !fresh.Allowed {
		t.Fatal("an ended window still refuses")
	}
	if err := budget.Refund(ctx, clientIP, first); err != nil {
		t.Fatal(err)
	}
	if hits := hitsOf(t, loginScope, clientIP); hits != 1 {
		t.Fatalf("a refund from an ended window changed the new one: hits %d, want 1", hits)
	}
}

func TestIntegration_WindowExpiryRestoresTheBudget(t *testing.T) {
	setup(t)
	budget := replicaStore(t).Budget(loginScope, 1, time.Minute)
	ctx := context.Background()
	budget.Allow(ctx, clientIP)
	if decision, _ := budget.Allow(ctx, clientIP); decision.Allowed {
		t.Fatal("allowed past the limit")
	}
	expireWindows(t)
	if peek, _ := budget.Exhausted(ctx, clientIP); !peek.Allowed {
		t.Fatal("an ended window still reads as exhausted")
	}
	if decision, _ := budget.Allow(ctx, clientIP); !decision.Allowed {
		t.Fatal("an ended window still refuses")
	}
}

func TestIntegration_ResetForgetsTheKeyEverywhere(t *testing.T) {
	setup(t)
	replicaA := replicaStore(t).Budget("auth.login_failures", 1, time.Minute)
	replicaB := replicaStore(t).Budget("auth.login_failures", 1, time.Minute)
	ctx := context.Background()
	replicaA.Allow(ctx, "identity")
	if peek, _ := replicaB.Exhausted(ctx, "identity"); peek.Allowed {
		t.Fatal("the lock did not reach the other replica")
	}
	if err := replicaB.Reset(ctx, "identity"); err != nil {
		t.Fatal(err)
	}
	if peek, _ := replicaA.Exhausted(ctx, "identity"); !peek.Allowed {
		t.Fatal("Reset on one replica did not clear the lock on the other")
	}
}

func TestIntegration_SweepDeletesOnlyEndedWindows(t *testing.T) {
	setup(t)
	store := replicaStore(t)
	ctx := context.Background()
	store.Budget(loginScope, 5, time.Minute).Allow(ctx, "old")
	expireWindows(t)
	store.Budget(loginScope, 5, time.Minute).Allow(ctx, "live")
	deleted, err := store.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 || hitsOf(t, loginScope, "live") != 1 {
		t.Fatalf("sweep deleted %d rows; the live window must stay", deleted)
	}
}

func TestIntegration_CheckPassesForTheLeastPrivilegeRole(t *testing.T) {
	setup(t)
	if err := replicaStore(t).Check(context.Background()); err != nil {
		t.Fatalf("Check as the documented role: %v", err)
	}
}

func TestIntegration_MissingTableIsAnErrorWithAnSQLStateCause(t *testing.T) {
	setup(t)
	ctx := context.Background()
	if _, err := db.admin.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS empty"); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(db.limiter)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "empty"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := ratelimit.NewPostgres(pool)
	if err := store.Check(ctx); err == nil {
		t.Fatal("Check passed without the table")
	}
	decision, err := store.Budget(loginScope, 5, time.Minute).Allow(ctx, clientIP)
	if err == nil || decision.Allowed {
		t.Fatalf("Allow without the table = %+v, %v", decision, err)
	}
	if got := ratelimit.Cause(err); got != "sqlstate 42P01" {
		t.Fatalf("Cause = %q", got)
	}
}

// expireWindows ends every live window, as if the window had passed.
func expireWindows(t *testing.T) {
	t.Helper()
	if _, err := db.admin.Exec(context.Background(), "UPDATE shared_rate_limits SET expires_at = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
}

func hitsOf(t *testing.T, scope, key string) int {
	t.Helper()
	var hits int
	if err := db.admin.QueryRow(context.Background(), "SELECT hits FROM shared_rate_limits WHERE key = $1", ratelimit.StoredKey(scope, key)).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	return hits
}

// An address is free again when its window ends, not only when the sweep has
// deleted the row (EXC-1419).
func TestExhaustedAllowsAgainWhenTheWindowHasEnded(t *testing.T) {
	setup(t)
	const window = 500 * time.Millisecond
	budget := replicaStore(t).Budget(loginScope, 1, window)
	ctx := context.Background()
	if decision, err := budget.Allow(ctx, clientIP); err != nil || !decision.Allowed {
		t.Fatalf("first: %+v %v", decision, err)
	}
	if decision, err := budget.Exhausted(ctx, clientIP); err != nil || decision.Allowed {
		t.Fatalf("inside the window: %+v %v", decision, err)
	}
	time.Sleep(window + 100*time.Millisecond)
	if decision, err := budget.Exhausted(ctx, clientIP); err != nil || !decision.Allowed {
		t.Fatalf("after the window: %+v %v", decision, err)
	}
}
