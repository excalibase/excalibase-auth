package main

import (
	"context"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// A store that answers reads and refuses writes stays down, and the replica
// goes back to it by itself once it takes writes again.
func TestNewRateLimits_GoesBackOnlyToAStoreThatCounts(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker")
	}
	ctx := context.Background()
	container, err := tcpostgres.Run(ctx, "postgres:16-alpine", tcpostgres.WithDatabase("limits"),
		tcpostgres.WithUsername("limits"), tcpostgres.WithPassword("limits"), tcpostgres.BasicWaitStrategies())
	testcontainers.CleanupContainer(t, container)
	if err != nil {
		t.Fatal(err)
	}
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	const readOnlyStore = `CREATE TABLE shared_rate_limits (key TEXT PRIMARY KEY, hits INT NOT NULL,
			window_start TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL);
		CREATE ROLE limiter LOGIN PASSWORD 'limiter';
		GRANT SELECT ON shared_rate_limits TO limiter;`
	if _, err := admin.Exec(ctx, readOnlyStore); err != nil {
		t.Fatal(err)
	}
	every := rateLimitProbeEvery
	rateLimitProbeEvery = 20 * time.Millisecond
	t.Cleanup(func() { rateLimitProbeEvery = every })

	config := admin.Config().ConnConfig
	settings := baseLimits()
	settings.DatabaseURL = "postgres://limiter:limiter@" + config.Host + ":" + portOf(config.Port) + "/limits?sslmode=disable"
	var logs lockedLogs
	_, stop, err := newRateLimits(ctx, settings, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)

	down := func() float64 { return testutil.ToFloat64(metrics.RateLimitStoreDown) }
	time.Sleep(300 * time.Millisecond)
	if down() != 1 || logs.contain("store_recovered") {
		t.Fatalf("a store that refuses writes: down=%v, logs %q", down(), logs.lines())
	}
	if _, err := admin.Exec(ctx, "GRANT INSERT, UPDATE, DELETE ON shared_rate_limits TO limiter"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for down() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if down() != 0 {
		t.Fatalf("the replica never went back: %q", logs.lines())
	}
}
