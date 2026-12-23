package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	custommw "github.com/excalibase/auth/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// Two copies as they run, each with two connections to the shared store.
func TestNewRateLimits_ManySignInsAtOnceOverTwoCopies(t *testing.T) {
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
	if _, err := admin.Exec(ctx, `CREATE TABLE shared_rate_limits (key TEXT PRIMARY KEY, hits INT NOT NULL,
		window_start TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	settings := baseLimits()
	settings.LoginPerIP = 10000
	settings.DatabaseURL = dsn + "&pool_max_conns=2"
	var logs lockedLogs
	var copies []*custommw.RateLimits
	for range 2 {
		limits, stop, err := newRateLimits(ctx, settings, logs.logf)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		copies = append(copies, limits)
	}

	// atOnce counts the passwords a slow handler would have compared.
	atOnce := func(n int, address string, answer int) (int64, map[int]int) {
		var compared atomic.Int64
		var routers []http.Handler
		for _, limits := range copies {
			r := chi.NewRouter()
			r.With(limits.Login).Post("/auth/{orgSlug}/{projectId}/login", func(w http.ResponseWriter, _ *http.Request) {
				compared.Add(1)
				time.Sleep(50 * time.Millisecond)
				w.WriteHeader(answer)
			})
			routers = append(routers, r)
		}
		var (
			wg    sync.WaitGroup
			mu    sync.Mutex
			start = make(chan struct{})
			seen  = map[int]int{}
		)
		for i := range n {
			wg.Go(func() {
				<-start
				response := httptest.NewRecorder()
				routers[i%2].ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/auth/o/p/login",
					strings.NewReader(`{"email":"`+address+`"}`)))
				mu.Lock()
				defer mu.Unlock()
				seen[response.Code]++
			})
		}
		close(start)
		wg.Wait()
		return compared.Load(), seen
	}

	if compared, seen := atOnce(40, "wrong@example.com", http.StatusUnauthorized); compared > 5 {
		t.Errorf("%d passwords compared, limit 5 (%v)", compared, seen)
	}
	if _, seen := atOnce(20, "right@example.com", http.StatusOK); seen[http.StatusOK] != 20 {
		t.Errorf("right sign-ins: %v", seen)
	}
	if logs.contain("store_down") {
		t.Errorf("a burst was taken for an outage: %q", logs.lines())
	}
}
