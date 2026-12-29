package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type logLines []string

func (l *logLines) logf(format string, args ...any) {
	*l = append(*l, fmt.Sprintf(format, args...))
}

func (l logLines) contain(part string) bool {
	for _, line := range l {
		if strings.Contains(line, part) {
			return true
		}
	}
	return false
}

func limitedLogin(t *testing.T, settings config.RateLimit, logs *logLines) int {
	t.Helper()
	limits, stop, err := newRateLimits(context.Background(), settings, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	r := chi.NewRouter()
	r.With(limits.Login).Post("/auth/{orgSlug}/{projectId}/login", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	response := httptest.NewRecorder()
	r.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/auth/o/p/login", strings.NewReader(`{"email":"a@example.com"}`)))
	return response.Code
}

func baseLimits() config.RateLimit {
	return config.RateLimit{WindowSeconds: 60, LoginPerIP: 5, LoginFailures: 5, LoginFailureWindowSeconds: 900}
}

func TestNewRateLimits_WithoutADatabaseWarnsThatLimitsArePerReplica(t *testing.T) {
	var logs logLines
	if code := limitedLogin(t, baseLimits(), &logs); code != http.StatusOK {
		t.Fatalf("in-process limits refused a first login: %d", code)
	}
	if !logs.contain("WARNING") || !logs.contain("per replica") || !logs.contain("RATE_LIMIT_DATABASE_URL") {
		t.Fatalf("no loud per-replica warning: %q", logs)
	}
}

// loginAgain signs in n times through one set of limits and returns the codes.
func loginAgain(t *testing.T, settings config.RateLimit, logs *logLines, n int) []int {
	t.Helper()
	limits, stop, err := newRateLimits(context.Background(), settings, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	r := chi.NewRouter()
	r.With(limits.Login).Post("/auth/{orgSlug}/{projectId}/login", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	codes := make([]int, 0, n)
	for range n {
		response := httptest.NewRecorder()
		r.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/auth/o/p/login", strings.NewReader(`{"email":"a@example.com"}`)))
		codes = append(codes, response.Code)
	}
	return codes
}

// A shared store that cannot be reached is logged and counted in a metric, and
// this replica holds the limit on its own instead of refusing every sign-in.
func TestNewRateLimits_WithAnUnreachableDatabaseCountsPerReplica(t *testing.T) {
	settings := baseLimits()
	settings.DatabaseURL = "postgres://nobody:secret-pw@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"
	var logs logLines
	codes := loginAgain(t, settings, &logs, 6)
	if want := "[401 401 401 401 401 429]"; fmt.Sprint(codes) != want {
		t.Fatalf("logins with an unreachable shared store = %v, want %s", codes, want)
	}
	if !logs.contain("auth.rate_limit.store_down") {
		t.Fatalf("the outage was not logged: %q", logs)
	}
	if got := testutil.ToFloat64(metrics.RateLimitStoreDown); got != 1 {
		t.Fatalf("auth_rate_limit_store_down = %v, want 1", got)
	}
	if logs.contain("secret-pw") || logs.contain("127.0.0.1") {
		t.Fatalf("the log carries the DSN: %q", logs)
	}
}

// A store that takes the connection and never answers may cost a sign-in only
// a moment, and the next ones nothing.
func TestNewRateLimits_AHungStoreCostsASignInLittle(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	settings := baseLimits()
	settings.DatabaseURL = "postgres://u:p@" + listener.Addr().String() + "/none?sslmode=disable"
	var logs logLines
	limits, stop, err := newRateLimits(context.Background(), settings, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	served := func() time.Duration {
		r := chi.NewRouter()
		r.With(limits.Login).Post("/login", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		response := httptest.NewRecorder()
		start := time.Now()
		r.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"email":"a@example.com"}`)))
		if response.Code != http.StatusOK {
			t.Fatalf("login with a hung store: %d", response.Code)
		}
		return time.Since(start)
	}
	if first := served(); first > time.Second {
		t.Fatalf("the first sign-in waited %s for a hung store", first)
	}
	if next := served(); next > 100*time.Millisecond {
		t.Fatalf("a later sign-in waited %s for a store known to be down", next)
	}
}

func TestNewRateLimits_MalformedDSNIsAnErrorWithoutThePassword(t *testing.T) {
	settings := baseLimits()
	settings.DatabaseURL = "postgres://nobody:secret-pw@127.0.0.1:notaport/none"
	var logs logLines
	_, _, err := newRateLimits(context.Background(), settings, logs.logf)
	if err == nil {
		t.Fatal("a malformed DSN was accepted")
	}
	if strings.Contains(err.Error(), "secret-pw") {
		t.Fatalf("the error carries the password: %v", err)
	}
}

func TestSweepRateLimits_LogsAFailedSweepAndStopsWithItsContext(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://nobody:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	lines := make(chan string, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		sweepRateLimits(ctx, ratelimit.NewPostgres(pool), time.Millisecond, func(format string, args ...any) {
			select {
			case lines <- fmt.Sprintf(format, args...):
			default:
			}
		})
		close(done)
	}()
	if line := <-lines; !strings.Contains(line, "sweep_failed") {
		t.Fatalf("log line %q", line)
	}
	cancel()
	<-done
}
