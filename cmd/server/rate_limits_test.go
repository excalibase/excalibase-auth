package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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

// A shared store that cannot be reached at start is logged, and the limits
// it backs refuse rather than fall back to per-replica counting.
func TestNewRateLimits_WithAnUnreachableDatabaseRefuses(t *testing.T) {
	settings := baseLimits()
	settings.DatabaseURL = "postgres://nobody:secret-pw@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"
	var logs logLines
	if code := limitedLogin(t, settings, &logs); code != http.StatusServiceUnavailable {
		t.Fatalf("login with an unreachable shared store: %d, want 503", code)
	}
	if !logs.contain("store_check_failed") {
		t.Fatalf("the failed start check was not logged: %q", logs)
	}
	if logs.contain("secret-pw") || logs.contain("127.0.0.1") {
		t.Fatalf("the log carries the DSN: %q", logs)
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
