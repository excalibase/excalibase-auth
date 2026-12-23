package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

const (
	atOnceLimit  = 5
	wrongAtOnce  = 40
	rightAtOnce  = 20
	sharedTable  = "CREATE TABLE shared_rate_limits (key TEXT PRIMARY KEY, hits INT NOT NULL, window_start TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL)"
	replacement  = "brand-new-password"
	wrongAttempt = "not-the-password"
)

func atOnceConfig() middleware.RateLimitConfig {
	return middleware.RateLimitConfig{
		Window: time.Hour, RegisterPerIP: 10000, LoginPerIP: 10000, TokenPerIP: 10000, OTPPerIP: 10000,
		RegisterPerProject: 10000, LoginFailures: atOnceLimit, FailureWindow: time.Hour,
	}
}

// copies is one fixture served by one or more server copies.
type copies struct {
	fx     *otpFixture
	urls   []string
	hashes *countingHasher
}

// sharedStore is a limiter database, and a way to open one copy's pool on it.
func sharedStore(t *testing.T) func() *middleware.RateLimits {
	t.Helper()
	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:16-alpine", postgres.WithDatabase("limits"),
		postgres.WithUsername("limits"), postgres.WithPassword("limits"), postgres.BasicWaitStrategies())
	testcontainers.CleanupContainer(t, container)
	if err != nil {
		t.Fatal(err)
	}
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	open := func() *pgxpool.Pool {
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	if _, err := open().Exec(ctx, sharedTable); err != nil {
		t.Fatal(err)
	}
	return func() *middleware.RateLimits {
		return middleware.NewRateLimitsFrom(atOnceConfig(), ratelimit.NewPostgres(open()).Budget)
	}
}

func newCopies(t *testing.T, limits ...*middleware.RateLimits) copies {
	t.Helper()
	hashes := &countingHasher{real: auth.NewHasher(4, time.Minute)}
	fx := newPostgresOTPFixture(t, func(h *AuthHandler) { h.WithHasher(hashes).WithRateLimits(limits[0]) })
	served := copies{fx: fx, urls: []string{fx.srv.URL}, hashes: hashes}
	for _, own := range limits[1:] {
		h := NewAuthHandler(fx.newManager(), fx.jwtSvc, 604800).WithHasher(hashes).WithRateLimits(own)
		h.signInMaxAge = 0
		r := chi.NewRouter()
		r.Route("/auth", h.Routes)
		srv := httptest.NewServer(r)
		t.Cleanup(srv.Close)
		served.urls = append(served.urls, srv.URL)
	}
	return served
}

// atOnce sends n requests together, spread over the copies.
func (c copies) atOnce(t *testing.T, n int, method, path, bearer, body string) map[int]int {
	t.Helper()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		start = make(chan struct{})
		seen  = map[int]int{}
	)
	for i := range n {
		url := c.urls[i%len(c.urls)]
		wg.Go(func() {
			<-start
			status := c.fx.sendTo(t, url, method, path, bearer, body)
			mu.Lock()
			defer mu.Unlock()
			seen[status]++
		})
	}
	close(start)
	wg.Wait()
	return seen
}

func signInBodies(address, password string) map[string]string {
	return map[string]string{
		loginRoute: `{"email":"` + address + `","password":"` + password + `"}`,
		tokenRoute: `{"grant_type":"password","email":"` + address + `","password":"` + password + `"}`,
	}
}

func wrongPasswordsAtOnce(t *testing.T, served copies) {
	for _, path := range []string{loginRoute, tokenRoute} {
		_, address := served.fx.passwordAccount(t, "at-once-wrong")
		delete(mailboxSeq, "at-once-wrong")
		before := served.hashes.checks.Load()
		seen := served.atOnce(t, wrongAtOnce, http.MethodPost, oauthProject+path, "", signInBodies(address, wrongAttempt)[path])
		if compared := served.hashes.checks.Load() - before; compared > atOnceLimit {
			t.Errorf("%s: %d passwords compared, limit %d (%v)", path, compared, atOnceLimit, seen)
		}
		if seen[http.StatusUnauthorized] > atOnceLimit || seen[http.StatusOK] != 0 {
			t.Errorf("%s: statuses %v", path, seen)
		}
	}
	session, _ := served.fx.passwordAccount(t, "at-once-user")
	delete(mailboxSeq, "at-once-user")
	stale := served.fx.staleToken(t, session, time.Now().Add(-10*time.Minute))
	before := served.hashes.checks.Load()
	seen := served.atOnce(t, wrongAtOnce, http.MethodPatch, userPath, stale,
		`{"password":"`+replacement+`","currentPassword":"`+wrongAttempt+`"}`)
	if compared := served.hashes.checks.Load() - before; compared > atOnceLimit {
		t.Errorf("PATCH /user: %d passwords compared, limit %d (%v)", compared, atOnceLimit, seen)
	}
}

func rightPasswordsAtOnce(t *testing.T, served copies) {
	for _, path := range []string{loginRoute, tokenRoute} {
		_, address := served.fx.passwordAccount(t, "at-once-right")
		delete(mailboxSeq, "at-once-right")
		seen := served.atOnce(t, rightAtOnce, http.MethodPost, oauthProject+path, "", signInBodies(address, oauthPassword)[path])
		if seen[http.StatusOK] != rightAtOnce {
			t.Errorf("%s: statuses %v, want %d sign-ins", path, seen, rightAtOnce)
		}
	}
}

func TestIntegration_ManyAttemptsAtOnceOnOneCopy(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	served := newCopies(t, middleware.NewRateLimits(atOnceConfig()))
	wrongPasswordsAtOnce(t, served)
	rightPasswordsAtOnce(t, served)
}

func TestIntegration_ManyAttemptsAtOnceOnTwoCopies(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	open := sharedStore(t)
	served := newCopies(t, open(), open())
	wrongPasswordsAtOnce(t, served)
	rightPasswordsAtOnce(t, served)
}
