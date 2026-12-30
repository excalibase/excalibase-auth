package middleware

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/go-chi/chi/v5"
)

const refreshGrantBody = `{"grant_type":"refresh_token","refresh_token":"x"}`

// signInRouter answers what status says, for /login and /token.
func signInRouter(limits *RateLimits, status *atomic.Int64) chi.Router {
	answer := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(status.Load())) }
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.With(limits.Login).Post("/login", answer)
		r.With(limits.Token).Post("/token", answer)
	})
	return r
}

func officeConfig() RateLimitConfig {
	cfg := testConfig()
	cfg.LoginPerIP, cfg.LoginFailures = 100, 1000
	return cfg
}

func answering(code int) *atomic.Int64 {
	status := &atomic.Int64{}
	status.Store(int64(code))
	return status
}

// standingClock gives the limiter a time that does not move, so what a limit has
// used does not come back while a slow machine is still counting up to it.
func standingClock() ratelimit.Option {
	return ratelimit.WithClock((&fakeClock{now: time.Unix(1_700_000_000, 0)}).Now)
}

func TestOneAddressMaySendAHundredWrongPasswords(t *testing.T) {
	status := answering(http.StatusUnauthorized)
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	r := signInRouter(NewRateLimits(officeConfig(), ratelimit.WithClock(clock.Now)), status)
	for i := range 100 {
		path, body := testLoginPath, loginBody
		if i%2 == 1 {
			path, body = testTokenPath, passwordGrantBody
		}
		if rr := post(r, path, "203.0.113.9", body); rr.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d", i+1, rr.Code)
		}
	}
	status.Store(http.StatusOK)
	for _, path := range []string{testLoginPath, testTokenPath} {
		rr := post(r, path, "203.0.113.9", passwordGrantBody)
		if retry, err := strconv.Atoi(rr.Header().Get("Retry-After")); rr.Code != http.StatusTooManyRequests || err != nil || retry < 1 {
			t.Fatalf("%s after a hundred wrong: %d %v", path, rr.Code, rr.Header())
		}
		assertRateLimitedResponse(t, rr)
	}
	if rr := post(r, testTokenPath, "203.0.113.9", refreshGrantBody); rr.Code != http.StatusOK {
		t.Fatalf("another grant needs no password: %d", rr.Code)
	}
	if rr := post(r, testLoginPath, "203.0.113.10", loginBody); rr.Code != http.StatusOK {
		t.Fatalf("another address: %d", rr.Code)
	}
}

func TestRightPasswordsAndOtherAnswersAreNeverCounted(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusForbidden, http.StatusServiceUnavailable, http.StatusBadRequest} {
		status := answering(code)
		r := signInRouter(NewRateLimits(officeConfig()), status)
		for i := range 300 {
			path := testLoginPath
			if i%2 == 1 {
				path = testTokenPath
			}
			if rr := post(r, path, "203.0.113.9", passwordGrantBody); rr.Code != code {
				t.Fatalf("answer %d, attempt %d: %d", code, i+1, rr.Code)
			}
		}
	}
}

// What cannot be read is refused as before, in both ways in.
func TestAnUnreadableSignInBodyIsRefused(t *testing.T) {
	r := signInRouter(NewRateLimits(officeConfig()), answering(http.StatusOK))
	for _, path := range []string{testLoginPath, testTokenPath} {
		for _, body := range []string{"", "not json", `{"grant_type":"password"}`} {
			if rr := post(r, path, "203.0.113.9", body); rr.Code != http.StatusBadRequest {
				t.Errorf("%s %q: %d", path, body, rr.Code)
			}
		}
	}
}

func TestAStoreThatCannotReadTheWrongPasswordLimitRefuses(t *testing.T) {
	r := signInRouter(NewRateLimitsFrom(officeConfig(), failingScope(scopeWrongPasswordIP)), answering(http.StatusOK))
	for _, path := range []string{testLoginPath, testTokenPath} {
		rr := post(r, path, "203.0.113.9", passwordGrantBody)
		if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
			t.Fatalf("%s: %d %v", path, rr.Code, rr.Header())
		}
	}
}

// countRefused reads the limit but cannot write it.
type countRefused struct{ ratelimit.Budget }

func (countRefused) Allow(context.Context, string) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, context.DeadlineExceeded
}

func TestAWrongPasswordThatCannotBeCountedKeepsItsAnswer(t *testing.T) {
	memory := ratelimit.MemoryFactory()
	r := signInRouter(NewRateLimitsFrom(officeConfig(), func(scope string, limit int, window time.Duration) ratelimit.Budget {
		if scope == scopeWrongPasswordIP {
			return countRefused{memory(scope, limit, window)}
		}
		return memory(scope, limit, window)
	}), answering(http.StatusUnauthorized))
	if rr := post(r, testLoginPath, "203.0.113.9", loginBody); rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d", rr.Code)
	}
}

func TestWrongPasswordsSentAtOnceAreAllCounted(t *testing.T) {
	r := signInRouter(NewRateLimits(officeConfig(), standingClock()), answering(http.StatusUnauthorized))
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			post(r, testLoginPath, "203.0.113.9", loginBody)
		}()
	}
	wg.Wait()
	if rr := post(r, testLoginPath, "203.0.113.9", loginBody); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("after 200 at once: %d", rr.Code)
	}
}
