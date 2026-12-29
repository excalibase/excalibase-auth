package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/ratelimit"
)

func roomyLimits() middleware.RateLimitConfig {
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
	return middleware.RateLimitConfig{
		Window: time.Minute, RegisterPerIP: 1000, LoginPerIP: 100, TokenPerIP: 1000,
		RegisterPerProject: 1000, LoginFailures: 1000, FailureWindow: 15 * time.Minute,
		TrustedProxyCIDRs: []*net.IPNet{loopback},
	}
}

// signInFrom posts a sign-in as a caller at address and returns the answer.
func signInFrom(t *testing.T, srv *httptest.Server, path, address string, body map[string]string) *http.Response {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", address)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return &http.Response{Header: http.Header{}}
	}
	res.Body.Close()
	return res
}

func officePerson(name, password string) map[string]string {
	return map[string]string{"email": name + "@test.com", "password": password, "fullName": "Person", "grant_type": "password"}
}

func TestIntegration_OneAccountMaySignInThirtyTimesAMinute(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	limits := middleware.NewRateLimits(roomyLimits())
	fx, cleanup := setupIntegrationFixture(t, func(h *AuthHandler) *AuthHandler { return h.WithRateLimits(limits) })
	defer cleanup()
	for _, name := range []string{"busy", "other"} {
		signInFrom(t, fx.srv, rlRegisterPath, "203.0.113.1", officePerson(name, "correct-horse"))
	}
	paths := []string{rlLoginPath, rlTokenPath}
	var in, refused atomic.Int64
	var wg sync.WaitGroup
	for i := range 45 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := signInFrom(t, fx.srv, paths[i%2], "203.0.113.9", officePerson("busy", "correct-horse"))
			switch res.StatusCode {
			case http.StatusOK:
				in.Add(1)
			case http.StatusTooManyRequests:
				if retry, err := strconv.Atoi(res.Header.Get("Retry-After")); err != nil || retry < 1 || retry > 60 {
					t.Errorf("Retry-After %q", res.Header.Get("Retry-After"))
				}
				refused.Add(1)
			}
		}()
		// The account's own lock admits a few checks at once; this is not about it.
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
	if in.Load() != 30 || refused.Load() != 15 {
		t.Fatalf("%d sessions and %d refusals, want 30 and 15", in.Load(), refused.Load())
	}
	// A stranger is told the same for this account as for one nobody has.
	for _, path := range paths {
		for _, name := range []string{"busy", "nobody"} {
			if code := signInFrom(t, fx.srv, path, "198.51.100.7", officePerson(name, "wrong-horse")).StatusCode; code != http.StatusUnauthorized {
				t.Fatalf("%s %s with a wrong password: %d", path, name, code)
			}
		}
	}
	if code := signInFrom(t, fx.srv, rlLoginPath, "203.0.113.9", officePerson("other", "correct-horse")).StatusCode; code != http.StatusOK {
		t.Fatalf("another account: %d", code)
	}
}

// awayBudget is the store not answering for one budget.
type awayBudget struct{ ratelimit.Budget }

func (awayBudget) Allow(context.Context, string) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, errors.New("store away")
}

func TestIntegration_ARightPasswordThatCannotBeCountedOpensNoSession(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	memory := ratelimit.MemoryFactory()
	limits := middleware.NewRateLimitsFrom(roomyLimits(), func(scope string, limit int, window time.Duration) ratelimit.Budget {
		if scope == "auth.right_sign_in" {
			return awayBudget{memory(scope, limit, window)}
		}
		return memory(scope, limit, window)
	})
	fx, cleanup := setupIntegrationFixture(t, func(h *AuthHandler) *AuthHandler { return h.WithRateLimits(limits) })
	defer cleanup()
	signInFrom(t, fx.srv, rlRegisterPath, "203.0.113.1", officePerson("away", "correct-horse"))
	res := signInFrom(t, fx.srv, rlLoginPath, "203.0.113.9", officePerson("away", "correct-horse"))
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
		t.Fatalf("%d, Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
}

// One address fills the line; the next address is served in its own turn, which
// only happens when the line is told who is calling.
func TestIntegration_ASecondAddressGetsTheNextTurn(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	limits := middleware.NewRateLimits(roomyLimits())
	hasher := auth.NewHasher(1, 30*time.Second)
	fx, cleanup := setupIntegrationFixture(t, func(h *AuthHandler) *AuthHandler {
		return h.WithRateLimits(limits).WithHasher(hasher).WithTrustedProxies(roomyLimits().TrustedProxyCIDRs)
	})
	defer cleanup()
	const flood = 60
	var served atomic.Int64
	var wg sync.WaitGroup
	for i := range flood {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signInFrom(t, fx.srv, rlLoginPath, "203.0.113.9", officePerson("ghost"+strconv.Itoa(i), "wrong-horse"))
			served.Add(1)
		}()
	}
	time.Sleep(150 * time.Millisecond)
	before := served.Load()
	signInFrom(t, fx.srv, rlLoginPath, "198.51.100.7", officePerson("late", "wrong-horse"))
	between := served.Load() - before
	wg.Wait()
	if before > flood/2 {
		t.Skipf("the line was not full: %d of %d already answered", before, flood)
	}
	if between > 8 {
		t.Fatalf("%d of the first address were served before the second got its turn", between)
	}
}
