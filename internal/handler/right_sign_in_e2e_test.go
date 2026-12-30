package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/excalibase/auth/internal/testmysql"
)

func roomyLimits() middleware.RateLimitConfig {
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
	return middleware.RateLimitConfig{
		Window: time.Minute, RegisterPerIP: 1000, LoginPerIP: 100, TokenPerIP: 1000,
		RegisterPerProject: 1000, LoginFailures: 1000, FailureWindow: 15 * time.Minute,
		TrustedProxyCIDRs: []*net.IPNet{loopback},
	}
}

// standingClock gives the limiter a time that does not move, so what a limit has
// used does not come back while a slow machine is still counting up to it.
func standingClock() ratelimit.Option {
	at := time.Unix(1_700_000_000, 0)
	return ratelimit.WithClock(func() time.Time { return at })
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
	fx, cleanup := setupIntegrationFixture(t, limitedBehindAProxy)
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
	// The limit is for this account at this address: another address gets in.
	if code := signInFrom(t, fx.srv, rlLoginPath, "198.51.100.7", officePerson("busy", "correct-horse")).StatusCode; code != http.StatusOK {
		t.Fatalf("the same account from another address: %d", code)
	}
}

// limitedBehindAProxy applies the limits and takes the caller's address from the
// test server's own loopback, standing in for the proxy.
func limitedBehindAProxy(h *AuthHandler) *AuthHandler {
	config := roomyLimits()
	return h.WithRateLimits(middleware.NewRateLimits(config, standingClock())).WithTrustedProxies(config.TrustedProxyCIDRs)
}

// Whoever knows only the password must not keep the owner out (EXC-1419).
func TestIntegration_AStrangerWithThePasswordDoesNotKeepTheOwnerOut(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	t.Run("postgres", func(t *testing.T) {
		fx, cleanup := setupIntegrationFixture(t, limitedBehindAProxy)
		defer cleanup()
		strangerThenOwner(t, fx, "/auth/test-org/test-project")
	})
	t.Run("mysql", func(t *testing.T) {
		var server *testmysql.Server
		fx, _ := setupMySQLFixtureOn(t, false, &server, limitedBehindAProxy)
		strangerThenOwner(t, fx, mysqlProject)
	})
}

// strangerThenOwner sends 40 right passwords from one address and then signs in
// 20 times from another, over both ways in.
func strangerThenOwner(t *testing.T, fx *integrationFixture, project string) {
	t.Helper()
	person := officePerson("owner", "correct-horse")
	if code := signInFrom(t, fx.srv, project+"/register", "192.0.2.1", person).StatusCode; code >= http.StatusMultipleChoices {
		t.Fatalf("register: %d", code)
	}
	paths := []string{project + "/login", project + "/token"}
	for i := range 40 {
		signInFrom(t, fx.srv, paths[i%2], "203.0.113.9", person)
	}
	in := 0
	for i := range 20 {
		if signInFrom(t, fx.srv, paths[i%2], "198.51.100.7", person).StatusCode == http.StatusOK {
			in++
		}
	}
	if in != 20 {
		t.Fatalf("the owner signed in %d of 20 times", in)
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
	// The test holds the only turn until everybody is in the line.
	line := (*auth.Line)(reflect.ValueOf(hasher).Elem().FieldByName("line").UnsafePointer())
	release, free := line.TryEnter()
	if !free {
		t.Fatal("the only turn is taken")
	}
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
	waitForLine(t, line, flood)
	answered := make(chan int64, 1)
	go func() {
		signInFrom(t, fx.srv, rlLoginPath, "198.51.100.7", officePerson("late", "wrong-horse"))
		answered <- served.Load()
	}()
	waitForLine(t, line, flood+1)
	release()
	between := <-answered
	wg.Wait()
	if between > 8 {
		t.Fatalf("%d of the first address were served before the second got its turn", between)
	}
}

// waitForLine returns once n callers wait for a turn.
func waitForLine(t *testing.T, line *auth.Line, n int) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); line.Waiting() != n; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d waiting, want %d", line.Waiting(), n)
		}
	}
}
