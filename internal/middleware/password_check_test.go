package middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// held admits every place of one account and leaves them held.
func held(t *testing.T, limits *RateLimits, address string) []*PasswordCheck {
	t.Helper()
	var checks []*PasswordCheck
	for range testConfig().LoginFailures {
		check, ok := begin(limits, address, httptest.NewRecorder())
		if !ok {
			t.Fatal("a free place was refused")
		}
		checks = append(checks, check)
	}
	return checks
}

func begin(limits *RateLimits, address string, w http.ResponseWriter) (*PasswordCheck, bool) {
	req := httptest.NewRequest(http.MethodPost, testLoginPath, nil)
	return limits.BeginPasswordCheck(w, req, routeLogin, "proj", address)
}

func assertTooManyAtOnce(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") != "1" || body.Error != tooManyAtOnce {
		t.Fatalf("got %d Retry-After %q %q", rr.Code, rr.Header().Get("Retry-After"), body.Error)
	}
}

func TestASignInWaitsOnlySoLongForAPlace(t *testing.T) {
	limits := NewRateLimits(testConfig())
	limits.checkWait = 100 * time.Millisecond
	held(t, limits, "a@example.com")
	rr := httptest.NewRecorder()
	start := time.Now()
	if _, ok := begin(limits, "a@example.com", rr); ok {
		t.Fatal("admitted above the limit")
	}
	if waited := time.Since(start); waited < limits.checkWait {
		t.Fatalf("refused after %s without waiting", waited)
	}
	assertTooManyAtOnce(t, rr)
}

func TestASignInGetsThePlaceAnotherGivesBack(t *testing.T) {
	limits := NewRateLimits(testConfig())
	checks := held(t, limits, "a@example.com")
	time.AfterFunc(50*time.Millisecond, checks[0].Close)
	if _, ok := begin(limits, "a@example.com", httptest.NewRecorder()); !ok {
		t.Fatal("the freed place was not taken")
	}
}

// Above the bounds nobody waits.
func TestWaitingIsBoundedPerAccountAndPerCopy(t *testing.T) {
	for name, tc := range map[string]struct{ accounts, each int }{
		"one account": {1, maxWaitingPerAccount},
		"the copy":    {maxWaitingPerCopy / maxWaitingPerAccount, maxWaitingPerAccount},
	} {
		limits := NewRateLimits(testConfig())
		limits.checkWait = time.Minute
		ctx, giveUp := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		for account := range tc.accounts {
			address := fmt.Sprintf("%d@example.com", account)
			held(t, limits, address)
			for range tc.each {
				wg.Go(func() {
					req := httptest.NewRequest(http.MethodPost, testLoginPath, nil).WithContext(ctx)
					limits.BeginPasswordCheck(httptest.NewRecorder(), req, routeLogin, "proj", address)
				})
			}
		}
		for deadline := time.Now().Add(5 * time.Second); limits.waiting.count() < tc.accounts*tc.each; {
			if time.Now().After(deadline) {
				t.Fatalf("%s: only %d waiting", name, limits.waiting.count())
			}
			time.Sleep(time.Millisecond)
		}
		address := "0@example.com"
		if tc.accounts > 1 {
			address = "other@example.com"
			held(t, limits, address)
		}
		rr := httptest.NewRecorder()
		start := time.Now()
		if _, ok := begin(limits, address, rr); ok || time.Since(start) > time.Second {
			t.Fatalf("%s: admitted=%v after %s", name, ok, time.Since(start))
		}
		assertTooManyAtOnce(t, rr)
		giveUp()
		wg.Wait()
		if left := limits.waiting.count(); left != 0 {
			t.Fatalf("%s: %d still counted as waiting", name, left)
		}
	}
}

// Only a wrong password uses the budget up.
func TestOnlyAWrongPasswordIsCounted(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"refused account": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"outage":          func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"panic":           func(http.ResponseWriter, *http.Request) { panic("boom") },
	} {
		cfg := testConfig()
		cfg.LoginPerIP = 100
		limits := NewRateLimits(cfg)
		limits.checkWait = 0
		guarded := limits.Login(handler)
		for range cfg.LoginFailures + 2 {
			func() {
				defer func() { _ = recover() }()
				if rr := post(guarded, testLoginPath, "203.0.113.1", loginBody); rr.Code == http.StatusTooManyRequests {
					t.Errorf("%s: counted, or the place was kept", name)
				}
			}()
		}
	}
}

// A PATCH /user body is kept while waiting, so only a small one may wait.
func TestALargeRequestDoesNotWaitForAPlace(t *testing.T) {
	limits := NewRateLimits(testConfig())
	limits.checkWait = time.Minute
	held(t, limits, "a@example.com")
	req := httptest.NewRequest(http.MethodPatch, testLoginPath, strings.NewReader(strings.Repeat("a", maxWaitingBody+1)))
	rr := httptest.NewRecorder()
	start := time.Now()
	if _, ok := limits.BeginPasswordCheck(rr, req, routeLogin, "proj", "a@example.com"); ok || time.Since(start) > time.Second {
		t.Fatalf("admitted=%v after %s", ok, time.Since(start))
	}
	assertTooManyAtOnce(t, rr)
}
