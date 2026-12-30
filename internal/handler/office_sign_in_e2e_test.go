package handler

import (
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
)

// An office behind one address, with the limits and the line a pod runs with.
func TestIntegration_AnOfficeSignsInAtTheSameMoment(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	limits := middleware.NewRateLimits(middleware.RateLimitConfig{
		Window: time.Minute, RegisterPerIP: 1000, LoginPerIP: 100, TokenPerIP: 30,
		RegisterPerProject: 1000, LoginFailures: 5, FailureWindow: 15 * time.Minute,
	}, standingClock())
	fx, cleanup := setupIntegrationFixture(t, func(h *AuthHandler) *AuthHandler {
		return h.WithRateLimits(limits).WithHasher(auth.NewHasher(1, auth.DefaultHashWait))
	})
	defer cleanup()
	status := func(path string, body map[string]string) int {
		resp := postJSON(fx.srv, path, body)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	account := func(i int) map[string]string {
		return map[string]string{"email": fmt.Sprintf("office%d@test.com", i), "password": "correct-horse", "fullName": "Office"}
	}
	const people = 50
	for i := range people {
		if code := status(rlRegisterPath, account(i)); code != http.StatusCreated {
			t.Fatalf("register %d: %d", i, code)
		}
	}
	var in atomic.Int64
	var wg sync.WaitGroup
	for i := range people {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path, body := rlLoginPath, account(i)
			if i%2 == 1 {
				path, body["grant_type"] = rlTokenPath, "password"
			}
			if status(path, body) == http.StatusOK {
				in.Add(1)
			}
		}()
	}
	wg.Wait()
	if in.Load() != people {
		t.Fatalf("%d of %d got in", in.Load(), people)
	}

	// A hundred wrong passwords, most for accounts that do not exist, stop the
	// address; before that the answer is the same for both.
	for i := range 100 {
		email := fmt.Sprintf("nobody%d@test.com", i)
		if i < 4 {
			email = "office0@test.com"
		}
		if code := status(rlLoginPath, map[string]string{"email": email, "password": "wrong"}); code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d", i+1, code)
		}
	}
	if code := status(rlLoginPath, account(1)); code != http.StatusTooManyRequests {
		t.Fatalf("after a hundred wrong passwords: %d", code)
	}
}
