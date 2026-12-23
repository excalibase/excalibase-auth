package handler

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/excalibase/auth/internal/store"
)

var errLockStoreDown = errors.New("store down")

// downBudget is a shared budget whose store always errors.
type downBudget struct{}

func (downBudget) Allow(context.Context, string) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, errLockStoreDown
}

func (downBudget) Exhausted(context.Context, string) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, errLockStoreDown
}

func (downBudget) Refund(context.Context, string, ratelimit.Decision) error { return errLockStoreDown }
func (downBudget) Reset(context.Context, string) error                      { return errLockStoreDown }
func (downBudget) Reserve(context.Context, string) (ratelimit.Admission, error) {
	return ratelimit.Admission{}, errLockStoreDown
}

// A sign-in lock the store cannot read refuses the password check the way
// the limiter does: 503 with Retry-After, not a 429 that blames the client.
func TestCurrentPasswordMatches_UnreadableLockAnswers503(t *testing.T) {
	cfg := middleware.RateLimitConfig{Window: time.Minute, LoginPerIP: 3}
	limits := middleware.NewRateLimitsFrom(cfg, func(string, int, time.Duration) ratelimit.Budget { return downBudget{} })
	handler := &AuthHandler{limits: limits}
	current := "current-password"
	update := userUpdate{request: updateUserRequest{CurrentPassword: &current}}
	account := store.Account{Email: "alice@example.com", PasswordHash: "$2a$hash"}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/user", nil)

	if handler.currentPasswordMatches(rec, req, update, account) {
		t.Fatal("the password matched although the lock could not be read")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
	if seconds, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || seconds < 1 {
		t.Fatalf("Retry-After %q, want a positive number of seconds", rec.Header().Get("Retry-After"))
	}
}

// The refusal log names the route that was refused, not the login route.
func TestCurrentPasswordMatches_UnreadableLockLogsItsOwnRoute(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	cfg := middleware.RateLimitConfig{Window: time.Minute, LoginPerIP: 3}
	limits := middleware.NewRateLimitsFrom(cfg, func(string, int, time.Duration) ratelimit.Budget { return downBudget{} })
	current := "current-password"
	update := userUpdate{request: updateUserRequest{CurrentPassword: &current}}
	account := store.Account{Email: "alice@example.com", PasswordHash: "$2a$hash"}

	(&AuthHandler{limits: limits}).currentPasswordMatches(httptest.NewRecorder(), httptest.NewRequest(http.MethodPatch, "/user", nil), update, account)

	if !strings.Contains(logged.String(), "route=patch_user") {
		t.Fatalf("log %q does not name route=patch_user", logged.String())
	}
}
