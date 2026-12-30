package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/go-chi/chi/v5"
)

// liveOnly fails a count made with a context that has ended, as a real store does.
type liveOnly struct{ ratelimit.Budget }

func (b liveOnly) Allow(ctx context.Context, key string) (ratelimit.Decision, error) {
	if err := ctx.Err(); err != nil {
		return ratelimit.Decision{}, err
	}
	return b.Budget.Allow(ctx, key)
}

// EXC-1419: a guesser who hangs up before the answer still pays for the guess.
func TestACallerWhoHangsUpStillPaysForAWrongPassword(t *testing.T) {
	memory := ratelimit.MemoryFactory(standingClock())
	limits := NewRateLimitsFrom(officeConfig(), func(scope string, limit int, window time.Duration) ratelimit.Budget {
		return liveOnly{memory(scope, limit, window)}
	})
	var hangUp context.CancelFunc
	r := chi.NewRouter()
	r.With(limits.Login).Post("/auth/{orgSlug}/{projectId}/login", func(w http.ResponseWriter, _ *http.Request) {
		if hangUp != nil {
			hangUp()
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	call := func(gone bool) int {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if hangUp = nil; gone {
			hangUp = cancel
		}
		req := httptest.NewRequest(http.MethodPost, testLoginPath, strings.NewReader(loginBody)).WithContext(ctx)
		req.RemoteAddr = "203.0.113.9:1"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	for range 100 {
		call(true)
	}
	if code := call(false); code != http.StatusTooManyRequests {
		t.Fatalf("after a hundred guesses nobody waited for: %d", code)
	}
}

// endsWithCaller is a lookup that fails when the context it was given ends.
type endsWithCaller struct {
	asked   sync.Once
	started chan struct{}
	release chan struct{}
}

func (e *endsWithCaller) Cached(string) bool { return false }

func (e *endsWithCaller) Resolve(ctx context.Context, _ string) (string, error) {
	e.asked.Do(func() { close(e.started) })
	select {
	case <-e.release:
		return "proj-1", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// The first of an office to ask hanging up must not fail the lookup of the others.
func TestTheFirstCallerHangingUpDoesNotFailTheSharedLookup(t *testing.T) {
	res := &endsWithCaller{started: make(chan struct{}), release: make(chan struct{})}
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.Use(ResolveProject(res, nil))
		r.Get("/ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	})
	ask := func(ctx context.Context) <-chan int {
		code := make(chan int, 1)
		go func() {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/default/db-abc/ping", nil).WithContext(ctx))
			code <- w.Code
		}()
		return code
	}
	ctx, hangUp := context.WithCancel(context.Background())
	first := ask(ctx)
	<-res.started
	second := ask(context.Background())
	time.Sleep(50 * time.Millisecond)
	hangUp()
	time.Sleep(50 * time.Millisecond)
	close(res.release)
	<-first
	if code := <-second; code != http.StatusOK {
		t.Fatalf("the one who stayed got %d", code)
	}
}
