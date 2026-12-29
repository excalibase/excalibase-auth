package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/projectid"
	"github.com/go-chi/chi/v5"
)

// slowResolver answers after release, and remembers the answer like the real one.
type slowResolver struct {
	release chan struct{}
	err     error
	asked   atomic.Int64
	cached  atomic.Bool
}

func (s *slowResolver) Cached(string) bool { return s.cached.Load() }

func (s *slowResolver) Resolve(context.Context, string) (string, error) {
	if s.cached.Load() {
		return "proj-1", nil
	}
	s.asked.Add(1)
	<-s.release
	if s.err != nil {
		return "", s.err
	}
	s.cached.Store(true)
	return "proj-1", nil
}

func atOnce(t *testing.T, res *slowResolver, admit func(http.ResponseWriter, *http.Request) bool, people int) map[int]int {
	t.Helper()
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.Use(ResolveProject(res, admit))
		r.Get("/ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	})
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range people {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/default/db-abc/ping", nil))
			mu.Lock()
			defer mu.Unlock()
			codes[w.Code]++
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(res.release)
	wg.Wait()
	return codes
}

// An office whose app's id is not cached yet is one lookup and one charge.
func TestRequestsForOneIDAtTheSameMomentShareALookup(t *testing.T) {
	for name, err := range map[string]error{"known": nil, "unavailable": projectid.ErrUnavailable} {
		res := &slowResolver{release: make(chan struct{}), err: err}
		var charged atomic.Int64
		codes := atOnce(t, res, func(http.ResponseWriter, *http.Request) bool { charged.Add(1); return true }, 50)
		want := http.StatusOK
		if err != nil {
			want = http.StatusServiceUnavailable
		}
		if codes[want] != 50 || charged.Load() != 1 || res.asked.Load() != 1 {
			t.Fatalf("%s: answers %v, %d charges, %d lookups", name, codes, charged.Load(), res.asked.Load())
		}
	}
}

// A refused first request does not decide for the others, who may be elsewhere.
func TestARefusedLookupLeavesTheOthersToAsk(t *testing.T) {
	res := &slowResolver{release: make(chan struct{})}
	var charges atomic.Int64
	codes := atOnce(t, res, func(w http.ResponseWriter, _ *http.Request) bool {
		if charges.Add(1) == 1 {
			time.Sleep(20 * time.Millisecond)
			w.WriteHeader(http.StatusTooManyRequests)
			return false
		}
		return true
	}, 10)
	if codes[http.StatusTooManyRequests] != 1 || codes[http.StatusOK] != 9 {
		t.Fatalf("answers %v", codes)
	}
}

func TestWhoGoesAwayStopsWaitingForTheSharedLookup(t *testing.T) {
	res := &slowResolver{release: make(chan struct{})}
	lookups := &sharedLookups{res: res, running: map[string]*sharedLookup{}}
	leader := make(chan struct{})
	go func() {
		defer close(leader)
		lookups.resolve(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "db-abc", nil)
	}()
	for res.asked.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err, admitted := lookups.resolve(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx), "db-abc", nil)
	if err != context.Canceled || !admitted {
		t.Fatalf("err=%v admitted=%v", err, admitted)
	}
	close(res.release)
	<-leader
}
