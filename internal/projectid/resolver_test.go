package projectid

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/token"
)

type stub struct {
	status int
	body   string
	calls  atomic.Int32
	path   atomic.Value
	bearer atomic.Value
}

func (s *stub) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		s.path.Store(r.URL.EscapedPath())
		s.bearer.Store(r.Header.Get("Authorization"))
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(s.body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newResolver(url string, c *clock) *Resolver {
	r := New(url, token.Literal("svc-token"), 30*time.Second)
	r.now = c.Now
	return r
}

func okStub(key string) *stub {
	return &stub{status: http.StatusOK, body: `{"projectId":"` + key + `"}`}
}

func TestResolveReadsTheInternalKeyFromProjectInfo(t *testing.T) {
	s := okStub("proj-1")
	srv := s.serve(t)

	got, err := newResolver(srv.URL, &clock{now: time.Unix(0, 0)}).Resolve(context.Background(), "db-abc")
	if err != nil || got != "proj-1" {
		t.Fatalf("Resolve = %q, %v; want proj-1", got, err)
	}
	if p := s.path.Load(); p != "/projects/db-abc/info" {
		t.Errorf("path = %v", p)
	}
	if b := s.bearer.Load(); b != "Bearer svc-token" {
		t.Errorf("bearer = %v", b)
	}
}

func TestInternalKeysPassThroughWithoutALookup(t *testing.T) {
	s := okStub("other")
	srv := s.serve(t)

	got, err := newResolver(srv.URL, &clock{now: time.Unix(0, 0)}).Resolve(context.Background(), "proj-1")
	if err != nil || got != "proj-1" || s.calls.Load() != 0 {
		t.Errorf("Resolve = %q, %v, calls %d; want proj-1, nil, 0", got, err, s.calls.Load())
	}
}

func TestBadShapeIsRefusedBeforeAnyLookup(t *testing.T) {
	s := okStub("proj-1")
	srv := s.serve(t)
	r := newResolver(srv.URL, &clock{now: time.Unix(0, 0)})

	for _, id := range []string{"db-", "db-a/b", "db-a b", "db-a%2fb", "db-a.b", "db-" + strings.Repeat("a", 62)} {
		if _, err := r.Resolve(context.Background(), id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Resolve(%q) err = %v, want ErrNotFound", id, err)
		}
	}
	if s.calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", s.calls.Load())
	}
	// 64 characters is the longest accepted.
	if _, err := r.Resolve(context.Background(), "db-"+strings.Repeat("a", 61)); err != nil {
		t.Errorf("64-char id refused: %v", err)
	}
}

func TestAnswerIsCachedForTheTTLThenAsksAgain(t *testing.T) {
	s := okStub("proj-1")
	srv := s.serve(t)
	c := &clock{now: time.Unix(0, 0)}
	r := newResolver(srv.URL, c)

	for range 3 {
		if _, err := r.Resolve(context.Background(), "db-abc"); err != nil {
			t.Fatal(err)
		}
	}
	if s.calls.Load() != 1 || !r.Cached("db-abc") {
		t.Fatalf("calls = %d cached = %v, want 1 true", s.calls.Load(), r.Cached("db-abc"))
	}
	c.now = c.now.Add(31 * time.Second)
	if r.Cached("db-abc") {
		t.Error("entry still cached after the TTL")
	}
	if _, err := r.Resolve(context.Background(), "db-abc"); err != nil || s.calls.Load() != 2 {
		t.Errorf("err = %v calls = %d, want nil 2", err, s.calls.Load())
	}
}

func TestNotFoundIsRefusedAndCachedBriefly(t *testing.T) {
	s := &stub{status: http.StatusNotFound, body: `{}`}
	srv := s.serve(t)
	c := &clock{now: time.Unix(0, 0)}
	r := newResolver(srv.URL, c)

	for range 3 {
		if _, err := r.Resolve(context.Background(), "db-nope"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("err = %v, want ErrNotFound", err)
		}
	}
	if s.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1 (negative answer cached)", s.calls.Load())
	}
	c.now = c.now.Add(31 * time.Second)
	_, _ = r.Resolve(context.Background(), "db-nope")
	if s.calls.Load() != 2 {
		t.Errorf("calls = %d, want 2 after expiry", s.calls.Load())
	}
}

func TestOutageIsUnavailableAndNeverCached(t *testing.T) {
	s := &stub{status: http.StatusBadGateway, body: `x`}
	srv := s.serve(t)
	r := newResolver(srv.URL, &clock{now: time.Unix(0, 0)})

	for range 2 {
		if _, err := r.Resolve(context.Background(), "db-abc"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v, want ErrUnavailable", err)
		}
	}
	if s.calls.Load() != 2 {
		t.Errorf("calls = %d, want 2 (outage not cached)", s.calls.Load())
	}
}

func TestAnAnswerThatIsNotAnInternalKeyIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"empty":       `{"projectId":""}`,
		"missing":     `{}`,
		"other db id": `{"projectId":"db-other"}`,
		"bad shape":   `{"projectId":"proj/../x"}`,
		"not json":    `nope`,
	} {
		s := &stub{status: http.StatusOK, body: body}
		srv := s.serve(t)
		_, err := newResolver(srv.URL, &clock{now: time.Unix(0, 0)}).Resolve(context.Background(), "db-abc")
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: err = %v, want ErrUnavailable", name, err)
		}
	}
}

func TestMissingTokenFailsWithoutACall(t *testing.T) {
	s := okStub("proj-1")
	srv := s.serve(t)
	r := New(srv.URL, token.Literal(""), time.Minute)
	if _, err := r.Resolve(context.Background(), "db-abc"); !errors.Is(err, ErrUnavailable) || s.calls.Load() != 0 {
		t.Errorf("err = %v calls = %d", err, s.calls.Load())
	}
}

func TestCacheIsBoundedAndHoldsOnlyDBIDs(t *testing.T) {
	s := okStub("proj-1")
	srv := s.serve(t)
	r := newResolver(srv.URL, &clock{now: time.Unix(0, 0)})
	r.maxEntries = 2

	for _, id := range []string{"db-a", "db-b", "db-c", "proj-1"} {
		if _, err := r.Resolve(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.cache) > 2 {
		t.Errorf("cache holds %d entries, cap is 2", len(r.cache))
	}
	if _, held := r.cache["proj-1"]; held || r.Cached("proj-1") {
		t.Error("an internal key must never be a cache entry")
	}
}

func TestIsDBID(t *testing.T) {
	for id, want := range map[string]bool{"db-a": true, "db-": true, "proj-1": false, "": false, "DB-a": false, "xdb-a": false} {
		if IsDBID(id) != want {
			t.Errorf("IsDBID(%q) = %v", id, !want)
		}
	}
}

func TestADatabaseKeyedByItsOwnPublicIDResolvesToItself(t *testing.T) {
	s := okStub("db-abc")
	srv := s.serve(t)
	got, err := newResolver(srv.URL, &clock{now: time.Unix(0, 0)}).Resolve(context.Background(), "db-abc")
	if err != nil || got != "db-abc" {
		t.Errorf("Resolve = %q, %v; want db-abc", got, err)
	}
}

func TestUnknownIDsAreCachedBrieflyAndEvictedBeforeRealOnes(t *testing.T) {
	s := &stub{status: http.StatusNotFound, body: `{}`}
	srv := s.serve(t)
	c := &clock{now: time.Unix(0, 0)}
	r := newResolver(srv.URL, c)
	_, _ = r.Resolve(context.Background(), "db-nope")
	c.now = c.now.Add(3 * time.Second)
	if r.Cached("db-nope") {
		t.Error("an unknown answer outlived the short negative TTL")
	}

	good := okStub("proj-1")
	gsrv := good.serve(t)
	// Map order is random, so repeat: an evict-anything bug must show up.
	for range 20 {
		r = newResolver(gsrv.URL, c)
		r.maxEntries = 3
		for _, id := range []string{"db-real1", "db-real2"} {
			if _, err := r.Resolve(context.Background(), id); err != nil {
				t.Fatal(err)
			}
		}
		r.cache["db-bad"] = entry{fetchedAt: c.now}
		if _, err := r.Resolve(context.Background(), "db-real3"); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"db-real1", "db-real2", "db-real3"} {
			if !r.Cached(id) {
				t.Fatalf("%s evicted; cache %v", id, r.cache)
			}
		}
		if r.Cached("db-bad") {
			t.Fatalf("unknown entry kept; cache %v", r.cache)
		}
	}
}

func TestValidShape(t *testing.T) {
	for id, want := range map[string]bool{"db-a": true, "db-": false, "db-a/b": false, "proj-1": false, "db-" + strings.Repeat("a", 61): true, "db-" + strings.Repeat("a", 62): false} {
		if ValidDBID(id) != want {
			t.Errorf("ValidDBID(%q) = %v", id, !want)
		}
	}
}
