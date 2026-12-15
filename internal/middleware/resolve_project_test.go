package middleware

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/projectid"
	"github.com/go-chi/chi/v5"
)

type fakeResolver struct {
	keys   map[string]string
	cached map[string]bool
	err    error
	calls  int
}

func (f *fakeResolver) Cached(id string) bool { return f.cached[id] }

func (f *fakeResolver) Resolve(_ context.Context, id string) (string, error) {
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	if key, ok := f.keys[id]; ok {
		return key, nil
	}
	return id, nil
}

func serveResolved(t *testing.T, res ProjectResolver, admit func(http.ResponseWriter, *http.Request) bool, path string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var seen string
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.Use(ResolveProject(res, admit))
		r.Use(TenantContext)
		r.Get("/ping", func(w http.ResponseWriter, r *http.Request) {
			seen = chi.URLParam(r, "projectId")
			if tenant, _ := TenantIDFromContext(r.Context()); tenant != seen {
				t.Errorf("tenant context %q differs from param %q", tenant, seen)
			}
			w.WriteHeader(http.StatusNoContent)
		})
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w, seen
}

func TestResolveProjectRewritesADBIDToTheInternalKey(t *testing.T) {
	res := &fakeResolver{keys: map[string]string{"db-abc": "proj-1"}, cached: map[string]bool{"db-abc": true}}
	w, seen := serveResolved(t, res, nil, "/auth/default/db-abc/ping")
	if w.Code != http.StatusNoContent || seen != "proj-1" {
		t.Errorf("code %d seen %q, want 204 proj-1", w.Code, seen)
	}
}

func TestResolveProjectLeavesInternalKeysAlone(t *testing.T) {
	res := &fakeResolver{}
	w, seen := serveResolved(t, res, func(http.ResponseWriter, *http.Request) bool {
		t.Error("an internal key must not draw a lookup hit")
		return false
	}, "/auth/default/proj-1/ping")
	if w.Code != http.StatusNoContent || seen != "proj-1" || res.calls != 0 {
		t.Errorf("code %d seen %q calls %d", w.Code, seen, res.calls)
	}
}

func TestResolveProjectSendsAnUnknownIDOnUnderAKeyNoProjectHas(t *testing.T) {
	w, seen := serveResolved(t, &fakeResolver{err: projectid.ErrNotFound}, nil, "/auth/default/db-abc/ping")
	if w.Code != http.StatusNoContent || seen != "_unresolved" {
		t.Errorf("code %d seen %q, want the handler to run under the unresolved key", w.Code, seen)
	}
}

func TestRequireProjectAnswersAnUnresolvedIDAsNotFound(t *testing.T) {
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.Use(ResolveProject(&fakeResolver{err: projectid.ErrNotFound}, nil), RequireProject(nil))
		r.Get("/ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/default/db-abc/ping", nil))
	want := httptest.NewRecorder()
	WriteProjectNotFound(want)
	if w.Code != 404 || w.Body.String() != want.Body.String() {
		t.Errorf("got %d %q, want the project-not-found answer %q", w.Code, w.Body, want.Body)
	}
}

func TestResolveProjectRefusesWhatCannotBeTold(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"unavailable": {projectid.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		w, seen := serveResolved(t, &fakeResolver{err: tc.err}, nil, "/auth/default/db-abc/ping")
		if w.Code != tc.want || seen != "" {
			t.Errorf("%s: code %d seen %q, want %d and the handler not run", name, w.Code, seen, tc.want)
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s: content type %q", name, ct)
		}
	}
}

func TestOnlyACacheMissDrawsALookupHit(t *testing.T) {
	hits := 0
	admit := func(http.ResponseWriter, *http.Request) bool { hits++; return true }
	res := &fakeResolver{keys: map[string]string{"db-abc": "proj-1"}, cached: map[string]bool{}}

	serveResolved(t, res, admit, "/auth/default/db-abc/ping")
	res.cached["db-abc"] = true
	serveResolved(t, res, admit, "/auth/default/db-abc/ping")
	if hits != 1 {
		t.Errorf("lookup hits = %d, want 1 (miss only)", hits)
	}
}

func TestResolveProjectStopsWhenTheBudgetRefuses(t *testing.T) {
	res := &fakeResolver{keys: map[string]string{"db-abc": "proj-1"}}
	admit := func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusTooManyRequests)
		return false
	}
	w, seen := serveResolved(t, res, admit, "/auth/default/db-abc/ping")
	if w.Code != http.StatusTooManyRequests || res.calls != 0 || seen != "" {
		t.Errorf("code %d calls %d seen %q", w.Code, res.calls, seen)
	}
}

func TestAdmitLookupSharesThePerIPTokenBudget(t *testing.T) {
	rl := NewRateLimits(RateLimitConfig{Window: time.Minute, RegisterPerIP: 100, LoginPerIP: 100, TokenPerIP: 2, RegisterPerProject: 100, LoginFailures: 5, FailureWindow: time.Minute, OTPPerIP: 100})
	try := func() int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.RemoteAddr = "203.0.113.9:1234"
		if rl.AdmitLookup(w, r) {
			return http.StatusOK
		}
		return w.Code
	}
	if a, b, c := try(), try(), try(); a != 200 || b != 200 || c != http.StatusTooManyRequests {
		t.Errorf("got %d %d %d, want 200 200 429", a, b, c)
	}

	// The same bucket serves /token: a spent lookup allowance throttles it too.
	tok := rl.Token(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	tok.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("/token after spent lookups = %d, want 429", w.Code)
	}
}

func TestAMalformedDBIDSpendsNoBudgetAndNoLookup(t *testing.T) {
	res := &fakeResolver{}
	hits := 0
	admit := func(http.ResponseWriter, *http.Request) bool { hits++; return true }
	w, _ := serveResolved(t, res, admit, "/auth/default/db-a%20b/ping")
	if w.Code != http.StatusNoContent || hits != 0 || res.calls != 0 {
		t.Errorf("code %d hits %d calls %d, want the unresolved key with 0 lookups", w.Code, hits, res.calls)
	}
}

func TestAnUnavailableLookupIsLoggedButNotShown(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	w, _ := serveResolved(t, &fakeResolver{err: fmt.Errorf("%w: dial tcp 10.1.2.3 refused", projectid.ErrUnavailable)}, nil, "/auth/default/db-abc/ping")
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "10.1.2.3") {
		t.Errorf("code %d body %s", w.Code, w.Body)
	}
	if !strings.Contains(logs.String(), "db-abc") || !strings.Contains(logs.String(), "10.1.2.3") {
		t.Errorf("log %q does not carry the id and cause", logs.String())
	}
}
