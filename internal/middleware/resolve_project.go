package middleware

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"

	"github.com/excalibase/auth/internal/projectid"
	"github.com/go-chi/chi/v5"
)

const (
	projectIDParam = "projectId"
	orgSlugParam   = "orgSlug"
)

// ProjectResolver maps a public db- id to the internal project key.
type ProjectResolver interface {
	// Cached reports whether Resolve answers without a provisioning call.
	Cached(id string) bool
	Resolve(ctx context.Context, id string) (string, error)
}

// ResolveProject replaces a db- {projectId} with the internal key in the route
// context, so the handlers, limiters, CORS and token claims downstream only
// ever see the internal key. Internal keys pass through. An id that does not
// resolve is refused: 503 when it cannot be told. One that is unknown (or malformed) goes on under a key no
// project has, marked unresolved, so RequireProject answers it after the route's own credential check, the
// way it answers every project that is not there. admit, if set, is asked before a lookup that would call
// provisioning (a cache miss); requests for one id at the same moment share one lookup and one charge.
func ResolveProject(res ProjectResolver, admit func(http.ResponseWriter, *http.Request) bool) func(http.Handler) http.Handler {
	lookups := &sharedLookups{res: res, running: map[string]*sharedLookup{}}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := chi.URLParam(r, projectIDParam)
			if !projectid.IsDBID(id) {
				next.ServeHTTP(w, r)
				return
			}
			if !projectid.ValidDBID(id) {
				serveUnresolved(next, w, r)
				return
			}
			key, err, admitted := lookups.resolve(w, r, id, admit)
			if !admitted {
				return
			}
			if errors.Is(err, projectid.ErrNotFound) {
				serveUnresolved(next, w, r)
				return
			}
			if err != nil {
				refuseProject(w, id, err)
				return
			}
			if chi.URLParam(r, orgSlugParam) == id {
				setRouteParam(r, orgSlugParam, key)
			}
			setRouteParam(r, projectIDParam, key)
			next.ServeHTTP(w, r)
		})
	}
}

// sharedLookups lets the first request for an id ask provisioning while the
// others for it wait for that answer.
type sharedLookups struct {
	res     ProjectResolver
	mu      sync.Mutex
	running map[string]*sharedLookup
}

type sharedLookup struct {
	done chan struct{}
	key  string
	err  error
	// answered is false when the first request was refused its lookup.
	answered bool
}

// resolve returns id's key. admitted is false when this request was refused and
// has its answer already.
func (s *sharedLookups) resolve(w http.ResponseWriter, r *http.Request, id string,
	admit func(http.ResponseWriter, *http.Request) bool) (key string, err error, admitted bool) {
	for {
		if s.res.Cached(id) {
			key, err = s.res.Resolve(r.Context(), id)
			return key, err, true
		}
		s.mu.Lock()
		running, joined := s.running[id]
		if !joined {
			running = &sharedLookup{done: make(chan struct{})}
			s.running[id] = running
		}
		s.mu.Unlock()
		if !joined {
			return s.lead(w, r, id, running, admit)
		}
		select {
		case <-running.done:
		case <-r.Context().Done():
			return "", r.Context().Err(), true
		}
		if running.answered {
			return running.key, running.err, true
		}
	}
}

func (s *sharedLookups) lead(w http.ResponseWriter, r *http.Request, id string, running *sharedLookup,
	admit func(http.ResponseWriter, *http.Request) bool) (string, error, bool) {
	defer func() {
		s.mu.Lock()
		delete(s.running, id)
		s.mu.Unlock()
		close(running.done)
	}()
	if admit != nil && !admit(w, r) {
		return "", nil, false
	}
	// The answer is for everyone waiting, so the first one hanging up does not end it.
	running.key, running.err = s.res.Resolve(context.WithoutCancel(r.Context()), id)
	running.answered = true
	return running.key, running.err, true
}

func setRouteParam(r *http.Request, name, value string) {
	rctx := chi.RouteContext(r.Context())
	for i, k := range rctx.URLParams.Keys {
		if k == name {
			rctx.URLParams.Values[i] = value
		}
	}
}

func refuseProject(w http.ResponseWriter, id string, err error) {
	log.Printf("project lookup %q: %v", id, err)
	writeRetryLater(w, http.StatusServiceUnavailable, "project_lookup_unavailable", storeRetryAfterSeconds)
}
