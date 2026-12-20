package middleware

import (
	"context"
	"errors"
	"log"
	"net/http"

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
// provisioning (a cache miss).
func ResolveProject(res ProjectResolver, admit func(http.ResponseWriter, *http.Request) bool) func(http.Handler) http.Handler {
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
			if admit != nil && !res.Cached(id) && !admit(w, r) {
				return
			}
			key, err := res.Resolve(r.Context(), id)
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
