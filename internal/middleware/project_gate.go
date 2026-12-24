package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/excalibase/auth/internal/projectstate"
	"github.com/go-chi/chi/v5"
)

// unresolvedKey is the route key of a db- id that resolved to nothing. It matches no project, so everything
// downstream treats it as the project that is not there.
const unresolvedKey = "_unresolved"

const unresolvedCtxKey ctxKey = iota + 100

func serveUnresolved(next http.Handler, w http.ResponseWriter, r *http.Request) {
	setRouteParam(r, projectIDParam, unresolvedKey)
	next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), unresolvedCtxKey, true)))
}

// writeProjectDown answers for a project that is there and cannot serve.
func writeProjectDown(w http.ResponseWriter, down *projectstate.Down) {
	w.Header().Set("Content-Type", "application/json")
	if seconds := projectstate.RetrySeconds(down.Message()); seconds > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": down.Message(), "status": http.StatusServiceUnavailable})
}

// WriteProjectNotFound is the one answer for a project that is not there, whatever the reason: it does not
// say whether the project exists, or whether the caller may see it.
func WriteProjectNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error":  "project not found",
		"status": http.StatusNotFound,
	})
}

// RequireProject answers a request for a project that is not there, or whose org is not the one in the URL,
// with WriteProjectNotFound. It sits after a route's own credential check, so what a caller learns about a
// project id does not depend on whether the project exists. With orgs nil only an unresolved db- id is refused;
// an org that cannot be told right now is a 503, never a 404.
func RequireProject(orgs ProjectOrgs) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if unresolved, _ := r.Context().Value(unresolvedCtxKey).(bool); unresolved {
				WriteProjectNotFound(w)
				return
			}
			if orgs != nil && !orgMatches(orgs, w, r) {
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// orgMatches reports whether the URL's org is the project's, having answered the request when it is not. The
// project's own id stands for its org: that is what the SDK sends when it is given no org. The handlers
// after it read the real org either way.
func orgMatches(orgs ProjectOrgs, w http.ResponseWriter, r *http.Request) bool {
	slug, found, err := orgs.OrgSlug(r.Context(), chi.URLParam(r, projectIDParam))
	var down *projectstate.Down
	if err != nil && !errors.As(err, &down) {
		log.Printf("project org lookup %q: %v", chi.URLParam(r, projectIDParam), err)
		writeRetryLater(w, http.StatusServiceUnavailable, "project_lookup_unavailable", storeRetryAfterSeconds)
		return false
	}
	named := chi.URLParam(r, orgSlugParam)
	if !found || (named != slug && named != chi.URLParam(r, projectIDParam)) {
		WriteProjectNotFound(w)
		return false
	}
	// Only after the org matched, so a wrong one learns no more than of any project.
	if down != nil {
		writeProjectDown(w, down)
		return false
	}
	setRouteParam(r, orgSlugParam, slug)
	return true
}
