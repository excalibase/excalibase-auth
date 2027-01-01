package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
)

// Provisioning answers 423 for the database login of a paused project and 200 for its info.
func TestSignInOfAPausedProjectSaysItIsPaused(t *testing.T) {
	vault := http.StatusLocked
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "p-unknown"):
			w.WriteHeader(http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, "/info"):
			writeJSON(w, map[string]any{"projectId": "p1", "orgSlug": "acme"})
		default:
			w.WriteHeader(vault)
		}
	}))
	defer provisioning.Close()
	mgr := pool.NewManager(provisioning.URL, token.Literal("t"), time.Hour)
	h := NewAuthHandler(mgr, nil, 604800).WithProjectOrgs(mgr)
	r := chi.NewRouter()
	r.Route("/auth", h.Routes)
	srv := httptest.NewServer(r)
	defer srv.Close()
	for _, c := range []struct {
		name, path, route, says string
		vault, status           int
		retry                   string
	}{
		{"sign-in", "/auth/acme/p1", "token", "the project is paused", 423, 503, ""},
		{"sign-up", "/auth/acme/p1", "register", "the project is paused", 423, 503, ""},
		{"the id as its org", "/auth/p1/p1", "token", "the project is paused", 423, 503, ""},
		{"a stranger with a wrong org", "/auth/other/p1", "token", "project not found", 423, 404, ""},
		{"a project that is not there", "/auth/acme/p-unknown", "token", "project not found", 423, 404, ""},
		{"an outage is no pause", "/auth/acme/p1", "token", "failed to connect to project database", 500, 503, "5"},
	} {
		t.Run(c.name, func(t *testing.T) {
			vault = c.vault
			resp := postJSON(srv, c.path+"/"+c.route, map[string]string{"grant_type": "password", "email": "a@example.com", "password": "Correct-horse-9", "fullName": "A"})
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != c.status || !strings.Contains(string(body), c.says) || resp.Header.Get("Retry-After") != c.retry {
				t.Errorf("%d %s retry=%q", resp.StatusCode, body, resp.Header.Get("Retry-After"))
			}
		})
	}
}
