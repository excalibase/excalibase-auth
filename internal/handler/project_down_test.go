package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/projectid"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
)

// EXC-1296: provisioning marks the 404 of a project that is down; its users are
// told "unavailable", and every other 404 stays "not found".

// markedProject serves auth in front of a provisioning that answers /info and the
// vault as the two say: "ok", or a 404 marked with a state, or unmarked.
func markedProject(t *testing.T, info, vault string) *httptest.Server {
	t.Helper()
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isInfo := strings.HasSuffix(r.URL.Path, "/info")
		answer := vault
		if isInfo {
			answer = info
		}
		if answer == "ok" {
			writeJSON(w, map[string]any{"projectId": "p1", "orgSlug": "acme"})
			return
		}
		if answer != "" && !strings.Contains(r.URL.Path, "p-unknown") {
			w.Header().Set("X-Excalibase-Project-State", answer)
			if isInfo {
				w.Header().Set("X-Excalibase-Project-Key", "p1")
				w.Header().Set("X-Excalibase-Project-Org", "acme")
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(provisioning.Close)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	jwtSvc, err := auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	mgr := pool.NewManager(provisioning.URL, token.Literal("test-pat"), time.Hour)
	h := NewAuthHandler(mgr, jwtSvc, 604800).WithProjectOrgs(mgr).
		WithProjectResolver(projectid.New(provisioning.URL, token.Literal("test-pat"), time.Minute))
	r := chi.NewRouter()
	r.Route("/auth", h.Routes)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

func TestAProjectThatIsDownIsUnavailableNotGone(t *testing.T) {
	const restoring, stopped, gone = "the project is being restored, try again shortly", "the project is unavailable", "project not found"
	for name, c := range map[string]struct {
		info, vault, path string
		status            int
		says, retry       string
	}{
		"being restored":                 {"restoring", "restoring", "/auth/acme/p1", 503, restoring, "30"},
		"stopped by a failed restore":    {"unavailable", "unavailable", "/auth/acme/p1", 503, stopped, ""},
		"the project id as its org":      {"restoring", "restoring", "/auth/p1/p1", 503, restoring, "30"},
		"by its database id":             {"restoring", "restoring", "/auth/acme/db-abc", 503, restoring, "30"},
		"a restore its info not yet saw": {"ok", "restoring", "/auth/acme/p1", 503, restoring, "30"},
		"another org":                    {"restoring", "restoring", "/auth/other/p1", 404, gone, ""},
		"suspended or deleting":          {"", "", "/auth/acme/p1", 404, gone, ""},
		"an unknown id":                  {"restoring", "restoring", "/auth/acme/p-unknown", 404, gone, ""},
		"a state nobody knows":           {"haunted", "haunted", "/auth/acme/p1", 404, gone, ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := markedProject(t, c.info, c.vault)
			resp := postJSON(srv, c.path+"/token", map[string]string{"grant_type": "api_key", "api_key": "esk_pub_live_x"})
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != c.status || !strings.Contains(string(body), `"`+c.says+`"`) || resp.Header.Get("Retry-After") != c.retry {
				t.Fatalf("%d %s Retry-After=%q, want %d %q %q", resp.StatusCode, body, resp.Header.Get("Retry-After"), c.status, c.says, c.retry)
			}
		})
	}
}
