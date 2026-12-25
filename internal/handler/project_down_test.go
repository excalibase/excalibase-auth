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
	"github.com/excalibase/auth/internal/cors"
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
				w.WriteHeader(http.StatusNotFound)
				writeJSON(w, map[string]any{"corsAllowedOrigins": []string{customerOrigin}})
				return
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
		WithProjectResolver(projectid.New(provisioning.URL, token.Literal("test-pat"), time.Minute)).
		WithCORS(nil, cors.NewProvisioningProvider(provisioning.URL, token.Literal("test-pat"), time.Minute))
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

// A browser app on the customer's own address has to be able to read the 503,
// so the marked answer brings the project's allowlist.
func TestABrowserAppOfADownProjectCanReadTheAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		state, project, origin string
		preflight, status      int
		granted                string
	}{
		"the app's own origin": {"restoring", "p1", customerOrigin, 204, 503, customerOrigin},
		"a stopped project":    {"unavailable", "p1", customerOrigin, 204, 503, customerOrigin},
		"a foreign origin":     {"restoring", "p1", "https://elsewhere.example", 403, 503, ""},
		"a suspended project":  {"", "p1", customerOrigin, 403, 404, ""},
		"an unknown project":   {"restoring", "p-unknown", customerOrigin, 403, 404, ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := markedProject(t, c.state, c.state)
			ask := func(method string) *http.Response {
				req, err := http.NewRequest(method, srv.URL+"/auth/acme/"+c.project+"/token",
					strings.NewReader(`{"grant_type":"api_key","api_key":"esk_pub_live_x"}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Origin", c.origin)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Access-Control-Request-Method", "POST")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = resp.Body.Close() })
				return resp
			}
			if got := ask(http.MethodOptions); got.StatusCode != c.preflight ||
				got.Header.Get("Access-Control-Allow-Origin") != c.granted {
				t.Fatalf("preflight %d %q", got.StatusCode, got.Header.Get("Access-Control-Allow-Origin"))
			}
			got := ask(http.MethodPost)
			if got.StatusCode != c.status || got.Header.Get("Access-Control-Allow-Origin") != c.granted {
				t.Fatalf("%d, allowed origin %q", got.StatusCode, got.Header.Get("Access-Control-Allow-Origin"))
			}
			if c.granted != "" && got.Header.Get("Access-Control-Expose-Headers") != "Retry-After" {
				t.Fatalf("exposed headers %q", got.Header.Get("Access-Control-Expose-Headers"))
			}
		})
	}
}

const customerOrigin = "https://app.customer.example"
