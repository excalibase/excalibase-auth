package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
)

const (
	missingProject = "proj-missing1"
	noDBProject    = "proj-nodb1"
	downProject    = "proj-down1"
)

// refusalProvisioning answers as the vault does: unknown 404, no database 409, a project whose vault read fails.
func refusalProvisioning(t *testing.T, hits *map[string]int) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for id, status := range map[string]int{missingProject: 404, noDBProject: 409, downProject: 503} {
			if strings.Contains(r.URL.Path, "/projects/"+id+"/") {
				(*hits)[id]++
				w.WriteHeader(status)
				return
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	return server
}

func refusalRouter(t *testing.T, provisioningURL string) chi.Router {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	jwtSvc, _ := auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	mgr := pool.NewManager(provisioningURL, token.Literal("pat"), time.Hour)
	mgr.SetSSLMode("disable")
	h := NewAuthHandler(mgr, jwtSvc, 604800)
	r := chi.NewRouter()
	r.Route("/auth", h.Routes)
	return r
}

var refusalRequests = []struct{ route, body string }{
	{"register", `{"email":"a@b.co","password":"Str0ng!Passw0rd","fullName":"A"}`},
	{"login", `{"email":"a@b.co","password":"Str0ng!Passw0rd"}`},
	{"token", `{"grant_type":"password","email":"a@b.co","password":"Str0ng!Passw0rd"}`},
	{"token", `{"grant_type":"refresh_token","refresh_token":"abc"}`},
}

func post(r http.Handler, org, project, route, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/auth/"+org+"/"+project+"/"+route, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAProjectThatIsNotThereAndOneWithNoDatabaseGiveTheSameNotFound(t *testing.T) {
	hits := map[string]int{}
	r := refusalRouter(t, refusalProvisioning(t, &hits).URL)

	for _, tc := range refusalRequests {
		missing := post(r, "org", missingProject, tc.route, tc.body)
		noDB := post(r, "org", noDBProject, tc.route, tc.body)
		if missing.Code != http.StatusNotFound {
			t.Errorf("%s: unknown project answered %d, want 404", tc.route, missing.Code)
		}
		if noDB.Code != missing.Code || noDB.Body.String() != missing.Body.String() ||
			noDB.Header().Get("Content-Type") != missing.Header().Get("Content-Type") {
			t.Errorf("%s: no-database %d %q differs from unknown %d %q", tc.route,
				noDB.Code, noDB.Body.String(), missing.Code, missing.Body.String())
		}
		for _, leak := range []string{missingProject, noDBProject, "database"} {
			if strings.Contains(strings.ToLower(noDB.Body.String()), leak) {
				t.Errorf("%s: body %q names %q", tc.route, noDB.Body.String(), leak)
			}
		}
	}
}

func TestAProjectIdThatCannotExistIsTheSameNotFoundWithoutAskingProvisioning(t *testing.T) {
	hits := map[string]int{}
	provisioning := refusalProvisioning(t, &hits)
	r := refusalRouter(t, provisioning.URL)
	got := post(r, "org", "Bad_ID", "token", refusalRequests[2].body)

	if len(hits) != 0 {
		t.Fatalf("provisioning was asked %v for an id that cannot exist", hits)
	}
	want := post(r, "org", missingProject, "token", refusalRequests[2].body)
	if got.Code != http.StatusNotFound || got.Body.String() != want.Body.String() {
		t.Fatalf("malformed id answered %d %q, want %d %q", got.Code, got.Body.String(), want.Code, want.Body.String())
	}
}

func TestAnExistingProjectThatCannotBeReachedStaysUnavailable(t *testing.T) {
	hits := map[string]int{}
	r := refusalRouter(t, refusalProvisioning(t, &hits).URL)

	for _, tc := range refusalRequests {
		w := post(r, "org", downProject, tc.route, tc.body)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: existing project that cannot be reached answered %d %s, want 503", tc.route, w.Code, w.Body.String())
		}
	}
}

func TestProvisioningBeingDownIsUnavailableNotNotFound(t *testing.T) {
	r := refusalRouter(t, "http://127.0.0.1:1")

	w := post(r, "org", missingProject, "token", refusalRequests[2].body)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("provisioning unreachable answered %d, want 503", w.Code)
	}
}
