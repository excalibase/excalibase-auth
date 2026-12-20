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
	"github.com/excalibase/auth/internal/projectid"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
)

const (
	gateOrg       = "acme"
	gateProject   = "proj-real"
	gateMissing   = "proj-missing"
	gateDBID      = "db-real1"
	gateNoDBID    = "db-gone1"
	gateOther     = "proj-other"
	gateKeysRoute = "api-keys/"
)

// gateFixture is auth behind a provisioning stub that knows one project, proj-real of org acme, and
// answers "info" for it with that org.
type gateFixture struct {
	router     chi.Router
	jwtSvc     *auth.JWTService
	infoStatus int
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	f := &gateFixture{infoStatus: http.StatusOK}
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/projects/" + gateProject + "/info":
			if f.infoStatus != http.StatusOK {
				w.WriteHeader(f.infoStatus)
				return
			}
			_, _ = w.Write([]byte(`{"projectId":"` + gateProject + `","orgSlug":"` + gateOrg + `"}`))
		case "/vault/secrets/projects/" + gateProject + "/credentials/auth_admin":
			_, _ = w.Write([]byte(`{"host":"127.0.0.1","port":"1","database":"app","username":"u","password":"p"}`))
		case "/projects/" + gateDBID + "/info":
			_, _ = w.Write([]byte(`{"projectId":"` + gateProject + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(provisioning.Close)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	f.jwtSvc, _ = auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	tokens := token.Literal("pat")
	mgr := pool.NewManager(provisioning.URL, tokens, time.Hour)
	h := NewAuthHandler(mgr, f.jwtSvc, 604800)
	h.WithProjectResolver(projectid.New(provisioning.URL, tokens, 30*time.Second))
	h.WithProjectOrgs(mgr)
	f.router = chi.NewRouter()
	f.router.Route("/auth", h.Routes)
	return f
}

func (f *gateFixture) call(method, org, project, route, bearer string) *httptest.ResponseRecorder {
	body := `{"grant_type":"password","email":"a@b.co","password":"Str0ng!Passw0rd"}`
	req := httptest.NewRequest(method, "/auth/"+org+"/"+project+"/"+route, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f *gateFixture) tokenOf(t *testing.T, project string) string {
	t.Helper()
	signed, err := f.jwtSvc.Sign(auth.Claims{Sub: "u1", UserID: 1, ProjectID: project, Role: "service",
		Scope: "service", TokenUse: auth.TokenUseAccess, Audience: []string{auth.KeyAdminAudience(project)}})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func sameAnswer(t *testing.T, what string, got, want *httptest.ResponseRecorder) {
	t.Helper()
	if got.Code != want.Code || got.Body.String() != want.Body.String() ||
		got.Header().Get("Content-Type") != want.Header().Get("Content-Type") {
		t.Errorf("%s: got %d %q, want %d %q", what, got.Code, got.Body.String(), want.Code, want.Body.String())
	}
}

func TestAWrongOrgAndAnUnknownProjectAreTheSameNotFound(t *testing.T) {
	f := newGateFixture(t)
	unknown := f.call(http.MethodPost, gateOrg, gateMissing, "token", "")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown project answered %d, want 404", unknown.Code)
	}

	sameAnswer(t, "wrong org on a real project", f.call(http.MethodPost, "other-org", gateProject, "token", ""), unknown)
	sameAnswer(t, "a db- id nobody has", f.call(http.MethodPost, gateOrg, gateNoDBID, "token", ""), unknown)
	sameAnswer(t, "a malformed db- id", f.call(http.MethodPost, gateOrg, "db-a%20b", "token", ""), unknown)
}

func TestTheRightOrgIsServed(t *testing.T) {
	f := newGateFixture(t)

	for _, project := range []string{gateProject, gateDBID} {
		if got := f.call(http.MethodPost, gateOrg, project, "token", ""); got.Code == http.StatusNotFound {
			t.Errorf("%s with its own org answered %d %s", project, got.Code, got.Body.String())
		}
	}
}

// The SDK, Studio and the MCP server put the project's own id where the org goes when no org is given.
func TestTheProjectsOwnIDStandsForItsOrg(t *testing.T) {
	f := newGateFixture(t)
	unknown := f.call(http.MethodPost, gateOrg, gateMissing, "token", "")

	for _, project := range []string{gateProject, gateDBID} {
		want := f.call(http.MethodPost, gateOrg, project, "token", "")
		sameAnswer(t, project+" in both places", f.call(http.MethodPost, project, project, "token", ""), want)
	}
	sameAnswer(t, "a missing project in both places", f.call(http.MethodPost, gateMissing, gateMissing, "token", ""), unknown)
	sameAnswer(t, "an unknown db- id in both places", f.call(http.MethodPost, gateNoDBID, gateNoDBID, "token", ""), unknown)
	sameAnswer(t, "another project's id as the org", f.call(http.MethodPost, gateOther, gateProject, "token", ""), unknown)
	sameAnswer(t, "a foreign token", f.call(http.MethodGet, gateProject, gateProject, gateKeysRoute, f.tokenOf(t, gateOther)), unknown)
}

func TestAnOrgThatCannotBeCheckedIsAnOutageNotANotFound(t *testing.T) {
	f := newGateFixture(t)
	f.infoStatus = http.StatusInternalServerError

	got := f.call(http.MethodPost, gateOrg, gateProject, "token", "")

	if got.Code != http.StatusServiceUnavailable {
		t.Fatalf("project info down answered %d, want 503", got.Code)
	}
}

func TestBadCredentialsOnAProtectedRouteAreTheSame401WhateverTheProject(t *testing.T) {
	f := newGateFixture(t)
	for _, bearer := range []string{"", "not.a.token"} {
		want := f.call(http.MethodGet, gateOrg, gateProject, gateKeysRoute, bearer)
		if want.Code != http.StatusUnauthorized {
			t.Fatalf("bearer %q on a real project answered %d, want 401", bearer, want.Code)
		}
		sameAnswer(t, "unknown project, bearer "+bearer, f.call(http.MethodGet, gateOrg, gateMissing, gateKeysRoute, bearer), want)
		sameAnswer(t, "wrong org, bearer "+bearer, f.call(http.MethodGet, "other-org", gateProject, gateKeysRoute, bearer), want)
		sameAnswer(t, "unknown db- id, bearer "+bearer, f.call(http.MethodGet, gateOrg, gateNoDBID, gateKeysRoute, bearer), want)
	}
}

func TestATokenForAnotherProjectIsTheSameNotFoundOnARealAndAMissingProject(t *testing.T) {
	f := newGateFixture(t)
	foreign := f.tokenOf(t, gateOther)
	unknown := f.call(http.MethodPost, gateOrg, gateMissing, "token", "")

	sameAnswer(t, "foreign token on a real project", f.call(http.MethodGet, gateOrg, gateProject, gateKeysRoute, foreign), unknown)
	sameAnswer(t, "foreign token on a missing project", f.call(http.MethodGet, gateOrg, gateMissing, gateKeysRoute, foreign), unknown)
}
