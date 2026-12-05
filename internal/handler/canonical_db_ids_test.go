package handler

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/projectid"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
)

const (
	testDBID  = "db-abc123"
	testKey   = "proj-1"
	vaultPath = "/vault/secrets/projects/"
	// selfKeyedID is a database whose internal key is its public id.
	selfKeyedID = "db-self99"
)

// canonicalFixture is auth behind a provisioning stub that knows db-abc123 as
// proj-1 and records every path it is asked for.
type canonicalFixture struct {
	router chi.Router
	jwtSvc *auth.JWTService
	mu     sync.Mutex
	paths  []string
}

func (f *canonicalFixture) asked(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.paths {
		if p == path {
			return true
		}
	}
	return false
}

func newCanonicalFixture(t *testing.T, resolve bool, limits *middleware.RateLimits) *canonicalFixture {
	t.Helper()
	f := &canonicalFixture{}
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		switch r.URL.Path {
		case "/projects/" + testDBID + "/info":
			_, _ = w.Write([]byte(`{"projectId":"` + testKey + `"}`))
		case "/projects/" + selfKeyedID + "/info":
			_, _ = w.Write([]byte(`{"projectId":"` + selfKeyedID + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(provisioning.Close)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	f.jwtSvc, _ = auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	tokens := token.Literal("pat")
	h := NewAuthHandler(pool.NewManager(provisioning.URL, tokens, time.Hour), f.jwtSvc, 604800)
	if limits != nil {
		h.WithRateLimits(limits)
	}
	if resolve {
		h.WithProjectResolver(projectid.New(provisioning.URL, tokens, 30*time.Second))
	}
	f.router = chi.NewRouter()
	f.router.Route("/auth", h.Routes)
	return f
}

func (f *canonicalFixture) validate(t *testing.T, projectInPath, tokenProject string) (int, string) {
	t.Helper()
	signed, err := f.jwtSvc.Sign(auth.Claims{Sub: "u1", UserID: 1, ProjectID: tokenProject, Role: "authenticated", TokenUse: auth.TokenUseAccess})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/default/"+projectInPath+"/validate", strings.NewReader(`{"token":"`+signed+`"}`))
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

func TestADBIDPathAcceptsATokenCarryingTheInternalKey(t *testing.T) {
	f := newCanonicalFixture(t, true, nil)
	for _, path := range []string{testDBID, testKey} {
		code, body := f.validate(t, path, testKey)
		if code != http.StatusOK || !strings.Contains(body, `"valid":true`) || !strings.Contains(body, `"projectId":"`+testKey+`"`) {
			t.Errorf("%s: %d %s, want valid with the internal key", path, code, body)
		}
	}
}

func TestATokenClaimingADBIDThatIsNotTheKeyIsNeverValid(t *testing.T) {
	f := newCanonicalFixture(t, true, nil)
	for _, path := range []string{testDBID, testKey} {
		if _, body := f.validate(t, path, testDBID); !strings.Contains(body, `"valid":false`) {
			t.Errorf("%s: %s, want invalid", path, body)
		}
	}
}

func TestADatabaseKeyedByItsOwnPublicIDValidatesItsOwnClaim(t *testing.T) {
	f := newCanonicalFixture(t, true, nil)
	if _, body := f.validate(t, selfKeyedID, selfKeyedID); !strings.Contains(body, `"valid":true`) {
		t.Errorf("self-keyed claim on its own path: %s, want valid", body)
	}
	if _, body := f.validate(t, selfKeyedID, testDBID); !strings.Contains(body, `"valid":false`) {
		t.Errorf("another db- claim: %s, want invalid", body)
	}
}

type originSpy struct {
	mu   sync.Mutex
	seen []string
}

func (o *originSpy) Resolve(_ context.Context, id string) ([]string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, id)
	return []string{"https://app.example.com"}, nil
}

// The resolver must run before CORS and the tenant context, or they see the db- id.
func TestResolutionRunsBeforeCORSAndTenantContext(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	spy := &originSpy{}
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"projectId":"` + testKey + `"}`))
	}))
	defer provisioning.Close()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	jwtSvc, _ := auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	tokens := token.Literal("pat")
	h := NewAuthHandler(pool.NewManager(provisioning.URL, tokens, time.Hour), jwtSvc, 604800).
		WithCORS(nil, spy).
		WithProjectResolver(projectid.New(provisioning.URL, tokens, time.Minute))
	r := chi.NewRouter()
	r.Route("/auth", h.Routes)

	req := httptest.NewRequest(http.MethodPost, "/auth/default/"+testDBID+"/validate", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://app.example.com")
	r.ServeHTTP(httptest.NewRecorder(), req)

	if len(spy.seen) != 1 || spy.seen[0] != testKey {
		t.Errorf("CORS was asked for %v, want [%s]", spy.seen, testKey)
	}
	if out := logs.String(); !strings.Contains(out, "tenant="+testKey+" ") || strings.Contains(out, "tenant="+testDBID) {
		t.Errorf("tenant context did not hold the key: %s", out)
	}
}

func TestStoresAreKeyedByTheInternalKeyNotTheDBID(t *testing.T) {
	f := newCanonicalFixture(t, true, nil)
	req := httptest.NewRequest(http.MethodPost, "/auth/default/"+testDBID+"/login", strings.NewReader(`{"email":"a@b.co","password":"x"}`))
	f.router.ServeHTTP(httptest.NewRecorder(), req)
	if !f.asked(vaultPath + testKey + "/credentials/auth_admin") {
		t.Errorf("the vault was not asked for the internal key; paths %v", f.paths)
	}
	if f.asked(vaultPath + testDBID + "/credentials/auth_admin") {
		t.Error("the vault was asked for the db- id")
	}
}

func TestAnUnknownDBIDIs404AndTouchesNoTenant(t *testing.T) {
	f := newCanonicalFixture(t, true, nil)
	req := httptest.NewRequest(http.MethodPost, "/auth/default/db-nope/login", strings.NewReader(`{"email":"a@b.co","password":"x"}`))
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status %d, want 404", w.Code)
	}
	for _, p := range f.paths {
		if strings.HasPrefix(p, vaultPath) {
			t.Errorf("a tenant lookup followed an unresolved id: %s", p)
		}
	}
}

func TestJWKSUnderADBIDResolvesToo(t *testing.T) {
	f := newCanonicalFixture(t, true, nil)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/default/"+testDBID+"/.well-known/jwks.json", nil))
	if w.Code != http.StatusOK {
		t.Errorf("status %d, want 200", w.Code)
	}
}

func TestWithTheSwitchOffADBIDIsJustAnotherLiteralID(t *testing.T) {
	f := newCanonicalFixture(t, false, nil)
	code, body := f.validate(t, testDBID, testKey)
	if code != http.StatusOK || !strings.Contains(body, `"valid":false`) {
		t.Errorf("%d %s, want the token refused as a project mismatch", code, body)
	}
	if f.asked("/projects/" + testDBID + "/info") {
		t.Error("a lookup ran with the switch off")
	}
}

func TestResolveLookupsDrawOnThePerIPTokenBudget(t *testing.T) {
	limits := middleware.NewRateLimits(middleware.RateLimitConfig{Window: time.Minute, RegisterPerIP: 100, LoginPerIP: 100, TokenPerIP: 1, RegisterPerProject: 100, LoginFailures: 5, FailureWindow: time.Minute, OTPPerIP: 100})
	f := newCanonicalFixture(t, true, limits)
	get := func(id string) int {
		req := httptest.NewRequest(http.MethodGet, "/auth/default/"+id+"/.well-known/jwks.json", nil)
		req.RemoteAddr = "203.0.113.7:4000"
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		return w.Code
	}
	if first, second := get(testDBID), get(testDBID); first != http.StatusOK || second != http.StatusOK {
		t.Errorf("first %d second %d, a cached id must not spend more budget", first, second)
	}
	if got := get("db-other"); got != http.StatusTooManyRequests {
		t.Errorf("second distinct lookup = %d, want 429 from the shared budget", got)
	}
}
