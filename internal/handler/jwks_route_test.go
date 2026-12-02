package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"time"

	"github.com/go-chi/chi/v5"

	"encoding/json"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/token"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/excalibase/auth/internal/auth"
)

// A customer backend verifies end-user tokens offline: the public keys are
// served under the public /auth prefix the edge already routes (EXC-600).
func TestJWKSIsServedUnderThePublicAuthPrefix(t *testing.T) {
	r := forgotPasswordRouter(t, nil)
	for _, path := range []string{
		"/auth/.well-known/jwks.json",
		"/auth/acme/proj-a/.well-known/jwks.json",
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("%s: content type %q", path, ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=30" {
			t.Fatalf("%s: cache control %q", path, cc)
		}
		var set auth.JWKS
		if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil || len(set.Keys) != 1 {
			t.Fatalf("%s: body %s (%v)", path, rec.Body, err)
		}
		key := set.Keys[0]
		if key.Kty != "EC" || key.Alg != "ES256" || key.X == "" || key.Y == "" {
			t.Fatalf("%s: key %+v", path, key)
		}
		// Public keys only: an EC private key would carry d.
		if strings.Contains(rec.Body.String(), `"d"`) {
			t.Fatalf("%s: the set carries private key material: %s", path, rec.Body)
		}
	}
}

// A pod whose keys went stale must not keep publishing them: a verifier that trusts the answer would
// accept a key that has since been retired.
func TestJWKSRefusesWhileTheKeysAreStale(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	svc, err := auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMaxKeyAge(time.Nanosecond)
	time.Sleep(5 * time.Millisecond)
	h := NewAuthHandler(pool.NewManager("http://127.0.0.1:1", token.Literal("x"), time.Hour), svc, 604800)
	r := chi.NewRouter()
	r.Route("/auth", h.Routes)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/.well-known/jwks.json", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"keys"`) {
		t.Fatalf("a stale pod published keys: %s", rec.Body)
	}
}
