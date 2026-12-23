package middleware

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/domain"
	"github.com/go-chi/chi/v5"
)

// The handler is handed the very value the limit was decided on.
func TestSignInHandlerGetsTheBodyTheLimitRead(t *testing.T) {
	limits := NewRateLimits(testConfig())
	var got domain.LoginRequest
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.With(limits.Login).Post("/login", func(w http.ResponseWriter, req *http.Request) {
			body, err := RequestBody[domain.LoginRequest](req)
			if err != nil {
				t.Errorf("second read: %v", err)
			}
			got = body
		})
	})
	post(r, testLoginPath, "203.0.113.1", loginBody)
	if got.Email != "alice@example.com" || got.Password != "x" {
		t.Fatalf("handler read %+v", got)
	}
}

func TestRequestBodyBoundsTheSize(t *testing.T) {
	for size, wantErr := range map[int]bool{MaxCredentialBody: false, MaxCredentialBody + 1: true} {
		raw := loginBody + strings.Repeat(" ", size-len(loginBody))
		req, _ := http.NewRequest(http.MethodPost, testLoginPath, strings.NewReader(raw))
		if _, err := RequestBody[domain.LoginRequest](req); (err != nil) != wantErr {
			t.Errorf("%d bytes: err = %v, want error %v", size, err, wantErr)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, testLoginPath, nil)
	if _, err := RequestBody[domain.LoginRequest](req); err == nil {
		t.Error("no body must be an error")
	}
}

func TestTokenGrantsWithoutAPasswordNeedNoAddress(t *testing.T) {
	limits := NewRateLimits(testConfig())
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.With(limits.Token).Post("/token", statusHandler(http.StatusUnauthorized).ServeHTTP)
	})
	if rr := post(r, testTokenPath, "203.0.113.1", `{"grant_type":"refresh_token","refresh_token":"x"}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want the handler's 401", rr.Code)
	}
}

const testDBID = "db-abc"

// A public database id and the internal key it stands for are one project.
func TestSignInLockIsSharedByBothProjectIDForms(t *testing.T) {
	cfg := testConfig()
	cfg.LoginPerIP, cfg.FailureWindow = 100, time.Hour
	limits := NewRateLimits(cfg)
	resolver := &fakeResolver{keys: map[string]string{testDBID: "proj-a1"}}
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.Use(ResolveProject(resolver, nil))
		r.With(limits.Login).Post("/login", statusHandler(http.StatusUnauthorized).ServeHTTP)
	})
	for range cfg.LoginFailures {
		post(r, "/auth/org/"+testDBID+"/login", "203.0.113.1", loginBody)
	}
	if rr := post(r, "/auth/org/proj-a1/login", "203.0.113.1", loginBody); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429", rr.Code)
	}
}

// Routes that only share the /token budget keep their own body.
func TestTokenPerIPLeavesTheBodyAlone(t *testing.T) {
	limits := NewRateLimits(testConfig())
	var seen []byte
	h := limits.TokenPerIP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen, _ = io.ReadAll(r.Body)
	}))
	post(h, testTokenPath, "203.0.113.1", "not a sign-in")
	if string(seen) != "not a sign-in" {
		t.Fatalf("handler read %q", seen)
	}
}
