package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/domain"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/store"
	"github.com/go-chi/chi/v5"
)

type oneAccount struct{ account store.Account }

func (a oneAccount) AccountByEmail(context.Context, string) (store.Account, error) {
	return a.account, nil
}

func singlePlaceRouter(sign http.HandlerFunc) http.Handler {
	limits := middleware.NewRateLimits(middleware.RateLimitConfig{
		Window: time.Hour, LoginPerIP: 100, TokenPerIP: 100, LoginFailures: 1, FailureWindow: time.Hour,
	})
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.With(limits.Login).Post("/login", sign)
		r.With(limits.Token).Post("/token", sign)
	})
	return r
}

// What follows the password check, such as a token hook, holds no place.
func TestThePlaceIsGivenBackRightAfterThePasswordCheck(t *testing.T) {
	hasher := auth.NewHasher(2, time.Second)
	hash, err := hasher.Hash(context.Background(), oauthPassword)
	if err != nil {
		t.Fatal(err)
	}
	h := NewAuthHandler(nil, nil, 1).WithHasher(hasher)
	accounts := oneAccount{store.Account{ID: 1, Enabled: true, PasswordHash: hash}}
	checked, finish := make(chan struct{}, 2), make(chan struct{})
	router := singlePlaceRouter(func(w http.ResponseWriter, r *http.Request) {
		if _, status, err := h.authenticate(r.Context(), accounts, "a@b.com", oauthPassword); err != nil {
			w.WriteHeader(status)
		}
		checked <- struct{}{}
		<-finish
	})
	body := `{"email":"a@b.com","password":"` + oauthPassword + `"}`
	done := make(chan int, 2)
	send := func() { done <- postFrom(router, rlLoginPath, "203.0.113.1", body).Code }
	go send()
	<-checked
	go send()
	select {
	case <-checked:
	case <-time.After(2 * time.Second):
		t.Error("the second sign-in waited for the first one's later work")
	}
	close(finish)
	<-done
	<-done
}

func TestOversizedCredentialsAreRefusedBeforeAnyPlaceIsTaken(t *testing.T) {
	reached := 0
	var got domain.TokenRequest
	router := singlePlaceRouter(func(w http.ResponseWriter, r *http.Request) {
		reached++
		got, _ = middleware.RequestBody[domain.TokenRequest](r)
	})
	long := func(n int) string { return strings.Repeat("a", n) }
	for name, body := range map[string]string{
		"long password": `{"grant_type":"password","email":"a@b.com","password":"` + long(1025) + `"}`,
		"long email":    `{"grant_type":"password","email":"` + long(321) + `","password":"password123"}`,
	} {
		for _, path := range []string{rlLoginPath, rlTokenPath} {
			if w := postFrom(router, path, "203.0.113.1", body); w.Code != http.StatusBadRequest {
				t.Errorf("%s on %s: got %d, want 400", name, path, w.Code)
			}
		}
	}
	if reached != 0 {
		t.Fatalf("the handler ran %d times", reached)
	}
	atTheBounds := `{"grant_type":"password","email":"` + long(320) + `","password":"` + long(1024) +
		`","api_key":"` + long(4096) + `","refresh_token":"` + long(4096) + `"}`
	if w := postFrom(router, rlTokenPath, "203.0.113.1", atTheBounds); w.Code != http.StatusOK || reached != 1 {
		t.Fatalf("at the bounds: %d, reached %d", w.Code, reached)
	}
	// A waiting request keeps only what a password sign-in needs.
	if got.APIKey != "" || got.RefreshToken != "" || len(got.Password) != 1024 {
		t.Fatalf("held: api_key %d, refresh_token %d bytes", len(got.APIKey), len(got.RefreshToken))
	}
}

func TestAnOversizedCurrentPasswordIsNotChecked(t *testing.T) {
	current := strings.Repeat("a", 1025)
	update := userUpdate{request: updateUserRequest{CurrentPassword: &current}}
	account := store.Account{Email: "a@b.com", PasswordHash: "never compared"}
	rec := httptest.NewRecorder()
	h := NewAuthHandler(nil, nil, 1)
	if h.currentPasswordMatches(rec, httptest.NewRequest(http.MethodPatch, "/user", nil), update, account) || rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", rec.Code)
	}
}
