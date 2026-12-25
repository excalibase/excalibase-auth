package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// A client past its cap is refused before the address is counted.
func TestForgotPassword_CountsTheClientFirst(t *testing.T) {
	r := forgotPasswordRouter(t, nil)
	for i := range forgotPasswordLimit {
		forgotFrom(r, "198.51.100.7:4000", "", fmt.Sprintf("own%d@test.com", i))
	}
	for range forgotPasswordLimit {
		if code := forgotFrom(r, "198.51.100.7:4000", "", "someone@test.com"); code != http.StatusTooManyRequests {
			t.Fatalf("capped client: got %d, want 429", code)
		}
	}
	if code := forgotFrom(r, "198.51.100.8:4000", "", "someone@test.com"); code != pastBudget {
		t.Errorf("the address's count: got %d, want %d", code, pastBudget)
	}
}

func resendFrom(r *chi.Mux, remoteAddr, address string) int {
	req := httptest.NewRequest("POST", "/auth/test-org/test-project/resend-verification",
		strings.NewReader(fmt.Sprintf(`{"email":%q}`, address)))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

func TestResendVerification_HasItsOwnCapPerClient(t *testing.T) {
	r := forgotPasswordRouter(t, nil)
	// One app server asks for many of its users.
	for i := range 20 {
		if code := resendFrom(r, "198.51.100.7:4000", fmt.Sprintf("a%d@test.com", i)); code != pastBudget {
			t.Fatalf("attempt %d: got %d, want %d", i, code, pastBudget)
		}
	}
	if code := resendFrom(r, "198.51.100.7:4000", "another@test.com"); code != http.StatusTooManyRequests {
		t.Errorf("past the client's cap: got %d, want 429", code)
	}
	if code := resendFrom(r, "198.51.100.8:4000", "another@test.com"); code != pastBudget {
		t.Errorf("another client: got %d, want %d", code, pastBudget)
	}
}

func TestResendVerification_KeepsThreePerAddress(t *testing.T) {
	r := forgotPasswordRouter(t, nil)
	for i := range resendVerificationLimit {
		if code := resendFrom(r, "198.51.100.7:4000", "one@test.com"); code != pastBudget {
			t.Fatalf("attempt %d: got %d, want %d", i, code, pastBudget)
		}
	}
	if code := resendFrom(r, "198.51.100.8:4000", "one@test.com"); code != http.StatusTooManyRequests {
		t.Errorf("past the address's cap: got %d, want 429", code)
	}
}
