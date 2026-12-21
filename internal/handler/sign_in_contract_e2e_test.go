package handler

import (
	"net/http"
	"testing"

	"github.com/excalibase/auth/internal/oauth"
)

// The documented sign-in routes are the contract the docs and Studio rely on
// (EXC-1109): each answers 404 method_not_enabled while its project switch is
// off, and something other than that 404 while it is on.
func TestIntegration_EveryDocumentedSignInRouteAnswersMethodNotEnabledWhileOff(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx := newPostgresOTPFixture(t, withGuests(fakeTurnstile(t, new(bool))))
	session, _ := fx.passwordAccount(t, "contract")
	bearer := accessTokenOf(session)

	// Well-formed bodies, so the answer comes from the switch, not from body checks.
	otpBody := map[string]any{"email": mailbox("contract-otp"), "type": "email", "code_challenge": oauth.S256(newVerifier(t)), "code_challenge_method": "S256"}
	verifyBody := map[string]any{"type": "email", "email": mailbox("contract-otp"), "token": "123456", "code_verifier": newVerifier(t)}

	routes := []struct {
		name string
		call func() int
	}{
		{"POST /guest", func() int { r, _ := fx.call(http.MethodPost, guestPath, "", nil); return r.StatusCode }},
		{"POST /otp", func() int { r, _ := fx.call(http.MethodPost, oauthProject+"/otp", "", otpBody); return r.StatusCode }},
		{"POST /verify", func() int {
			r, _ := fx.call(http.MethodPost, oauthProject+"/verify", "", verifyBody)
			return r.StatusCode
		}},
		{"GET /authorize", func() int {
			resp := get(t, fx.srv.URL+oauthProject+"/authorize?provider=github")
			resp.Body.Close()
			return resp.StatusCode
		}},
		{"GET /factors", func() int { r, _ := fx.call(http.MethodGet, factorsPath, bearer, nil); return r.StatusCode }},
	}

	off, on := false, true
	fx.settings.set(func(s *signInSettings) {
		s.guests, s.emailOTP, s.providers, s.mfa = &off, false, nil, false
	})
	for _, rt := range routes {
		if got := rt.call(); got != http.StatusNotFound {
			t.Errorf("%s with its switch off: %d, want 404", rt.name, got)
		}
	}
	// The body names the code, not only the status.
	if _, body := fx.call(http.MethodPost, guestPath, "", nil); body["error"] != "method_not_enabled" {
		t.Errorf("POST /guest off: %v, want method_not_enabled", body["error"])
	}

	fx.settings.set(func(s *signInSettings) {
		s.guests, s.emailOTP, s.providers, s.mfa = &on, true, []string{"github"}, true
	})
	for _, rt := range routes {
		if got := rt.call(); got == http.StatusNotFound || got >= http.StatusInternalServerError {
			t.Errorf("%s with its switch on: %d, want a reachable answer", rt.name, got)
		}
	}
}

// A value that is not an address makes no account, and a good address still
// signs up (the paired control, same route, same body shape).
func TestIntegration_RegisterWithABadAddressMakesNoAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx := newPostgresOTPFixture(t)
	// The first request creates the tenant schema; sign up one good address now.
	if resp, body := fx.call(http.MethodPost, oauthProject+"/register", "",
		map[string]string{"email": "first@b.co", "password": oauthPassword, "fullName": "A"}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("control first@b.co: %d %v, want 201", resp.StatusCode, body)
	}
	before := fx.count(t, "users")
	for _, bad := range []string{"nope", "a@", "@b.c", "Name <a@b.c>"} {
		resp, body := fx.call(http.MethodPost, oauthProject+"/register", "",
			map[string]string{"email": bad, "password": oauthPassword, "fullName": "A"})
		if resp.StatusCode != http.StatusBadRequest || body["error"] != errInvalidEmail.Error() {
			t.Errorf("%q: %d %v, want 400 %s", bad, resp.StatusCode, body, errInvalidEmail)
		}
	}
	if got := fx.count(t, "users"); got != before {
		t.Errorf("users after refused sign-ups: %d, want %d", got, before)
	}
	if resp, body := fx.call(http.MethodPost, oauthProject+"/register", "",
		map[string]string{"email": "a@b.co", "password": oauthPassword, "fullName": "A"}); resp.StatusCode != http.StatusCreated {
		t.Errorf("control a@b.co: %d %v, want 201", resp.StatusCode, body)
	}
}
