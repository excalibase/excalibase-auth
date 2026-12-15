package handler

import (
	"net/http"
	"testing"
)

const outageProject = "/auth/test-org/test-project"

// A project database that is down must read as "come back later", never as
// wrong credentials (401) and never as a bare 500.
func TestIntegration_ADatabaseOutageIsA503WithRetryAfter(t *testing.T) {
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()
	srv := fx.srv

	refresh := registerForRefreshToken(t, srv, "outage@example.test")
	good := map[string]string{"email": "outage@example.test", "password": "password123"}
	bad := map[string]string{"email": "outage@example.test", "password": "not-the-password"}

	if resp := postJSON(srv, outageProject+"/login", bad); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("control: wrong credentials with the database up: %d, want 401", resp.StatusCode)
	}

	fx.stopDB()

	probes := []struct {
		name, path string
		body       map[string]string
	}{
		{"login", "/login", good},
		{"login with a wrong password", "/login", bad},
		{"register", "/register", map[string]string{"email": "new@example.test", "password": "password123", "fullName": "N"}},
		{"token password", "/token", map[string]string{"grant_type": "password", "email": good["email"], "password": good["password"]}},
		{"token password, wrong", "/token", map[string]string{"grant_type": "password", "email": bad["email"], "password": bad["password"]}},
		{"token refresh", "/token", map[string]string{"grant_type": "refresh_token", "refresh_token": refresh}},
		{"refresh", "/refresh", map[string]string{"refreshToken": refresh}},
		{"logout", "/logout", map[string]string{"refreshToken": refresh}},
	}
	for _, probe := range probes {
		t.Run(probe.name, func(t *testing.T) {
			resp := postJSON(srv, outageProject+probe.path, probe.body)
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("status %d, want 503", resp.StatusCode)
			}
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("503 without Retry-After")
			}
		})
	}
}
