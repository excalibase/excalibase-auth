package handler

import (
	"context"
	"net/http"
	"testing"

	"github.com/excalibase/auth/internal/testmysql"
)

// What a project database cannot answer is 503; what it fails on for any other
// reason is 500. Neither may call a good secret bad.
func TestIntegration_MySQLThatCannotAnswerRefusesNoSecret(t *testing.T) {
	var server *testmysql.Server
	fx, _ := setupMySQLFixtureOn(t, false, &server)
	root := server.Root(t)
	exec := func(statement string) {
		t.Helper()
		if _, err := root.ExecContext(context.Background(), statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	refreshToken := registerForRefreshToken(t, fx.srv, "erin@mysql.test")
	keyAdmin := signKeyAdmin(t, fx.signingKey, validKeyAdmin("test-project"))
	resp, created := send(t, fx, http.MethodPost, mysqlProject+"/api-keys/", keyAdmin,
		map[string]string{"name": "web", "keyType": "publishable"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create key: %d %v", resp.StatusCode, created)
	}
	key := map[string]string{"grant_type": "api_key", "api_key": created["plaintext"].(string)}
	login := map[string]string{"email": "erin@mysql.test", "password": "password123"}
	refresh := map[string]string{"refreshToken": refreshToken}

	status := func(path string, body map[string]string) int {
		t.Helper()
		resp, _ := send(t, fx, http.MethodPost, mysqlProject+path, "", body)
		return resp.StatusCode
	}
	expect := func(when, path string, body map[string]string, want int) {
		t.Helper()
		if got := status(path, body); got != want {
			t.Errorf("%s: %s %v = %d, want %d", when, path, body, got, want)
		}
	}
	secrets := []struct {
		path string
		body map[string]string
	}{
		{"/token", key},
		{"/login", login},
		{"/refresh", refresh},
		{"/logout", refresh},
		{"/token", map[string]string{"grant_type": "pkce", "auth_code": "no-such-code", "code_verifier": "v"}},
		{"/verify-email", map[string]string{"token": "no-such-link"}},
		{"/reset-password", map[string]string{"token": "no-such-link", "newPassword": "password456"}},
	}

	exec("SET GLOBAL offline_mode = ON")
	for _, secret := range secrets {
		expect("offline", secret.path, secret.body, http.StatusServiceUnavailable)
	}
	exec("SET GLOBAL offline_mode = OFF")

	// Read-only: what only reads still works, what writes is asked to wait.
	exec("SET GLOBAL read_only = ON")
	expect("read-only", "/token", key, http.StatusOK)
	expect("read-only", "/login", login, http.StatusServiceUnavailable)
	expect("read-only", "/refresh", refresh, http.StatusServiceUnavailable)
	exec("SET GLOBAL read_only = OFF")

	for _, table := range []string{"api_keys", "auth_codes", "email_verification_tokens", "password_reset_tokens", "refresh_tokens"} {
		exec("RENAME TABLE auth." + table + " TO auth." + table + "_away")
	}
	for _, secret := range secrets {
		if secret.path != "/login" {
			expect("missing table", secret.path, secret.body, http.StatusInternalServerError)
		}
	}
	for _, table := range []string{"api_keys", "auth_codes", "email_verification_tokens", "password_reset_tokens", "refresh_tokens"} {
		exec("RENAME TABLE auth." + table + "_away TO auth." + table)
	}

	// Every secret that was good is still good.
	expect("back", "/token", key, http.StatusOK)
	expect("back", "/login", login, http.StatusOK)
	expect("back", "/refresh", refresh, http.StatusOK)
}
