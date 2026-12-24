package handler

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/excalibase/auth/internal/service"
)

const keyUsersPath = "/auth/test-org/test-project/users"

func keyToken(t *testing.T, srv *httptest.Server, plaintext string) string {
	t.Helper()
	resp := exchangeAPIKeyForTest(srv, plaintext)
	var out map[string]interface{}
	decodeJSON(resp, &out)
	token, _ := out["accessToken"].(string)
	if token == "" {
		t.Fatalf("key exchange: %d %v", resp.StatusCode, out)
	}
	return token
}

func validates(t *testing.T, srv *httptest.Server, token string) bool {
	t.Helper()
	resp := postJSON(srv, "/auth/test-org/test-project/validate", map[string]string{"token": token})
	var out struct {
		Valid bool `json:"valid"`
	}
	decodeJSON(resp, &out)
	return out.Valid
}

// A revoked key's tokens end on auth's own routes, which hold the key table (EXC-1221).
func TestIntegration_RevokedKey_AuthRefusesItsTokens(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	secret, secretID := seedAPIKey(t, fx, service.KeyTypeSecret, nil)
	secretToken, other := keyToken(t, fx.srv, secret), operatorJWT(t, fx)
	userToken := registerAndGetJWT(t, fx.srv, "nina@test.com", "Nina")

	expectStatus(t, sendAuthed(t, fx.srv, "GET", apiKeysPath, secretToken, nil), 200, "listing keys before the revoke")
	expectStatus(t, sendAuthed(t, fx.srv, "GET", keyUsersPath, secretToken, nil), 200, "listing users before the revoke")
	if !validates(t, fx.srv, secretToken) {
		t.Fatal("a live key's token does not validate")
	}

	expectStatus(t, sendAuthed(t, fx.srv, "DELETE", fmt.Sprintf("%s%d", apiKeysPath, secretID), studioToken(t, fx), nil), 204, "revoke")

	expectStatus(t, sendAuthed(t, fx.srv, "GET", apiKeysPath, secretToken, nil), 401, "listing keys after the revoke")
	expectStatus(t, sendAuthed(t, fx.srv, "GET", keyUsersPath, secretToken, nil), 401, "listing users after the revoke")
	expectStatus(t, sendAuthed(t, fx.srv, "GET", keyUsersPath, other, nil), 200, "another key's token")
	if validates(t, fx.srv, secretToken) || !validates(t, fx.srv, userToken) {
		t.Fatal("/validate must refuse the revoked key's token and no other")
	}
}
