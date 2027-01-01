package handler

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/testutil/testpg"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func refreshWith(srv *httptest.Server, refreshToken string) *http.Response {
	return postJSON(srv, "/auth/test-org/test-project/token", map[string]string{
		"grant_type": "refresh_token", "refresh_token": refreshToken,
	})
}

func registerForRefreshToken(t *testing.T, srv *httptest.Server, email string) string {
	t.Helper()
	resp := postJSON(srv, "/auth/test-org/test-project/register", map[string]string{
		"email": email, "password": "password123", "fullName": "Test",
	})
	if resp.StatusCode != 201 {
		t.Fatalf("register %s: got %d", email, resp.StatusCode)
	}
	var out map[string]interface{}
	decodeJSON(resp, &out)
	return out["refreshToken"].(string)
}

func loginForRefreshToken(t *testing.T, srv *httptest.Server, email string) string {
	t.Helper()
	resp := postJSON(srv, "/auth/test-org/test-project/login", map[string]string{
		"email": email, "password": "password123",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("login %s: got %d", email, resp.StatusCode)
	}
	var out map[string]interface{}
	decodeJSON(resp, &out)
	return out["refreshToken"].(string)
}

func rotate(t *testing.T, srv *httptest.Server, refreshToken string) string {
	t.Helper()
	resp := refreshWith(srv, refreshToken)
	if resp.StatusCode != 200 {
		t.Fatalf("rotate: got %d", resp.StatusCode)
	}
	var out map[string]interface{}
	decodeJSON(resp, &out)
	return out["refreshToken"].(string)
}

func directDB(t *testing.T, fx *integrationFixture) *pgxpool.Pool {
	t.Helper()
	db, err := pgxpool.New(context.Background(), fx.connStr)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

func TestIntegration_RefreshToken_StoredOnlyAsHash(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	plaintext := registerForRefreshToken(t, fx.srv, "hash@test.com")
	db := directDB(t, fx)

	var plaintextColumns int
	if err := db.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM information_schema.columns
		 WHERE table_schema = 'auth' AND table_name = 'refresh_tokens' AND column_name = 'token'`,
	).Scan(&plaintextColumns); err != nil {
		t.Fatalf("columns: %v", err)
	}
	if plaintextColumns != 0 {
		t.Error("auth.refresh_tokens must not keep a plaintext token column")
	}

	var byHash int
	if err := db.QueryRow(context.Background(),
		"SELECT COUNT(*) FROM auth.refresh_tokens WHERE token_hash = $1", token.Hash(plaintext),
	).Scan(&byHash); err != nil {
		t.Fatalf("lookup by hash: %v", err)
	}
	if byHash != 1 {
		t.Errorf("rows holding the token's hash: got %d, want 1", byHash)
	}
}

// Replaying a rotated refresh token means it leaked: the whole session it
// belongs to is revoked, while the user's other sessions are untouched.
func TestIntegration_RefreshToken_ReuseRevokesFamily(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	first := registerForRefreshToken(t, fx.srv, "reuse@test.com")
	otherSession := loginForRefreshToken(t, fx.srv, "reuse@test.com")
	second := rotate(t, fx.srv, first)

	ageSuccessor(t, fx, second)
	expectStatus(t, refreshWith(fx.srv, first), 401, "replay of the rotated token")
	expectStatus(t, refreshWith(fx.srv, second), 401, "successor after the replay")
	expectStatus(t, refreshWith(fx.srv, otherSession), 200, "the user's other session")
}

// Two tabs refreshing one token at the same moment are one session: both get
// the same successor, and no second branch of the session is made.
func TestIntegration_RefreshToken_ConcurrentUseSharesOneSuccessor(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	refreshToken := registerForRefreshToken(t, fx.srv, "race@test.com")

	const attempts = 8
	var wg sync.WaitGroup
	successors := make(chan string, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out map[string]any
			decodeJSON(refreshWith(fx.srv, refreshToken), &out)
			next, _ := out["refreshToken"].(string)
			successors <- next
		}()
	}
	wg.Wait()
	close(successors)

	distinct := map[string]int{}
	for next := range successors {
		distinct[next]++
	}
	if len(distinct) != 1 || distinct[""] != 0 {
		t.Fatalf("concurrent refreshes with one token got %d answers (%d refused), want one successor", len(distinct), distinct[""])
	}
	for next := range distinct {
		rotate(t, fx.srv, next)
	}
}

// ageSuccessor moves the rotation that made the token out of the reuse window.
func ageSuccessor(t *testing.T, fx *integrationFixture, successor string) {
	t.Helper()
	if _, err := directDB(t, fx).Exec(context.Background(),
		"UPDATE auth.refresh_tokens SET created_at = created_at - INTERVAL '11 seconds' WHERE token_hash = $1",
		token.Hash(successor),
	); err != nil {
		t.Fatalf("age successor: %v", err)
	}
}

// Within the window only the token just rotated is answered: once its successor
// has been used too, presenting it again is a replay.
func TestIntegration_RefreshToken_OlderThanTheLastIsAReplayAtOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	first := registerForRefreshToken(t, fx.srv, "older@test.com")
	third := rotate(t, fx.srv, rotate(t, fx.srv, first))

	expectStatus(t, refreshWith(fx.srv, first), 401, "the token before last")
	expectStatus(t, refreshWith(fx.srv, third), 401, "the live token after that replay")
}

func TestIntegration_RefreshToken_NoReuseAfterSignOut(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	first := registerForRefreshToken(t, fx.srv, "gone@test.com")
	second := rotate(t, fx.srv, first)
	expectStatus(t, postJSON(fx.srv, testOrgProject+"/logout", map[string]string{"refreshToken": second}), 200, "logout")
	expectStatus(t, refreshWith(fx.srv, first), 401, "the rotated token after sign-out")
}

// A repeat inside the window asks again whether the account may go on.
func TestIntegration_RefreshToken_NoReuseForADisabledAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	first := registerForRefreshToken(t, fx.srv, "off@test.com")
	rotate(t, fx.srv, first)
	if _, err := directDB(t, fx).Exec(context.Background(), "UPDATE auth.users SET enabled = false"); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, refreshWith(fx.srv, first), 403, "a repeat for a disabled account")
}

// anotherReplica is a second server over the same database and signing key,
// with its own pool and nothing remembered from the first.
func anotherReplica(t *testing.T, fx *integrationFixture) *httptest.Server {
	t.Helper()
	config, err := pgxpool.ParseConfig(fx.connStr)
	if err != nil {
		t.Fatal(err)
	}
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host": config.ConnConfig.Host, "port": strconv.Itoa(int(config.ConnConfig.Port)),
			"database": config.ConnConfig.Database, "username": testpg.User, "password": testpg.Password,
		})
	}))
	t.Cleanup(vault.Close)
	der, err := x509.MarshalECPrivateKey(fx.signingKey)
	if err != nil {
		t.Fatal(err)
	}
	jwtSvc, err := auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	manager := pool.NewManager(vault.URL, token.Literal("test-pat"), time.Hour)
	manager.SetSSLMode("disable")
	manager.SetMigrator(migrate.Run)
	router := chi.NewRouter()
	router.Route("/auth", NewAuthHandler(manager, jwtSvc, 604800).Routes)
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	return srv
}

func TestIntegration_RefreshToken_ReuseWindowHoldsAcrossReplicas(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()
	second := anotherReplica(t, fx)

	first := registerForRefreshToken(t, fx.srv, "replicas@test.com")
	successor := rotate(t, fx.srv, first)
	if got := rotate(t, second, first); got != successor {
		t.Fatal("the other replica answered a different successor")
	}
	ageSuccessor(t, fx, successor)
	expectStatus(t, refreshWith(second, first), 401, "replay after the window")
	expectStatus(t, refreshWith(fx.srv, successor), 401, "successor on the first replica")
}

// Two tabs can reach two replicas at the same moment: still one successor.
func TestIntegration_RefreshToken_AtOnceAcrossReplicasSharesOneSuccessor(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()
	replicas := []*httptest.Server{fx.srv, anotherReplica(t, fx)}

	presented := registerForRefreshToken(t, fx.srv, "both@test.com")
	rotate(t, replicas[1], loginForRefreshToken(t, fx.srv, "both@test.com")) // opens its pool
	for round := range 5 {
		var wg sync.WaitGroup
		answers := make([]string, 8)
		for i := range answers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var out map[string]any
				decodeJSON(refreshWith(replicas[i%len(replicas)], presented), &out)
				answers[i], _ = out["refreshToken"].(string)
			}()
		}
		wg.Wait()
		for _, answer := range answers {
			if answer == "" || answer != answers[0] {
				t.Fatalf("round %d: answers %d differ or were refused", round, len(answers))
			}
		}
		presented = answers[0]
	}
}

// A password change ends the sessions there were; a token rotated a moment
// before it must not bring one back.
func TestIntegration_RefreshToken_NoReuseAfterPasswordChange(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx := newPostgresOTPFixture(t)
	signedIn, _ := fx.passwordAccount(t, "changed")
	first, _ := signedIn["refreshToken"].(string)
	refresh := func(presented string) (*http.Response, map[string]any) {
		return fx.call(http.MethodPost, oauthProject+"/refresh", "", map[string]string{"refreshToken": presented})
	}
	_, rotated := refresh(first)
	second, _ := rotated["refreshToken"].(string)

	resp, body := fx.call(http.MethodPatch, userPath, accessTokenOf(rotated),
		map[string]string{"password": "Another-passw0rd!", "currentPassword": oauthPassword})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("password change: %d %v", resp.StatusCode, body)
	}

	for name, presented := range map[string]string{"the rotated token": first, "its successor": second} {
		if resp, body := refresh(presented); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s after a password change: %d %v, want 401", name, resp.StatusCode, body)
		}
	}
}

// Rotation must not extend the session: every token in a family keeps the
// expiry of the login that started it.
func TestIntegration_RefreshToken_RotationKeepsSessionExpiry(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	first := registerForRefreshToken(t, fx.srv, "cap@test.com")
	time.Sleep(1100 * time.Millisecond)
	second := rotate(t, fx.srv, first)

	db := directDB(t, fx)
	expiryOf := func(plaintext string) time.Time {
		var expiry time.Time
		if err := db.QueryRow(context.Background(),
			"SELECT expiry_date FROM auth.refresh_tokens WHERE token_hash = $1", token.Hash(plaintext),
		).Scan(&expiry); err != nil {
			t.Fatalf("expiry lookup: %v", err)
		}
		return expiry
	}
	if a, b := expiryOf(first), expiryOf(second); !a.Equal(b) {
		t.Errorf("rotated token expiry %v must equal the session's %v", b, a)
	}
}

func TestIntegration_RefreshToken_LogoutRevokes(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	refreshToken := registerForRefreshToken(t, fx.srv, "logout@test.com")
	resp := postJSON(fx.srv, "/auth/test-org/test-project/logout", map[string]string{"refreshToken": refreshToken})
	expectStatus(t, resp, 200, "logout")
	expectStatus(t, refreshWith(fx.srv, refreshToken), 401, "refresh after logout")
}

func TestIntegration_RefreshToken_UnknownAndExpiredRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	refreshToken := registerForRefreshToken(t, fx.srv, "expired@test.com")
	expectStatus(t, refreshWith(fx.srv, "not-a-real-token"), 401, "unknown token")

	if _, err := directDB(t, fx).Exec(context.Background(),
		"UPDATE auth.refresh_tokens SET expiry_date = NOW() - INTERVAL '1 minute' WHERE token_hash = $1",
		token.Hash(refreshToken),
	); err != nil {
		t.Fatalf("expire token: %v", err)
	}
	resp := refreshWith(fx.srv, refreshToken)
	defer resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expired token: got %d, want 401", resp.StatusCode)
	}
	var body map[string]interface{}
	decodeJSON(resp, &body)
	if body["error"] != errRefreshTokenExpired.Error() {
		t.Errorf("expired token error: got %v", body["error"])
	}
}
