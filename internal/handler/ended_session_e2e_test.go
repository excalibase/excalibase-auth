package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/endedsessions"
	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/testmysql"
	"github.com/excalibase/auth/internal/testutil/testpg"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

const (
	enginePostgres = "postgres"
	engineMySQL    = "mysql"
	sessionsEmail  = "ended@example.test"
	sessionsPass   = "Str0ng-Passw0rd!x"
)

// sessionsEnv is one project on a real database of either engine, with the
// account routes, guests and second factors on.
type sessionsEnv struct {
	*integrationFixture
	sender   *stubSender
	platform *fakePlatform
	base     string
	mgr      *pool.Manager
	// serviceKey is the secret-key token the admin routes take.
	serviceKey          string
	requireVerification *atomic.Bool
}

func newSessionsEnv(t *testing.T, engine string) *sessionsEnv {
	t.Helper()
	record, connStr := sessionsDatabase(t, engine)
	requireVerification := &atomic.Bool{}
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/info") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"projectId": "test-project", "orgSlug": "test-org", "siteUrl": "https://site.test",
				"requireEmailVerification": requireVerification.Load(), "userApiEnabled": true, "mfaEnabled": true, "guestSignInEnabled": true,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(record)
	}))
	t.Cleanup(provisioning.Close)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	jwtSvc, err := auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	mgr := pool.NewManager(provisioning.URL, token.Literal("test-pat"), time.Hour)
	mgr.SetSSLMode("disable")
	mgr.SetMigrator(migrate.Run)
	mgr.SetMySQLMigrator(migrate.RunMySQL)
	platform := &fakePlatform{}
	platformServer := httptest.NewServer(platform)
	t.Cleanup(platformServer.Close)
	lister := endedsessions.New(platformServer.URL, token.Literal("test-pat"), time.Hour)
	mgr.SetSessionListing(lister.Lifetime(), lister.List)
	sender := &stubSender{}
	h := NewAuthHandler(mgr, jwtSvc, 604800)
	h.dispatchMail = func(send func()) { send() }
	h.SetEmail(sender, "")
	r := chi.NewRouter()
	r.Route("/auth", h.Routes)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	fx := &integrationFixture{srv: srv, signingKey: priv, jwtSvc: jwtSvc, connStr: connStr}
	return &sessionsEnv{integrationFixture: fx, sender: sender, platform: platform, mgr: mgr, requireVerification: requireVerification, base: "/auth/test-org/test-project"}
}

// sessionsDatabase starts a project database and returns the vault record of it.
func sessionsDatabase(t *testing.T, engine string) (any, string) {
	t.Helper()
	if engine == engineMySQL {
		return testmysql.Start(t).ProvisionAuth(t, "auth-admin-pw"), ""
	}
	record := startProjectPostgres(t)
	return record, testpg.DB{Host: record["host"], Port: record["port"], Name: record["database"]}.DSN()
}

// signIn is one device: its access and refresh token.
type signIn struct {
	access, refresh string
}

func (env *sessionsEnv) call(t *testing.T, method, path, bearer string, body any) (int, map[string]any) {
	t.Helper()
	resp, out := send(t, env.integrationFixture, method, env.base+path, bearer, body)
	return resp.StatusCode, out
}

func (env *sessionsEnv) session(t *testing.T, path string, body any) signIn {
	t.Helper()
	code, out := env.call(t, http.MethodPost, path, "", body)
	access, _ := out["accessToken"].(string)
	refresh, _ := out["refreshToken"].(string)
	if code >= 300 || access == "" {
		t.Fatalf("%s: %d %v", path, code, out)
	}
	return signIn{access: access, refresh: refresh}
}

func (env *sessionsEnv) register(t *testing.T, email string) signIn {
	t.Helper()
	return env.session(t, "/register", map[string]string{"email": email, "password": sessionsPass, "fullName": "E"})
}

func (env *sessionsEnv) login(t *testing.T, email, password string) signIn {
	t.Helper()
	return env.session(t, "/login", map[string]string{"email": email, "password": password})
}

func (env *sessionsEnv) logout(t *testing.T, scope string, who signIn) int {
	t.Helper()
	code, _ := env.call(t, http.MethodPost, "/logout?scope="+scope, who.access, map[string]string{"refreshToken": who.refresh})
	return code
}

// signedInRoutes are every route of this service that takes a user's access
// token, sign-out aside.
var signedInRoutes = []struct{ method, path string }{
	{"GET", "/user"}, {"PATCH", "/user"}, {"POST", "/user/email/confirm"},
	{"GET", "/user/identities"}, {"POST", "/user/identities/authorize"}, {"POST", "/user/identities/email"},
	{"DELETE", "/user/identities/1"},
	{"GET", "/factors"}, {"POST", "/factors"}, {"POST", "/factors/recovery"}, {"POST", "/factors/recovery-codes"},
	{"POST", "/factors/x/challenge"}, {"POST", "/factors/x/verify"}, {"DELETE", "/factors/x"},
	{"GET", "/api-keys"}, {"POST", "/api-keys"}, {"DELETE", "/api-keys/1"}, {"GET", "/users"}, {"GET", "/users/1"},
}

func (env *sessionsEnv) valid(t *testing.T, access string) bool {
	t.Helper()
	code, out := env.call(t, http.MethodPost, "/validate", "", map[string]string{"token": access})
	if code != http.StatusOK {
		t.Fatalf("validate: %d %v", code, out)
	}
	return out["valid"] == true
}

func (env *sessionsEnv) assertRefused(t *testing.T, access string) {
	t.Helper()
	for _, route := range signedInRoutes {
		if code, out := env.call(t, route.method, route.path, access, map[string]string{}); code != http.StatusUnauthorized {
			t.Errorf("%s %s with an ended sign-in: %d %v", route.method, route.path, code, out)
		}
	}
	if env.valid(t, access) {
		t.Error("/validate accepts an ended sign-in")
	}
}

func (env *sessionsEnv) assertAccepted(t *testing.T, access string) {
	t.Helper()
	if code, out := env.call(t, http.MethodGet, "/user", access, nil); code != http.StatusOK {
		t.Errorf("GET /user: %d %v", code, out)
	}
	if !env.valid(t, access) {
		t.Error("/validate refuses a live sign-in")
	}
}

func sessionIDOf(t *testing.T, access string) string {
	t.Helper()
	id, _ := jwtPayload(t, access)["session_id"].(string)
	if _, err := uuid.Parse(id); err != nil {
		t.Fatalf("session_id %q is not a UUID", id)
	}
	return id
}

func onBothEngines(t *testing.T, run func(t *testing.T, env *sessionsEnv)) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	for _, engine := range []string{enginePostgres, engineMySQL} {
		t.Run(engine, func(t *testing.T) { run(t, newSessionsEnv(t, engine)) })
	}
}

func TestEndedSessionOnAuthRoutes(t *testing.T) {
	onBothEngines(t, func(t *testing.T, env *sessionsEnv) {
		t.Run("the id is the sign-in's and a refresh keeps it", func(t *testing.T) { refreshKeepsTheID(t, env) })
		t.Run("sign-out of one device leaves the other", func(t *testing.T) { signOutOfOneDevice(t, env) })
		t.Run("sign-out others keeps the current one", func(t *testing.T) { signOutOthers(t, env) })
		t.Run("sign-out everywhere, then a new sign-in works", func(t *testing.T) { signOutEverywhere(t, env) })
		t.Run("password reset, then a new sign-in works at once", func(t *testing.T) { resetEndsAccess(t, env) })
		t.Run("a guest", func(t *testing.T) { guestSignOut(t, env) })
		t.Run("a sign-out at the same moment as refreshes", func(t *testing.T) { signOutDuringRefresh(t, env) })
		t.Run("tokens without a session id still work", func(t *testing.T) { tokensWithoutSession(t, env) })
	})
}

func refreshKeepsTheID(t *testing.T, env *sessionsEnv) {
	first := env.register(t, "keeps-"+sessionsEmail)
	refreshed := env.session(t, "/refresh", map[string]string{"refreshToken": first.refresh})
	if sessionIDOf(t, first.access) != sessionIDOf(t, refreshed.access) {
		t.Error("a refresh changed the session id")
	}
	if sessionIDOf(t, env.login(t, "keeps-"+sessionsEmail, sessionsPass).access) == sessionIDOf(t, first.access) {
		t.Error("two sign-ins share a session id")
	}
	env.assertAccepted(t, first.access)
	env.assertAccepted(t, refreshed.access)
}

func signOutOfOneDevice(t *testing.T, env *sessionsEnv) {
	phone := env.register(t, "one-"+sessionsEmail)
	laptop := env.login(t, "one-"+sessionsEmail, sessionsPass)
	for range 2 {
		if code := env.logout(t, "", phone); code != http.StatusOK {
			t.Fatalf("logout: %d", code)
		}
	}
	env.assertRefused(t, phone.access)
	env.assertAccepted(t, laptop.access)
}

func signOutOthers(t *testing.T, env *sessionsEnv) {
	other := env.register(t, "others-"+sessionsEmail)
	current := env.login(t, "others-"+sessionsEmail, sessionsPass)
	if code := env.logout(t, "others", current); code != http.StatusOK {
		t.Fatalf("logout others: %d", code)
	}
	env.assertRefused(t, other.access)
	env.assertAccepted(t, current.access)
}

func signOutEverywhere(t *testing.T, env *sessionsEnv) {
	bystander := env.register(t, "bystander-"+sessionsEmail)
	phone := env.register(t, "all-"+sessionsEmail)
	laptop := env.login(t, "all-"+sessionsEmail, sessionsPass)
	if code := env.logout(t, "global", phone); code != http.StatusOK {
		t.Fatalf("logout everywhere: %d", code)
	}
	env.assertRefused(t, phone.access)
	env.assertRefused(t, laptop.access)
	env.assertAccepted(t, bystander.access)
	env.assertAccepted(t, env.login(t, "all-"+sessionsEmail, sessionsPass).access)
}

func (env *sessionsEnv) resetToken(t *testing.T, email string) string {
	t.Helper()
	env.sender.reset()
	if code, out := env.call(t, http.MethodPost, "/forgot-password", "", map[string]string{"email": email}); code != http.StatusOK {
		t.Fatalf("forgot-password: %d %v", code, out)
	}
	return resetLinkToken(t, env.sender.last(t))
}

func (env *sessionsEnv) reset(t *testing.T, link, password string) (int, map[string]any) {
	t.Helper()
	return env.call(t, http.MethodPost, "/reset-password", "", map[string]string{"token": link, "newPassword": password})
}

const nextPass = "An0ther-Passw0rd!x"

func resetEndsAccess(t *testing.T, env *sessionsEnv) {
	email := "reset-" + sessionsEmail
	old := env.register(t, email)
	if code, out := env.reset(t, env.resetToken(t, email), nextPass); code != http.StatusOK {
		t.Fatalf("reset: %d %v", code, out)
	}
	env.assertRefused(t, old.access)
	env.assertAccepted(t, env.login(t, email, nextPass).access)
}

func guestSignOut(t *testing.T, env *sessionsEnv) {
	guest := env.session(t, "/guest", map[string]string{})
	sessionIDOf(t, guest.access)
	env.assertAccepted(t, guest.access)
	env.logout(t, "", guest)
	env.assertRefused(t, guest.access)
}

func signOutDuringRefresh(t *testing.T, env *sessionsEnv) {
	current := env.register(t, "race-"+sessionsEmail)
	var (
		issued  []string
		mu      sync.Mutex
		workers sync.WaitGroup
	)
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			code, out := env.call(t, http.MethodPost, "/refresh", "", map[string]string{"refreshToken": current.refresh})
			if access, _ := out["accessToken"].(string); code == http.StatusOK && access != "" {
				mu.Lock()
				issued = append(issued, access)
				mu.Unlock()
			}
		}()
	}
	env.logout(t, "", current)
	workers.Wait()
	for _, access := range append(issued, current.access) {
		if env.valid(t, access) {
			t.Error("a token of the ended sign-in is still valid")
		}
	}
}

// tokensWithoutSession are those of an older release, an api key and the
// control plane: no session id, so no session is asked about.
func tokensWithoutSession(t *testing.T, env *sessionsEnv) {
	signedIn := env.register(t, "old-"+sessionsEmail)
	claims, err := env.jwtSvc.Verify(signedIn.access)
	if err != nil {
		t.Fatal(err)
	}
	claims.SessionID = ""
	older, err := env.jwtSvc.Sign(*claims)
	if err != nil {
		t.Fatal(err)
	}
	env.logout(t, "global", signedIn)
	env.assertAccepted(t, older)
	// An id that is none of ours names no live sign-in.
	claims.SessionID = "not-a-session"
	odd, err := env.jwtSvc.Sign(*claims)
	if err != nil {
		t.Fatal(err)
	}
	env.assertRefused(t, odd)
	admin := studioToken(t, env.integrationFixture)
	if code, out := env.call(t, http.MethodGet, "/api-keys", admin, nil); code != http.StatusOK {
		t.Errorf("the control plane's key-admin token: %d %v", code, out)
	}
}

// A sign-in that cannot be checked is not let through: the account routes say
// so, and in time. /validate then judges by the signature, as for api keys.
func TestEndedSessionCheckWhenTheDatabaseFails(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	env := newSessionsEnv(t, enginePostgres)
	who := env.register(t, sessionsEmail)
	db := directDB(t, env.integrationFixture)
	ctx := context.Background()

	t.Run("it does not answer", func(t *testing.T) {
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "LOCK TABLE auth.refresh_tokens IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if code, out := env.call(t, http.MethodGet, "/user", who.access, nil); code != http.StatusServiceUnavailable {
			t.Errorf("GET /user: %d %v", code, out)
		}
		if !env.valid(t, who.access) {
			t.Error("/validate refused on a check it could not make")
		}
		if waited := time.Since(started); waited > 3*keyReadTimeout {
			t.Errorf("waited %s", waited)
		}
	})
	t.Run("it answers with an error", func(t *testing.T) {
		if _, err := db.Exec(ctx, "ALTER TABLE auth.refresh_tokens RENAME TO refresh_tokens_away"); err != nil {
			t.Fatal(err)
		}
		if code, out := env.call(t, http.MethodGet, "/user", who.access, nil); code != http.StatusServiceUnavailable {
			t.Errorf("GET /user: %d %v", code, out)
		}
		if !env.valid(t, who.access) {
			t.Error("/validate refused on a check it could not make")
		}
	})
}
