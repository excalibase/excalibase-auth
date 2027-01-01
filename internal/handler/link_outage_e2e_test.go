package handler

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// refuseConnections takes the project database away and returns what brings it back.
func (f *verifyFixture) refuseConnections(t *testing.T) (restore func()) {
	t.Helper()
	ctx := context.Background()
	config := f.db.Config().ConnConfig.Copy()
	database := pgx.Identifier{config.Database}.Sanitize()
	name := config.Database
	config.Database = "postgres"
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(ctx) })
	exec := func(sql string, args ...any) {
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("ALTER DATABASE " + database + " ALLOW_CONNECTIONS false")
	exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1", name)
	return func() { exec("ALTER DATABASE " + database + " ALLOW_CONNECTIONS true") }
}

// A link opened while the database is away is answered 503 and still works afterwards.
func TestIntegration_ALinkOpenedDuringAnOutageStillWorksAfterwards(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()
	fx.register(t, aliceEmail).Body.Close()
	verify := "/verify-email?token=" + verificationLinkToken(t, fx.sender.last(t))
	fx.forgotPassword(t, aliceEmail).Body.Close()
	reset := map[string]string{"token": resetLinkToken(t, fx.sender.last(t)), "newPassword": newPassword}

	calls := map[string]func() *http.Response{
		"verify-email":   func() *http.Response { return postJSON(fx.srv, testOrgProject+verify, nil) },
		"reset-password": func() *http.Response { return postJSON(fx.srv, testOrgProject+"/reset-password", reset) },
	}
	restore := fx.refuseConnections(t)
	for name, call := range calls {
		resp := call()
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
			t.Errorf("%s during the outage: %d, Retry-After %q", name, resp.StatusCode, resp.Header.Get("Retry-After"))
		}
	}
	restore()
	// Reset first: verifying an address disables a password it did not prove.
	for _, name := range []string{"reset-password", "verify-email"} {
		resp := calls[name]()
		resp.Body.Close()
		// Connections the outage cut are found out one by one.
		for tries := 0; resp.StatusCode == http.StatusServiceUnavailable && tries < 20; tries++ {
			time.Sleep(100 * time.Millisecond)
			resp = calls[name]()
			resp.Body.Close()
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s after the outage: %d", name, resp.StatusCode)
		}
	}
}

// A link is spent only together with the change it stands for.
func TestIntegration_AChangeThatFailsLeavesTheLinkUsable(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()
	fx.register(t, aliceEmail).Body.Close()
	verify := testOrgProject + "/verify-email?token=" + verificationLinkToken(t, fx.sender.last(t))
	fx.forgotPassword(t, aliceEmail).Body.Close()
	reset := map[string]string{"token": resetLinkToken(t, fx.sender.last(t)), "newPassword": newPassword}
	exec := func(sql string) {
		if _, err := fx.db.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	status := func(path string, body interface{}) int {
		resp := postJSON(fx.srv, path, body)
		resp.Body.Close()
		return resp.StatusCode
	}

	exec(`CREATE FUNCTION auth.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`)
	exec(`CREATE TRIGGER refuse BEFORE UPDATE ON auth.users FOR EACH ROW EXECUTE FUNCTION auth.refuse()`)
	if got := status(testOrgProject+"/reset-password", reset); got == http.StatusOK {
		t.Fatalf("reset-password while the change fails: %d", got)
	}
	if got := status(verify, nil); got == http.StatusOK {
		t.Fatalf("verify-email while the change fails: %d", got)
	}
	exec(`DROP TRIGGER refuse ON auth.users`)

	// Reset first: verifying an address disables a password it did not prove.
	if got := status(testOrgProject+"/reset-password", reset); got != http.StatusOK {
		t.Errorf("reset-password afterwards: %d", got)
	}
	if got := status(verify, nil); got != http.StatusOK {
		t.Errorf("verify-email afterwards: %d", got)
	}
}

// "Has been sent" is not said when the project's database could not even be
// asked, and the answer is the same for an address nobody has.
func TestIntegration_NoMailIsPromisedDuringAnOutage(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()
	fx.register(t, aliceEmail).Body.Close()

	restore := fx.refuseConnections(t)
	defer restore()
	for _, path := range []string{"/forgot-password", "/resend-verification"} {
		for _, address := range []string{aliceEmail, "nobody@example.com"} {
			resp := postJSON(fx.srv, testOrgProject+path, map[string]string{"email": address})
			resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
				t.Errorf("%s %s during the outage: %d, Retry-After %q", path, address, resp.StatusCode, resp.Header.Get("Retry-After"))
			}
		}
	}
}
