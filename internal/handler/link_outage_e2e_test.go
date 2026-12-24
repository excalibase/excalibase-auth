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
	config.Database = "postgres"
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(ctx) })
	exec := func(sql string) {
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("ALTER DATABASE testdb ALLOW_CONNECTIONS false")
	exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'testdb'")
	return func() { exec("ALTER DATABASE testdb ALLOW_CONNECTIONS true") }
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
