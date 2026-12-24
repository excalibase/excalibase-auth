package handler

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The password changes after a sign-in checked it and before the session is
// saved: the sign-in is answered as a wrong password.
func TestIntegration_ASignInOvertakenByANewPasswordIsRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	credentials := map[string]string{"email": "overtaken@test.com", "password": "password123", "fullName": "O"}
	if err := postJSON(fx.srv, "/auth/test-org/test-project/register", credentials).Body.Close(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	db, err := pgxpool.New(ctx, fx.connStr)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Recording the sign-in time is what happens between the check and the session.
	for _, statement := range []string{
		`CREATE FUNCTION auth.replace_password() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.password := 'replaced'; RETURN NEW; END $$`,
		`CREATE TRIGGER replace_password BEFORE UPDATE OF last_login_at ON auth.users FOR EACH ROW EXECUTE FUNCTION auth.replace_password()`,
		`DELETE FROM auth.refresh_tokens`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}

	resp := postJSON(fx.srv, "/auth/test-org/test-project/login", credentials)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 401 {
		t.Fatalf("got %d, want 401", resp.StatusCode)
	}
	var sessions int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM auth.refresh_tokens`).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if sessions != 0 {
		t.Fatalf("%d sessions were saved", sessions)
	}
}
