package handler

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// A sign-out the database did not carry out never answers as done.
func TestIntegration_AnAbortedSignOutAnswersAnError(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupIntegrationFixture(t)
	defer cleanup()

	var session map[string]any
	decodeJSON(postJSON(fx.srv, "/auth/test-org/test-project/register", map[string]string{
		"email": "aborted@test.com", "password": "password123", "fullName": "A",
	}), &session)

	ctx := context.Background()
	db, err := pgxpool.New(ctx, fx.connStr)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range []string{
		`CREATE FUNCTION auth.abort_ending() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'aborted' USING ERRCODE = 'deadlock_detected'; END $$`,
		`CREATE TRIGGER abort_ending BEFORE UPDATE ON auth.refresh_tokens FOR EACH ROW EXECUTE FUNCTION auth.abort_ending()`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}

	resp := postJSON(fx.srv, "/auth/test-org/test-project/logout", map[string]any{"refreshToken": session["refreshToken"]})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 500 {
		t.Fatalf("got %d, want an error", resp.StatusCode)
	}
}
