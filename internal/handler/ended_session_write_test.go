package handler

import (
	"context"
	"net/http"
	"testing"
)

// A project database with no room refuses the write: the ending answers so,
// lists nothing, and the sign-ins stay as they were.
func TestAnEndingTheDatabaseRefusesListsNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	env := newSessionsEnv(t, enginePostgres)
	who := env.account(t, "full")
	db := directDB(t, env.integrationFixture)
	for _, statement := range []string{
		`CREATE FUNCTION auth.full_disk() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no room' USING ERRCODE = 'disk_full'; END $$`,
		`CREATE TRIGGER full_disk BEFORE UPDATE ON auth.refresh_tokens FOR EACH ROW EXECUTE FUNCTION auth.full_disk()`,
	} {
		if _, err := db.Exec(context.Background(), statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range []string{"", "others", "global"} {
		if code := env.logout(t, scope, who.phone); code != http.StatusServiceUnavailable {
			t.Errorf("scope %q: %d", scope, code)
		}
	}
	env.platform.mu.Lock()
	defer env.platform.mu.Unlock()
	if len(env.platform.listed) != 0 {
		t.Errorf("listed %v", env.platform.listed)
	}
}
