package pool

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/testmysql"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-sql-driver/mysql"
)

// The record provisioning files for a MySQL project reaches its auth database
// as auth_admin over verified TLS, migrated with only auth_admin's grant.
func TestIntegration_AMySQLProjectsRecordReachesItsMigratedAuthDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	server := testmysql.Start(t)
	record := server.ProvisionAuth(t, "auth-admin-pw")
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(record)
	}))
	t.Cleanup(vault.Close)

	mgr := NewManager(vault.URL, token.Literal("pat"), time.Hour)
	mgr.SetMySQLMigrator(migrate.RunMySQL)
	db, err := mgr.GetStore(context.Background(), "org", "mysql-project")
	if err != nil {
		t.Fatalf("GetStore: %v", err)
	}
	id, created, err := db.InsertUser(context.Background(), "first@mysql.test", "hash", "First")
	if err != nil || !created || id <= 0 {
		t.Fatalf("insert over the project's store: %d %v %v", id, created, err)
	}

	halfMigratedProjectIsRepairedOrLeft(t, mgr, server.Root(t))
}

// halfMigratedProjectIsRepairedOrLeft marks the open project dirty, as a
// migration cut off leaves it, and asks again after each cache time.
func halfMigratedProjectIsRepairedOrLeft(t *testing.T, mgr *Manager, root *sql.DB) {
	ctx := context.Background()
	now := time.Now()
	mgr.SetClock(func() time.Time { return now })
	runs := 0
	mgr.SetMySQLMigrator(func(ctx context.Context, config *mysql.Config) error {
		runs++
		return migrate.RunMySQL(ctx, config)
	})
	exec := rootExec(t, root)
	later := func() store.Store {
		t.Helper()
		now = now.Add(2 * time.Hour)
		db, err := mgr.GetStore(ctx, "org", "mysql-project")
		if err != nil {
			t.Fatal(err)
		}
		return db
	}

	exec("UPDATE auth.schema_migrations SET dirty = TRUE")
	wantTables(t, later(), migrate.LatestMySQL(), false)

	// File 5 cannot be completed without this table: it stays for a person.
	exec("UPDATE auth.schema_migrations SET version = 5, dirty = TRUE")
	exec("RENAME TABLE auth.auth_codes TO auth.auth_codes_away")
	exec("ALTER TABLE auth.refresh_tokens DROP COLUMN last_auth_at")
	runs = 0
	left := later()
	wantTables(t, left, 5, true)
	again, err := mgr.GetStore(ctx, "org", "mysql-project")
	if err != nil || again != left || runs != 1 {
		t.Fatalf("within the cache time: %d attempts, err %v", runs, err)
	}
	if _, err := left.AccountByEmail(ctx, "first@mysql.test"); err != nil {
		t.Fatalf("the project is no longer served: %v", err)
	}
}

func rootExec(t *testing.T, root *sql.DB) func(string) {
	return func(statement string) {
		t.Helper()
		if _, err := root.ExecContext(context.Background(), statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

func wantTables(t *testing.T, db store.Store, version uint, dirty bool) {
	t.Helper()
	got, gotDirty, err := db.SchemaVersion(context.Background())
	if err != nil || got != version || gotDirty != dirty {
		t.Fatalf("version %d dirty=%v err=%v, want %d dirty=%v", got, gotDirty, err, version, dirty)
	}
}
