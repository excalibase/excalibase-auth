package mysqlstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store"
)

func TestIntegration_MySQLALinkIsSpentOnlyWithItsChange(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	ctx := context.Background()
	server, db := openMigrated(t)
	root := server.Root(t)
	exec := func(sql string, args ...any) {
		if _, err := root.Exec(sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO `auth`.`users` (email, password) VALUES ('link@example.com', 'old')")
	var id int64
	if err := root.QueryRow("SELECT id FROM `auth`.`users`").Scan(&id); err != nil {
		t.Fatal(err)
	}
	const hash = "0000000000000000000000000000000000000000000000000000000000000001"
	if err := db.IssueToken(ctx, store.PasswordReset, id, hash, time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	link, err := db.LookupToken(ctx, store.PasswordReset, hash)
	if err != nil {
		t.Fatal(err)
	}

	exec("CREATE TRIGGER `auth`.`refuse` BEFORE UPDATE ON `auth`.`users` FOR EACH ROW SIGNAL SQLSTATE '45000'")
	if claimed, err := db.ResetPasswordByLink(ctx, link.RowID, id, "new"); err == nil || claimed {
		t.Fatalf("while the change fails: %v %v", claimed, err)
	}
	exec("DROP TRIGGER `auth`.`refuse`")
	if claimed, err := db.ResetPasswordByLink(ctx, link.RowID, id, "new"); err != nil || !claimed {
		t.Fatalf("afterwards: %v %v", claimed, err)
	}
}
