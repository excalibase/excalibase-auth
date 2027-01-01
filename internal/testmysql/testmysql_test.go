package testmysql

import (
	"context"
	"testing"
)

const password = "auth-admin-pw"

func count(t *testing.T, s *Server, query string) int {
	t.Helper()
	var n int
	if err := s.Root(t).QueryRow(query).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// A test leaves a database, a login, an open session and server settings
// behind, as one that stops halfway does. The next test must see none of it.
func TestStart_TheNextTestGetsTheSameServerEmpty(t *testing.T) {
	var first string
	t.Run("leaves everything behind", func(t *testing.T) {
		s := Start(t)
		first = s.id
		s.ProvisionAuth(t, password)
		root := s.Root(t)
		for _, statement := range []string{
			"CREATE TABLE auth.left_behind (id int)", "SET GLOBAL read_only = ON", "SET GLOBAL offline_mode = ON",
		} {
			if _, err := root.ExecContext(context.Background(), statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
		// Not closed and holding a lock, so dropping the database has to end it.
		tx, err := root.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("SELECT * FROM auth.left_behind"); err != nil {
			t.Fatal(err)
		}
	})
	s := Start(t)
	if s.id != first {
		t.Fatalf("a second server was started (%s after %s)", s.id, first)
	}
	for query, want := range map[string]int{
		"SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'auth'":  0,
		"SELECT COUNT(*) FROM mysql.user WHERE user = 'auth_admin'":                    0,
		"SELECT @@GLOBAL.read_only + @@GLOBAL.super_read_only + @@GLOBAL.offline_mode": 0,
	} {
		if got := count(t, s, query); got != want {
			t.Errorf("%s = %d, want %d", query, got, want)
		}
	}
}

func TestStart_TwoAtOnceAreTwoServers(t *testing.T) {
	first, second := Start(t), Start(t)
	if first.id == second.id {
		t.Fatal("one server was handed out twice")
	}
}

func TestStart_AServerThatWasFrozenIsNotHandedOutAgain(t *testing.T) {
	var frozen string
	t.Run("freezes it", func(t *testing.T) {
		s := Start(t)
		frozen = s.id
		s.Freeze(t)
	})
	if s := Start(t); s.id == frozen {
		t.Fatal("the frozen server was handed out again")
	}
}
