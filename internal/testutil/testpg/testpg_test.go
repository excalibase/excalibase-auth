package testpg

import (
	"context"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
)

func connect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func exists(t *testing.T, on *pgx.Conn, name string) bool {
	t.Helper()
	var found bool
	if err := on.QueryRow(context.Background(), "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", name).Scan(&found); err != nil {
		t.Fatal(err)
	}
	return found
}

func TestNew_EachTestHasItsOwnDatabaseOnOneServer(t *testing.T) {
	first, second := New(t), New(t)
	if first.Port != second.Port || first.Name == second.Name {
		t.Fatalf("want two databases on one server, got %+v and %+v", first, second)
	}
	if _, err := connect(t, first.DSN()).Exec(context.Background(), "CREATE TABLE only_here (id int)"); err != nil {
		t.Fatal(err)
	}
	var found bool
	if err := connect(t, second.DSN()).QueryRow(context.Background(), "SELECT to_regclass('only_here') IS NOT NULL").Scan(&found); err != nil {
		t.Fatal(err)
	}
	if found {
		t.Fatal("a table of one test is seen by another")
	}
}

// A test that fails or stops halfway may leave a connection in a transaction.
func TestNew_TheDatabaseIsDroppedEvenWithAConnectionLeftOpen(t *testing.T) {
	watcher := New(t)
	var left DB
	t.Run("leaves a transaction open", func(t *testing.T) {
		left = New(t)
		conn, err := pgx.Connect(context.Background(), left.DSN())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(context.Background(), "BEGIN; CREATE TABLE half (id int)"); err != nil {
			t.Fatal(err)
		}
	})
	if exists(t, connect(t, watcher.DSN()), left.Name) {
		t.Fatalf("database %s is still there after its test", left.Name)
	}
}

func TestNew_AskedForAtTheSameTime(t *testing.T) {
	names := make(chan string, 8)
	var all sync.WaitGroup
	for range cap(names) {
		all.Add(1)
		go func() {
			defer all.Done()
			names <- New(t).Name
		}()
	}
	all.Wait()
	close(names)
	seen := map[string]bool{}
	for name := range names {
		if seen[name] {
			t.Fatalf("database %s was given out twice", name)
		}
		seen[name] = true
	}
}

func TestDedicated_StoppingItLeavesTheSharedServerUp(t *testing.T) {
	shared := New(t)
	own, stop := Dedicated(t)
	if own.Port == shared.Port {
		t.Fatal("a server that will be stopped must not be the shared one")
	}
	stop()
	if _, err := pgx.Connect(context.Background(), own.DSN()); err == nil {
		t.Fatal("the stopped server still answers")
	}
	connect(t, shared.DSN())
}
