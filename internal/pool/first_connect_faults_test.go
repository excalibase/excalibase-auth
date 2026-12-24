package pool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/excalibase/auth/internal/store"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAPanicDuringAFirstConnectFailsThatRequestOnly(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	const private = "value-that-must-not-be-logged"
	var runs atomic.Int64
	mgr := scriptedManager(t, unreachableRecord(t), func(context.Context, *pgxpool.Pool) error {
		if runs.Add(1) == 1 {
			panic(private)
		}
		return nil
	})

	if _, err := mgr.GetStore(context.Background(), "org", "proj"); err == nil || mgr.Serves("proj") {
		t.Fatalf("the request that met the panic: %v, store kept: %v", err, mgr.Serves("proj"))
	}
	if _, err := mgr.GetStore(context.Background(), "org", "proj"); err != nil {
		t.Fatalf("the next request: %v", err)
	}
	if got := logged.String(); !strings.Contains(got, "panic") || strings.Contains(got, private) {
		t.Fatalf("log: %s", got)
	}
}

// The migration library keeps the cause in a field of its own error, and the
// database may answer again by the time it is pinged.
func TestAnOutageInsideAMigrationErrorIsSeen(t *testing.T) {
	shutdown := &pgconn.PgError{Code: "57P01"}
	refused := &pgconn.PgError{Code: "42501"}
	for name, c := range map[string]struct {
		failure error
		outage  bool
	}{
		"by value":           {database.Error{OrigErr: shutdown, Err: "migration failed"}, true},
		"by pointer":         {&database.Error{OrigErr: errUnreachable}, true},
		"wrapped and joined": {errors.Join(fmt.Errorf("migrate up: %w", database.Error{OrigErr: shutdown}), errors.New("unlock")), true},
		"a refused query":    {database.Error{OrigErr: refused}, false},
		"no cause kept":      {&database.Error{Err: "try lock failed"}, false},
		"read-only database": {database.Error{OrigErr: &pgconn.PgError{Code: "25006"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			mgr := scriptedManager(t, unreachableRecord(t), func(context.Context, *pgxpool.Pool) error { return c.failure })
			mgr.reachable = func(context.Context, *pgxpool.Pool) bool { return true }
			_, err := mgr.GetStore(context.Background(), "org", "proj")
			if store.IsOutage(err) != c.outage || mgr.Serves("proj") == c.outage {
				t.Fatalf("GetStore: %v, store kept: %v", err, mgr.Serves("proj"))
			}
		})
	}
}
