package pool

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errUnreachable = &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}

// scriptedManager serves one password-login record and migrates with migrate.
func scriptedManager(t *testing.T, record credentialRecord, migrate func(context.Context, *pgxpool.Pool) error) *Manager {
	t.Helper()
	mgr := NewManager(vaultServing(t, record), token.Literal("pat"), time.Hour)
	mgr.SetSSLMode(sslModeDisable)
	mgr.SetMigrator(migrate)
	t.Cleanup(mgr.EvictAll)
	return mgr
}

// closedPort is a local port nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close()
	return port
}

func unreachableRecord(t *testing.T) credentialRecord {
	t.Helper()
	return credentialRecord{Host: "127.0.0.1", Port: closedPort(t), Database: "app", Username: "auth_admin", Password: "secret"}
}

func TestAStoreIsNotKeptWhenItsMigrationMetAnOutage(t *testing.T) {
	cases := map[string]error{
		"a network error": errUnreachable,
		// The migration library does not always keep the cause.
		"an error that lost its cause": errors.New("migrate up: failed"),
	}
	for name, failure := range cases {
		t.Run(name, func(t *testing.T) {
			var runs atomic.Int64
			mgr := scriptedManager(t, unreachableRecord(t), func(context.Context, *pgxpool.Pool) error {
				runs.Add(1)
				return failure
			})
			for range 2 {
				if _, err := mgr.GetStore(context.Background(), "org", "proj"); !store.IsOutage(err) {
					t.Fatalf("GetStore: %v, want an outage", err)
				}
			}
			if runs.Load() != 2 || mgr.Serves("proj") {
				t.Fatalf("migrated %d times, store kept: %v", runs.Load(), mgr.Serves("proj"))
			}
		})
	}
}

// Any other migration failure leaves the project served by the schema it has.
func TestAStoreIsKeptWhenItsMigrationFailedForAnotherReason(t *testing.T) {
	var runs atomic.Int64
	mgr := scriptedManager(t, unreachableRecord(t), func(context.Context, *pgxpool.Pool) error {
		runs.Add(1)
		return errors.New("permission denied for schema auth")
	})
	// The pool answers here, so nothing says the database is away.
	mgr.reachable = func(context.Context, *pgxpool.Pool) bool { return true }
	for range 2 {
		if _, err := mgr.GetStore(context.Background(), "org", "proj"); err != nil {
			t.Fatal(err)
		}
	}
	if runs.Load() != 1 {
		t.Fatalf("migrated %d times, want 1", runs.Load())
	}
}

func TestRequestsArrivingTogetherShareOneFirstConnect(t *testing.T) {
	for name, failure := range map[string]error{"it succeeds": nil, "it meets an outage": errUnreachable} {
		t.Run(name, func(t *testing.T) {
			var runs atomic.Int64
			release := make(chan struct{})
			mgr := scriptedManager(t, unreachableRecord(t), func(context.Context, *pgxpool.Pool) error {
				runs.Add(1)
				<-release
				return failure
			})
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					_, err := mgr.GetStore(context.Background(), "org", "proj")
					if (err != nil) != (failure != nil) {
						t.Errorf("GetStore: %v", err)
					}
				})
			}
			time.Sleep(300 * time.Millisecond)
			close(release)
			wg.Wait()
			if runs.Load() != 1 {
				t.Fatalf("migrated %d times, want 1", runs.Load())
			}
		})
	}
}

// A caller that hangs up must not cut off the migration others depend on.
func TestAFirstConnectOutlivesTheCallerThatStartedIt(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	seen := make(chan error, 1)
	mgr := scriptedManager(t, unreachableRecord(t), func(ctx context.Context, _ *pgxpool.Pool) error {
		close(started)
		<-release
		seen <- ctx.Err()
		return nil
	})
	ctx, hangUp := context.WithCancel(context.Background())
	gone := make(chan error, 1)
	go func() {
		_, err := mgr.GetStore(ctx, "org", "proj")
		gone <- err
	}()
	<-started
	hangUp()
	select {
	case err := <-gone:
		if err == nil {
			t.Fatal("the caller that hung up got a store")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the caller that hung up is still waiting")
	}
	close(release)
	if err := <-seen; err != nil {
		t.Fatalf("the migration's context: %v", err)
	}
}

func TestAMySQLStoreIsNotKeptWhenItsMigrationMetAnOutage(t *testing.T) {
	for name, failure := range map[string]error{"a network error": errUnreachable, "an error that lost its cause": errors.New("failed")} {
		t.Run(name, func(t *testing.T) {
			record := unreachableRecord(t)
			record.Engine, record.SSLRootCert = engineMySQL, newTestPKI(t).caPEM
			mgr := scriptedManager(t, record, nil)
			mgr.SetMySQLMigrator(func(context.Context, *mysql.Config) error { return failure })
			if _, err := mgr.GetStore(context.Background(), "org", "proj"); !store.IsOutage(err) {
				t.Fatalf("GetStore: %v, want an outage", err)
			}
			if mgr.Serves("proj") {
				t.Fatal("the store was kept")
			}
		})
	}
}
