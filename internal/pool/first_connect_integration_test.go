package pool

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store"
)

// forward listens on port and passes connections on to target.
func forward(t *testing.T, port, target string) {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			upstream, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			go func() { _, _ = io.Copy(upstream, client); _ = upstream.Close() }()
			go func() { _, _ = io.Copy(client, upstream); _ = client.Close() }()
		}
	}()
}

// A project's first request finds its database down; once it is up the project
// is served with its schema in place.
func TestIntegration_AProjectWhoseDatabaseWasDownAtFirstIsMigratedLater(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	host, port := startPostgres(t)
	record := unreachableRecord(t)
	mgr := scriptedManager(t, record, migrate.Run)
	ctx := context.Background()

	_, firstErr := mgr.GetStore(ctx, "org", "proj")
	forward(t, record.Port, net.JoinHostPort(host, port))

	var last error
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		db, err := mgr.GetStore(ctx, "org", "proj")
		if err == nil {
			_, err = db.AccountByEmail(ctx, "nobody@example.com")
		}
		if last = err; errors.Is(err, store.ErrNotFound) {
			break
		}
	}
	if !errors.Is(last, store.ErrNotFound) {
		t.Fatalf("with the database up again: %v", last)
	}
	if !store.IsOutage(firstErr) {
		t.Fatalf("while it was down: %v, want an outage", firstErr)
	}
}
