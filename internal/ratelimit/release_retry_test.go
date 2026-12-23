package ratelimit_test

import (
	"context"
	"testing"
	"time"
)

// A release the store is too slow for is tried once more by itself.
func TestIntegration_ALateReleaseIsTriedAgain(t *testing.T) {
	setup(t)
	ctx := context.Background()
	admission := reserve(t, replicaStore(t).Budget("auth.login_failures", 1, time.Hour))
	hold, err := db.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(ctx) }()
	if _, err := hold.Exec(ctx, "SELECT 1 FROM shared_rate_limits FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	if err := admission.Check.Unknown(ctx); err == nil {
		t.Fatal("the release did not time out")
	}
	// Long enough for the server to have dropped the abandoned statement.
	time.Sleep(500 * time.Millisecond)
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	left := 1
	for deadline := time.Now().Add(3 * time.Second); left != 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err := db.admin.QueryRow(ctx, "SELECT count(*) FROM shared_rate_limits").Scan(&left); err != nil {
			t.Fatal(err)
		}
	}
	if left != 0 {
		t.Fatal("the place is still held")
	}
}
