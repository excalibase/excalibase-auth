package ratelimit_test

import (
	"context"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
)

func reserve(t *testing.T, budget ratelimit.Budget) ratelimit.Admission {
	t.Helper()
	admission, err := budget.Reserve(context.Background(), "identity")
	if err != nil {
		t.Fatal(err)
	}
	return admission
}

func TestIntegration_PlacesAndFailuresShareOneLimit(t *testing.T) {
	setup(t)
	a := replicaStore(t).Budget("auth.login_failures", 2, time.Minute)
	b := replicaStore(t).Budget("auth.login_failures", 2, time.Minute)
	first, second := reserve(t, a), reserve(t, b)
	if third := reserve(t, a); third.Check != nil || !third.Busy {
		t.Fatalf("third while two run: %+v", third)
	}
	if err := first.Check.Wrong(context.Background()); err != nil {
		t.Fatal(err)
	}
	if next := reserve(t, b); next.Check != nil || !next.Busy {
		t.Fatalf("one failed and one running: %+v", next)
	}
	if err := second.Check.Unknown(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := reserve(t, b)
	if last.Check == nil {
		t.Fatalf("the place given back: %+v", last)
	}
	if err := last.Check.Wrong(context.Background()); err != nil {
		t.Fatal(err)
	}
	if locked := reserve(t, a); locked.Check != nil || locked.Busy || locked.RetryAfter <= 0 {
		t.Fatalf("after two failures: %+v", locked)
	}
}

// A place nothing gives back, as when a copy stops, comes free by itself.
func TestIntegration_APlaceLeftBehindExpires(t *testing.T) {
	setup(t)
	budget := replicaStore(t).Budget("auth.login_failures", 1, time.Hour)
	if reserve(t, budget).Check == nil {
		t.Fatal("first refused")
	}
	var lease float64
	if err := db.admin.QueryRow(context.Background(),
		"SELECT EXTRACT(EPOCH FROM expires_at - now())::float8 FROM shared_rate_limits").Scan(&lease); err != nil {
		t.Fatal(err)
	}
	if lease <= 0 || lease > 30 {
		t.Fatalf("lease %v s, want at most 30", lease)
	}
	if _, err := db.admin.Exec(context.Background(), "UPDATE shared_rate_limits SET expires_at = now()"); err != nil {
		t.Fatal(err)
	}
	if reserve(t, budget).Check == nil {
		t.Fatal("the expired place was not reused")
	}
}
