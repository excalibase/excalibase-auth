package ratelimit

import (
	"context"
	"testing"
	"time"
)

// bareStore is a shared store that admits checks and keeps no count.
type bareStore struct{ Budget }

type bareCheck struct{}

func (bareCheck) Wrong(context.Context) error   { return ErrStoreBusy }
func (bareCheck) Right(context.Context) error   { return ErrStoreBusy }
func (bareCheck) Unknown(context.Context) error { return ErrStoreBusy }

func (bareStore) Reserve(context.Context, string) (Admission, error) {
	return Admission{Check: bareCheck{}}, nil
}

func TestFallbackHoldsToItsOwnCountForOneWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := WithClock(func() time.Time { return now })
	shared := func(scope string, limit int, window time.Duration) Budget {
		return bareStore{MemoryFactory()(scope, limit, window)}
	}
	budget := NewFallback(shared, MemoryFactory(clock), FallbackHooks{}).Budget("auth.login_failures", 2, time.Hour)
	ctx := context.Background()
	for range 2 {
		if err := place(t, budget).Check.Wrong(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got := place(t, budget)
	if got.Check != nil || got.Busy || got.RetryAfter <= 0 || got.RetryAfter > time.Hour {
		t.Fatalf("after the limit: %+v", got)
	}
	now = now.Add(got.RetryAfter + time.Second)
	right := place(t, budget)
	if right.Check == nil {
		t.Fatalf("still refused after its Retry-After: %+v", right)
	}
	if err := right.Check.Right(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := place(t, budget).Check.Wrong(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
