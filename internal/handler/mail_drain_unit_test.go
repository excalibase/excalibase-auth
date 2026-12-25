package handler

import (
	"context"
	"testing"
	"time"
)

func TestDrainMail_WaitsForMailBeingSent(t *testing.T) {
	h := NewAuthHandler(nil, nil, 1)
	release, sent := make(chan struct{}), false
	h.dispatchMail(func() {
		<-release
		sent = true
	})
	time.AfterFunc(20*time.Millisecond, func() { close(release) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if left := h.DrainMail(ctx); left != 0 || !sent {
		t.Fatalf("left = %d, sent = %v", left, sent)
	}
}

func TestDrainMail_StopsAtItsDeadlineAndCountsTheRest(t *testing.T) {
	h := NewAuthHandler(nil, nil, 1)
	release := make(chan struct{})
	defer close(release)
	for range 2 {
		h.dispatchMail(func() { <-release })
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if left := h.DrainMail(ctx); left != 2 {
		t.Fatalf("left = %d, want 2", left)
	}
}
