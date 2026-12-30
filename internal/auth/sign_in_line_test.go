package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// An office signs in at the same moment on a fifth of a processor: a check takes
// 94 ms there, one at a time.
func TestHasherLetsAnOfficeInOneAfterAnother(t *testing.T) {
	h := NewHasher(1, DefaultHashWait)
	h.derive = func(_, _ []byte, _, _ uint32, _ uint8, keyLen uint32) []byte {
		time.Sleep(94 * time.Millisecond)
		return make([]byte, keyLen)
	}
	ctx := WithAddress(context.Background(), "203.0.113.9")
	var in atomic.Int64
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.Hash(ctx, "pw"); err == nil {
				in.Add(1)
			}
		}()
	}
	wg.Wait()
	if in.Load() != 50 {
		t.Fatalf("%d of 50 got a turn", in.Load())
	}
}

// Hashing queues as the address the request came from, and a server that is
// stopping answers those waiting.
func TestHasherQueuesByAddressAndStopsWaiting(t *testing.T) {
	h := NewHasher(1, time.Minute)
	release, err := h.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() { _, err := h.Hash(WithAddress(context.Background(), "203.0.113.9"), "pw"); done <- err }()
	for deadline := time.Now().Add(2 * time.Second); h.line.Waiting() != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never waited")
		}
	}
	h.line.mu.Lock()
	queued := len(h.line.queues["203.0.113.9"])
	h.line.mu.Unlock()
	if queued != 1 {
		t.Fatalf("not queued as its address")
	}
	h.StopWaiting()
	select {
	case err := <-done:
		if err != ErrHashBusy {
			t.Fatalf("got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("still waiting")
	}
}

// Over a real connection: who closes the page leaves the line, no hash is run.
func TestWhoClosesTheConnectionLeavesTheLine(t *testing.T) {
	h := NewHasher(1, time.Minute)
	release, err := h.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = h.Hash(r.Context(), "pw")
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, strings.NewReader(`{"password":"pw"}`))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if res, err := server.Client().Do(req); err == nil {
			res.Body.Close()
		}
	}()
	waits := func(n int) {
		for deadline := time.Now().Add(3 * time.Second); h.line.Waiting() != n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d waiting, want %d", h.line.Waiting(), n)
			}
		}
	}
	waits(1)
	cancel()
	<-done
	waits(0)
}
