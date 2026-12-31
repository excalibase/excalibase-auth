package cors

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestCORSRemembersAnUnknownProjectBriefly(t *testing.T) {
	stub := &provisioningStub{status: http.StatusNotFound, body: `{"error":"x"}`}
	srv := stub.serve(t)
	c := &clock{now: time.Unix(1000, 0)}
	p := newProvider(srv.URL, c)
	ctx := context.Background()

	if _, err := p.Resolve(ctx, "proj-gone"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first read: err = %v, want ErrUnavailable", err)
	}
	for i := 0; i < 4; i++ {
		got, err := p.Resolve(ctx, "proj-gone")
		if err != nil || len(got) != 0 {
			t.Fatalf("read %d inside 2 seconds: %v, %v; want an empty list", i, got, err)
		}
	}
	if n := stub.calls.Load(); n != 1 {
		t.Fatalf("5 reads inside 2 seconds asked provisioning %d times, want 1", n)
	}

	c.now = c.now.Add(2 * time.Second)
	stub.status, stub.body = http.StatusOK, `{"corsAllowedOrigins":["https://a.example.com"]}`
	got, err := p.Resolve(ctx, "proj-gone")
	if err != nil || len(got) != 1 {
		t.Fatalf("after the 2 seconds: %v, %v; want the project's list", got, err)
	}
	if n := stub.calls.Load(); n != 2 {
		t.Fatalf("asks after the 2 seconds = %d, want 2", n)
	}
}

func TestCORSForgetsAnUnknownProjectOnEviction(t *testing.T) {
	stub := &provisioningStub{status: http.StatusNotFound, body: `{"error":"x"}`}
	srv := stub.serve(t)
	p := newProvider(srv.URL, &clock{now: time.Unix(1000, 0)})
	ctx := context.Background()
	_, _ = p.Resolve(ctx, "proj-new")
	_, _ = p.Resolve(ctx, "proj-other")

	p.Evict("proj-new")
	_, _ = p.Resolve(ctx, "proj-new")
	_, _ = p.Resolve(ctx, "proj-other")
	if n := stub.calls.Load(); n != 3 {
		t.Fatalf("after Evict of one project: %d asks in all, want 3", n)
	}

	p.EvictAll()
	_, _ = p.Resolve(ctx, "proj-other")
	if n := stub.calls.Load(); n != 4 {
		t.Fatalf("after EvictAll: %d asks in all, want 4", n)
	}
}

func TestCORSDoesNotRememberAnOutage(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusForbidden} {
		stub := &provisioningStub{status: status, body: `{"error":"x"}`}
		srv := stub.serve(t)
		p := newProvider(srv.URL, &clock{now: time.Unix(1000, 0)})
		for i := 0; i < 3; i++ {
			if _, err := p.Resolve(context.Background(), "proj-1"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("status %d: err = %v, want ErrUnavailable", status, err)
			}
		}
		if n := stub.calls.Load(); n != 3 {
			t.Errorf("status %d: asked %d times, want 3", status, n)
		}
	}
}

func TestCORSUnknownProjectListStaysBounded(t *testing.T) {
	stub := &provisioningStub{status: http.StatusNotFound, body: `{"error":"x"}`}
	srv := stub.serve(t)
	c := &clock{now: time.Unix(1000, 0)}
	p := newProvider(srv.URL, c)

	for i := 0; i < maxMisses+500; i++ {
		p.rememberMiss("proj-"+strconv.Itoa(i), c.now, 0)
	}
	if n := len(p.missed); n != maxMisses {
		t.Fatalf("held %d unknown projects, want %d", n, maxMisses)
	}
	c.now = c.now.Add(missMemory)
	p.rememberMiss("proj-late", c.now, 0)
	if n := len(p.missed); n != 1 {
		t.Fatalf("after the 2 seconds the expired ones go first: held %d, want 1", n)
	}
}
