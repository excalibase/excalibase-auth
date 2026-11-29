package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/cors"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/testutil/natsfake"
	"github.com/excalibase/auth/internal/token"
)

// The cached copies are the fallback; the announcement is what refuses a
// suspended project within seconds.
func TestProjectCacheTTLIsAtMostAMinute(t *testing.T) {
	if projectCacheTTL > time.Minute {
		t.Fatalf("projectCacheTTL = %v: a lost announcement would keep a suspended project serving this long", projectCacheTTL)
	}
}

func TestConfigReadsTheBusAddress(t *testing.T) {
	t.Setenv("NATS_URL", "nats://nats:4222")
	if got := config.Load().NatsURL; got != "nats://nats:4222" {
		t.Fatalf("NatsURL = %q", got)
	}
}

// End to end inside auth: a project served from cache is refused on the very
// next request after the suspension event, not an hour later.
func TestASuspensionEventRefusesTheNextRequestAtOnce(t *testing.T) {
	var suspended atomic.Bool
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if suspended.Load() {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"projectId":"proj-1","projectName":"Blog","corsAllowedOrigins":["https://shop.example.com"]}`))
	}))
	t.Cleanup(provisioning.Close)
	tokens := token.Literal("pat")
	pools := pool.NewManager(provisioning.URL, tokens, projectCacheTTL)
	origins := cors.NewProvisioningProvider(provisioning.URL, tokens, time.Hour)
	bus := natsfake.Start(t)
	subscriber, err := startPolicyChanges(bus.URL(), pools, origins)
	if err != nil {
		t.Fatalf("startPolicyChanges: %v", err)
	}
	t.Cleanup(subscriber.Close)
	bus.WaitSubscribed("policies.proj-1.changed")

	ctx := context.Background()
	if _, err := pools.GetProjectInfo(ctx, "proj-1"); err != nil {
		t.Fatalf("info before the suspension: %v", err)
	}
	if _, err := origins.Resolve(ctx, "proj-1"); err != nil {
		t.Fatalf("origins before the suspension: %v", err)
	}
	suspended.Store(true)
	if _, err := pools.GetProjectInfo(ctx, "proj-1"); err != nil {
		t.Fatalf("precondition: the cached info answers until the event: %v", err)
	}

	bus.Publish("policies.proj-1.changed", []byte(`{"projectId":"proj-1","kind":"suspension","op":"update"}`))

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, infoErr := pools.GetProjectInfo(ctx, "proj-1")
		_, originsErr := origins.Resolve(ctx, "proj-1")
		if infoErr != nil && originsErr != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the suspended project was still served from cache seconds after the event")
}
