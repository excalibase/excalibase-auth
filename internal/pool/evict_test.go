package pool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/token"
	"github.com/jackc/pgx/v5/pgxpool"
)

// controlPlane stands in for provisioning: it answers /info and the vault read,
// or 404 once the project's owner is suspended.
type controlPlane struct {
	suspended atomic.Bool
	infoHits  atomic.Int32
	vaultHits atomic.Int32
	// onVault runs inside the first vault read, before it answers.
	onVault func()
	onInfo  func()
}

func (c *controlPlane) serve(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isVault := strings.Contains(r.URL.Path, "/vault/")
		// Judged on arrival: a suspension that lands while the answer is on its way does not change it.
		wasSuspended := c.suspended.Load()
		if isVault && c.vaultHits.Add(1) == 1 && c.onVault != nil {
			c.onVault()
		}
		if !isVault && c.infoHits.Add(1) == 1 && c.onInfo != nil {
			c.onInfo()
		}
		if wasSuspended {
			http.NotFound(w, r)
			return
		}
		if isVault {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"host": "10.0.0.5", "port": "5432", "database": "app", "username": "auth_admin", "password": "secret",
			})
			return
		}
		_, _ = w.Write([]byte(`{"projectId":"p1","projectName":"Blog"}`))
	}))
	t.Cleanup(server.Close)
	return server
}

// lazyPools opens real pgx pools that never dial, so a close is observable.
func lazyPools(mgr *Manager) {
	mgr.SetSSLMode("disable")
	mgr.poolCreator = func(ctx context.Context, config *pgxpool.Config) (*pgxpool.Pool, error) {
		config.MinConns = 0
		return pgxpool.NewWithConfig(ctx, config)
	}
}

func newEvictManager(t *testing.T, plane *controlPlane) *Manager {
	t.Helper()
	mgr := NewManager(plane.serve(t).URL, token.Literal("pat"), time.Hour)
	lazyPools(mgr)
	return mgr
}

func TestEvict_ASuspendedProjectIsRefusedOnTheNextRequestNotAtTheTTL(t *testing.T) {
	plane := &controlPlane{}
	mgr := newEvictManager(t, plane)
	ctx := context.Background()
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
		t.Fatalf("info before the suspension: %v", err)
	}
	if _, err := mgr.GetStore(ctx, "org", "p1"); err != nil {
		t.Fatalf("store before the suspension: %v", err)
	}

	plane.suspended.Store(true)
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
		t.Fatalf("precondition: inside the TTL the cached info answers: %v", err)
	}

	mgr.Evict("p1")

	if _, err := mgr.GetProjectInfo(ctx, "p1"); err == nil {
		t.Fatal("info of a suspended project was served from a cache that should have been dropped")
	}
	if _, err := mgr.GetStore(ctx, "org", "p1"); err == nil {
		t.Fatal("a store of a suspended project was served from a cache that should have been dropped")
	}
	if mgr.Serves("p1") {
		t.Fatal("the manager still reports serving the project")
	}
}

func TestEvict_ClosesTheProjectsPoolAndLeavesOthersAlone(t *testing.T) {
	plane := &controlPlane{}
	mgr := newEvictManager(t, plane)
	ctx := context.Background()
	evicted, err := getPool(mgr, ctx, "org", "p1")
	if err != nil {
		t.Fatalf("p1: %v", err)
	}
	kept, err := getPool(mgr, ctx, "org", "p2")
	if err != nil {
		t.Fatalf("p2: %v", err)
	}

	mgr.Evict("p1")

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := evicted.Acquire(ctx); err != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := evicted.Acquire(ctx); err == nil {
		t.Fatal("the evicted project's pool is still open")
	}
	if !mgr.Serves("p2") || kept.Stat().TotalConns() < 0 {
		t.Fatal("evicting one project dropped another")
	}
}

func TestEvictAll_DropsEveryProject(t *testing.T) {
	plane := &controlPlane{}
	mgr := newEvictManager(t, plane)
	ctx := context.Background()
	for _, id := range []string{"p1", "p2"} {
		if _, err := mgr.GetStore(ctx, "org", id); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if _, err := mgr.GetProjectInfo(ctx, id); err != nil {
			t.Fatalf("%s info: %v", id, err)
		}
	}
	mgr.EvictAll()
	for _, id := range []string{"p1", "p2"} {
		if mgr.Serves(id) {
			t.Fatalf("%s still served after EvictAll", id)
		}
	}
	before := plane.infoHits.Load()
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil || plane.infoHits.Load() != before+1 {
		t.Fatalf("info was not read again after EvictAll: %v", err)
	}
}

// A request that read the control plane just before the suspension finishes
// just after the eviction: what it fetched must not be put back in the cache.
func TestEvict_DuringAnInfoFetchKeepsTheStaleAnswerOutOfTheCache(t *testing.T) {
	plane := &controlPlane{}
	var mgr *Manager
	plane.onInfo = func() {
		mgr.Evict("p1")
		plane.suspended.Store(true)
	}
	mgr = newEvictManager(t, plane)

	if _, err := mgr.GetProjectInfo(context.Background(), "p1"); err != nil {
		t.Fatalf("the request that raced the suspension still gets its answer: %v", err)
	}
	if _, err := mgr.GetProjectInfo(context.Background(), "p1"); err == nil {
		t.Fatal("info fetched across an eviction was cached")
	}
}

func TestEvict_DuringACredentialFetchKeepsTheStaleStoreOutOfTheCache(t *testing.T) {
	plane := &controlPlane{}
	var mgr *Manager
	plane.onVault = func() {
		mgr.Evict("p1")
		plane.suspended.Store(true)
	}
	mgr = newEvictManager(t, plane)

	if _, err := mgr.GetStore(context.Background(), "org", "p1"); err == nil {
		t.Fatal("a store built from credentials read before the eviction was handed out for a suspended project")
	}
	if mgr.Serves("p1") {
		t.Fatal("a store built across an eviction was cached")
	}
}
