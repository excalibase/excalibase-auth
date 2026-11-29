package pool

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/token"
)

// provisioningThatCanFail answers /info and the vault read, or the status set.
type provisioningThatCanFail struct {
	status atomic.Int32 // 0 answers normally
	closed atomic.Bool  // true drops the connection
	// onRequest runs as each request arrives, before it is answered.
	onRequest func()
}

func (p *provisioningThatCanFail) serve(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.onRequest != nil {
			p.onRequest()
		}
		if p.closed.Load() {
			if hijacker, ok := w.(http.Hijacker); ok {
				if conn, _, err := hijacker.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		if code := int(p.status.Load()); code != 0 {
			http.Error(w, "x", code)
			return
		}
		if strings.Contains(r.URL.Path, "/vault/") {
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

// clock is a movable time.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func staleManager(t *testing.T, plane *provisioningThatCanFail) (*Manager, *clock) {
	t.Helper()
	mgr := NewManager(plane.serve(t).URL, token.Literal("pat"), time.Minute)
	lazyPools(mgr)
	at := &clock{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	mgr.SetClock(at.Now)
	return mgr, at
}

func TestAProvisioningRestartDoesNotBreakAProjectsInfoForTenMinutes(t *testing.T) {
	plane := &provisioningThatCanFail{}
	mgr, at := staleManager(t, plane)
	ctx := context.Background()
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
		t.Fatalf("info: %v", err)
	}
	plane.status.Store(http.StatusServiceUnavailable)

	at.advance(2 * time.Minute)
	info, err := mgr.GetProjectInfo(ctx, "p1")
	if err != nil || info.ProjectName != "Blog" {
		t.Fatalf("a 503 within ten minutes of the last good read must serve it: %+v, %v", info, err)
	}
	at.advance(9 * time.Minute)
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err == nil {
		t.Fatal("a copy eleven minutes old must not be served when provisioning is down")
	}
}

func TestATransportErrorAlsoServesTheLastGoodInfo(t *testing.T) {
	plane := &provisioningThatCanFail{}
	mgr, at := staleManager(t, plane)
	ctx := context.Background()
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
		t.Fatalf("info: %v", err)
	}
	plane.closed.Store(true)
	at.advance(2 * time.Minute)
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
		t.Fatalf("a dropped connection within ten minutes must serve the last good info: %v", err)
	}
}

func TestANotFoundAnswerIsNeverServedStale(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusUnauthorized, http.StatusConflict} {
		plane := &provisioningThatCanFail{}
		mgr, at := staleManager(t, plane)
		ctx := context.Background()
		if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
			t.Fatalf("info: %v", err)
		}
		plane.status.Store(int32(code))
		at.advance(2 * time.Minute)
		if _, err := mgr.GetProjectInfo(ctx, "p1"); err == nil {
			t.Fatalf("a %d is an answer about the project, not an outage: it must refuse", code)
		}
	}
}

func TestAnEvictedProjectIsNotServedStaleDuringAnOutage(t *testing.T) {
	plane := &provisioningThatCanFail{}
	mgr, at := staleManager(t, plane)
	ctx := context.Background()
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
		t.Fatalf("info: %v", err)
	}
	if _, err := mgr.GetStore(ctx, "org", "p1"); err != nil {
		t.Fatalf("store: %v", err)
	}
	plane.status.Store(http.StatusServiceUnavailable)
	mgr.Evict("p1")
	at.advance(2 * time.Minute)
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err == nil {
		t.Fatal("a suspension event evicted the project: an outage must not bring its info back")
	}
	if _, err := mgr.GetStore(ctx, "org", "p1"); err == nil {
		t.Fatal("a suspension event evicted the project: an outage must not bring its store back")
	}
}

func TestAProvisioningOutageKeepsTheOpenStoreForTenMinutesButNotAfterANotFound(t *testing.T) {
	plane := &provisioningThatCanFail{}
	mgr, at := staleManager(t, plane)
	ctx := context.Background()
	first, err := mgr.GetStore(ctx, "org", "p1")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	plane.status.Store(http.StatusBadGateway)
	at.advance(2 * time.Minute)
	kept, err := mgr.GetStore(ctx, "org", "p1")
	if err != nil || kept != first {
		t.Fatalf("a 502 within ten minutes must keep the open store: %v", err)
	}
	plane.status.Store(http.StatusNotFound)
	if _, err := mgr.GetStore(ctx, "org", "p1"); err == nil {
		t.Fatal("a 404 means the project is gone or suspended: the store must be refused")
	}
}

func TestAStoreIsNotServedStalePastTenMinutes(t *testing.T) {
	plane := &provisioningThatCanFail{}
	mgr, at := staleManager(t, plane)
	ctx := context.Background()
	if _, err := mgr.GetStore(ctx, "org", "p1"); err != nil {
		t.Fatalf("store: %v", err)
	}
	plane.status.Store(http.StatusServiceUnavailable)
	at.advance(11 * time.Minute)
	if _, err := mgr.GetStore(ctx, "org", "p1"); err == nil {
		t.Fatal("an outage longer than ten minutes must refuse")
	}
}

func captureLog(t *testing.T) *strings.Builder {
	t.Helper()
	var out strings.Builder
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &out
}

func TestTheVaultURLIsNotLoggedAtInfoOnEachRefresh(t *testing.T) {
	t.Setenv("LOG_LEVEL", "")
	out := captureLog(t)
	mgr, _ := staleManager(t, &provisioningThatCanFail{})
	if _, err := mgr.GetStore(context.Background(), "org", "p1"); err != nil {
		t.Fatalf("store: %v", err)
	}
	if strings.Contains(out.String(), "/vault/") {
		t.Fatalf("the vault URL reached the default log: %s", out.String())
	}
}

func TestTheVaultURLIsLoggedAtDebug(t *testing.T) {
	t.Setenv("LOG_LEVEL", "debug")
	out := captureLog(t)
	mgr, _ := staleManager(t, &provisioningThatCanFail{})
	if _, err := mgr.GetStore(context.Background(), "org", "p1"); err != nil {
		t.Fatalf("store: %v", err)
	}
	if !strings.Contains(out.String(), "DEBUG: fetching credentials from") {
		t.Fatalf("debug level lost the line: %s", out.String())
	}
}

func evictionDuringAnOutage(t *testing.T) (*Manager, *provisioningThatCanFail) {
	t.Helper()
	plane := &provisioningThatCanFail{}
	mgr, at := staleManager(t, plane)
	ctx := context.Background()
	if _, err := mgr.GetProjectInfo(ctx, "p1"); err != nil {
		t.Fatalf("info: %v", err)
	}
	if _, err := mgr.GetStore(ctx, "org", "p1"); err != nil {
		t.Fatalf("store: %v", err)
	}
	plane.status.Store(http.StatusServiceUnavailable)
	at.advance(2 * time.Minute)
	return mgr, plane
}

func TestAnEvictionWhileProvisioningFailsStillRefusesTheInfo(t *testing.T) {
	mgr, plane := evictionDuringAnOutage(t)
	plane.onRequest = func() { mgr.Evict("p1") }
	if _, err := mgr.GetProjectInfo(context.Background(), "p1"); err == nil {
		t.Fatal("the suspension event landed during the read: the old info must not come back")
	}
}

func TestAnEvictionWhileProvisioningFailsStillRefusesTheStore(t *testing.T) {
	mgr, plane := evictionDuringAnOutage(t)
	plane.onRequest = func() { mgr.Evict("p1") }
	if _, err := mgr.GetStore(context.Background(), "org", "p1"); err == nil {
		t.Fatal("the suspension event landed during the read: the old store must not come back")
	}
}
