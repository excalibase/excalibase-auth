package pool

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/token"
)

// unknownProjectPlane answers every project's info with the status set (200 by default) and counts the asks.
type unknownProjectPlane struct {
	status atomic.Int32
	asks   atomic.Int32
}

func newUnknownProjectManager(t *testing.T, plane *unknownProjectPlane) (*Manager, *clock) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plane.asks.Add(1)
		if code := int(plane.status.Load()); code != 0 {
			http.Error(w, "x", code)
			return
		}
		_, _ = w.Write([]byte(`{"projectId":"p1","projectName":"Blog","orgSlug":"org"}`))
	}))
	t.Cleanup(server.Close)
	mgr := NewManager(server.URL, token.Literal("pat"), time.Minute)
	at := &clock{now: time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)}
	mgr.SetClock(at.Now)
	return mgr, at
}

func TestAnUnknownProjectIsAskedForOnceIn2Seconds(t *testing.T) {
	plane := &unknownProjectPlane{}
	plane.status.Store(http.StatusNotFound)
	mgr, at := newUnknownProjectManager(t, plane)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		if _, err := mgr.GetProjectInfo(ctx, "proj-gone"); !errors.Is(err, ErrProjectNotFound) {
			t.Fatalf("call %d: got %v, want ErrProjectNotFound", i, err)
		}
	}
	if n := plane.asks.Load(); n != 1 {
		t.Fatalf("5 calls inside 2 seconds asked provisioning %d times, want 1", n)
	}

	at.advance(2 * time.Second)
	plane.status.Store(0)
	if _, err := mgr.GetProjectInfo(ctx, "proj-gone"); err != nil {
		t.Fatalf("a project that exists once the 2 seconds are over: %v", err)
	}
	if n := plane.asks.Load(); n != 2 {
		t.Fatalf("asks after the 2 seconds = %d, want 2", n)
	}
}

func TestAnUnknownProjectIsAskedAboutAgainWhenTheCallerNeedsAFresherAnswer(t *testing.T) {
	plane := &unknownProjectPlane{}
	plane.status.Store(http.StatusNotFound)
	mgr, _ := newUnknownProjectManager(t, plane)
	ctx := context.Background()

	_, _ = mgr.GetProjectInfo(ctx, "proj-gone")
	if _, err := mgr.GetProjectInfoWithin(ctx, "proj-gone", 0); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("got %v, want ErrProjectNotFound", err)
	}
	if n := plane.asks.Load(); n != 2 {
		t.Fatalf("a caller that takes no older answer asked %d times in all, want 2", n)
	}
}

func TestAnOutageOrAnotherRefusalIsNotRemembered(t *testing.T) {
	for _, code := range []int{http.StatusServiceUnavailable, http.StatusForbidden} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			plane := &unknownProjectPlane{}
			plane.status.Store(int32(code))
			mgr, _ := newUnknownProjectManager(t, plane)
			for i := 0; i < 3; i++ {
				_, _ = mgr.GetProjectInfo(context.Background(), "p1")
			}
			if n := plane.asks.Load(); n != 3 {
				t.Fatalf("status %d: asked %d times, want 3", code, n)
			}
		})
	}
}

func TestAnEvictionForgetsAnUnknownProject(t *testing.T) {
	plane := &unknownProjectPlane{}
	plane.status.Store(http.StatusNotFound)
	mgr, _ := newUnknownProjectManager(t, plane)
	ctx := context.Background()

	_, _ = mgr.GetProjectInfo(ctx, "proj-new")
	_, _ = mgr.GetProjectInfo(ctx, "proj-other")
	plane.status.Store(0)
	mgr.Evict("proj-new")
	if _, err := mgr.GetProjectInfo(ctx, "proj-new"); err != nil {
		t.Fatalf("after Evict the project is asked about again: %v", err)
	}
	if _, err := mgr.GetProjectInfo(ctx, "proj-other"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("evicting one project forgot another's: got %v", err)
	}

	mgr.EvictAll()
	if _, err := mgr.GetProjectInfo(ctx, "proj-other"); err != nil {
		t.Fatalf("after EvictAll every project is asked about again: %v", err)
	}
}

func TestTheUnknownProjectListStaysBounded(t *testing.T) {
	mgr, at := newUnknownProjectManager(t, &unknownProjectPlane{})

	mgr.mu.Lock()
	for i := 0; i < maxMisses+500; i++ {
		mgr.rememberMiss("proj-" + strconv.Itoa(i))
	}
	full := len(mgr.misses)
	mgr.mu.Unlock()
	if full != maxMisses {
		t.Fatalf("held %d unknown projects, want %d", full, maxMisses)
	}

	at.advance(missMemory)
	mgr.mu.Lock()
	mgr.rememberMiss("proj-late")
	left := len(mgr.misses)
	_, kept := mgr.misses["proj-late"]
	mgr.mu.Unlock()
	if !kept || left != 1 {
		t.Fatalf("after the 2 seconds the expired ones go first: kept=%v, held=%d", kept, left)
	}
}
