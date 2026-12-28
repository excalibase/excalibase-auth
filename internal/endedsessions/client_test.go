package endedsessions

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/token"
	"github.com/google/uuid"
)

type post struct {
	ProjectID  string    `json:"projectId"`
	SessionIDs []string  `json:"sessionIds"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// platform answers every post with status and keeps what it was sent.
func platform(t *testing.T, status int, got *[]post) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/ended-sessions" ||
			r.Header.Get("Authorization") != "Bearer pat" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("sent %s %s %v", r.Method, r.URL.Path, r.Header)
		}
		var sent post
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		*got = append(*got, sent)
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return New(server.URL+"/api", token.Literal("pat"), 15*time.Minute)
}

func ids(n int) []uuid.UUID {
	out := make([]uuid.UUID, n)
	for i := range out {
		out[i] = uuid.New()
	}
	return out
}

func TestSendsTheContract(t *testing.T) {
	var got []post
	client := platform(t, http.StatusNoContent, &got)
	sessions := ids(2)
	before := time.Now()
	if err := client.List(context.Background(), "proj-a", sessions); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ProjectID != "proj-a" || len(got[0].SessionIDs) != 2 || got[0].SessionIDs[0] != sessions[0].String() {
		t.Fatalf("sent %+v", got)
	}
	if kept := got[0].ExpiresAt.Sub(before); kept < 19*time.Minute || kept > 21*time.Minute {
		t.Errorf("expires in %s, want the lifetime and five minutes", kept)
	}
	if client.Lifetime() != 20*time.Minute {
		t.Errorf("lifetime = %s", client.Lifetime())
	}
}

func TestManySessionsAreBatched(t *testing.T) {
	var got []post
	client := platform(t, http.StatusNoContent, &got)
	if err := client.List(context.Background(), "p", ids(2*batchSize+1)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || len(got[0].SessionIDs) != batchSize || len(got[2].SessionIDs) != 1 {
		t.Fatalf("%d posts", len(got))
	}
}

func TestNoSessionsSendsNothing(t *testing.T) {
	var got []post
	if err := platform(t, http.StatusNoContent, &got).List(context.Background(), "p", nil); err != nil || len(got) != 0 {
		t.Fatalf("%v, %d posts", err, len(got))
	}
}

// A release of the platform with no such route is carried on with.
func TestOldPlatformIsNoFailure(t *testing.T) {
	var got []post
	if err := platform(t, http.StatusNotFound, &got).List(context.Background(), "p", ids(1)); err != nil || len(got) != 1 {
		t.Fatalf("%v, %d posts", err, len(got))
	}
}

func TestAnyOtherAnswerIsAFailure(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusFound, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusInternalServerError, http.StatusServiceUnavailable} {
		var got []post
		if err := platform(t, status, &got).List(context.Background(), "p", ids(batchSize+1)); err == nil || len(got) != 1 {
			t.Errorf("status %d: err=%v after %d posts", status, err, len(got))
		}
	}
}

func TestASilentPlatformIsGivenUpOn(t *testing.T) {
	release := make(chan struct{})
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		asked.Add(1)
		<-release
	}))
	defer server.Close()
	defer close(release)
	client := New(server.URL, token.Literal("pat"), time.Minute)
	started := time.Now()
	err := client.List(context.Background(), "p", ids(1))
	if err == nil || asked.Load() != 1 {
		t.Fatalf("err=%v asked=%d", err, asked.Load())
	}
	if waited := time.Since(started); waited < time.Second || waited > 2*requestTimeout {
		t.Errorf("waited %s", waited)
	}
}

type noToken struct{}

func (noToken) Get() (string, error) { return "", errors.New("no token file") }

func TestUnreachableAndNoTokenAreFailures(t *testing.T) {
	for name, client := range map[string]*Client{
		"nobody listens": New("http://127.0.0.1:1", token.Literal("pat"), time.Minute),
		"bad address":    New("http://bad host", token.Literal("pat"), time.Minute),
		"no token":       New("http://127.0.0.1:1", noToken{}, time.Minute),
	} {
		if err := client.List(context.Background(), "p", ids(1)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// The platform keeps an entry a day at most; a longer lifetime is cut to fit.
func TestAHugeLifetimeIsCapped(t *testing.T) {
	var got []post
	client := platform(t, http.StatusNoContent, &got)
	client.lifetime = 90 * 24 * time.Hour
	if err := client.List(context.Background(), "p", ids(1)); err != nil {
		t.Fatal(err)
	}
	if kept := time.Until(got[0].ExpiresAt); kept > maxKept {
		t.Errorf("expires in %s", kept)
	}
}
