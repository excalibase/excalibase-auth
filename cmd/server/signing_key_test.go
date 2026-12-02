package main

import (
	"errors"
	"slices"
	"sync/atomic"

	"github.com/excalibase/auth/internal/auth"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fixedToken string

func (t fixedToken) Get() (string, error) { return string(t), nil }

// A sealed vault (manual unseal, EXC-579) is a wait, not a crash: auth stays
// unready and says why until an admin unseals it.
func TestWaitForKeySet_WaitsWhileTheVaultIsSealed(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer svc" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if calls < 3 && r.URL.Path == ringPath {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"vault is sealed"}`))
			return
		}
		if r.URL.Path == ringPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"key":"PEM"}`))
	}))
	defer server.Close()

	var logged []string
	keys, err := waitForKeySet(server.URL, fixedToken("svc"), func(time.Duration) {},
		func(format string, args ...interface{}) { logged = append(logged, format) })
	if err != nil {
		t.Fatalf("waitForKeySet: %v", err)
	}
	if keys.Current.PrivatePEM != "PEM" || calls != 4 {
		t.Fatalf("key=%q calls=%d", keys.Current.PrivatePEM, calls)
	}
	if len(logged) == 0 || !strings.Contains(logged[0], "sealed") {
		t.Fatalf("logged %v, want the sealed vault named", logged)
	}
}

func TestWaitForKeySet_OtherFailuresStillStopTheStart(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	if _, err := waitForKeySet(server.URL, fixedToken("svc"), func(time.Duration) {},
		func(string, ...interface{}) {}); err == nil {
		t.Fatal("a 403 must stop the start")
	}
}

const ringBody = `{"ring":"{\"current\":{\"kid\":\"k2\",\"private\":\"PRIV2\",\"public\":\"PUB2\"},` +
	`\"staged\":{\"kid\":\"k3\",\"private\":\"PRIV3\",\"public\":\"PUB3\"},` +
	`\"previous\":{\"kid\":\"k1\",\"private\":\"PRIV1\",\"public\":\"PUB1\"}}"}`

func vaultServing(t *testing.T, ringStatus int, ring string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == ringPath {
			w.WriteHeader(ringStatus)
			_, _ = w.Write([]byte(ring))
			return
		}
		_, _ = w.Write([]byte(`{"key":"LEGACY"}`))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestFetchKeySet_ReadsTheWholeRing(t *testing.T) {
	server := vaultServing(t, http.StatusOK, ringBody)
	keys, err := fetchKeySet(server.URL, fixedToken("svc"))
	if err != nil {
		t.Fatal(err)
	}
	if keys.Current.PrivatePEM != "PRIV2" || keys.Staged == nil || keys.Staged.PublicPEM != "PUB3" ||
		keys.Previous == nil || keys.Previous.PrivatePEM != "PRIV1" {
		t.Fatalf("keys = %+v", keys)
	}
}

func TestFetchKeySet_NoRingMeansAnInstallThatNeverRotated(t *testing.T) {
	server := vaultServing(t, http.StatusNotFound, "")
	keys, err := fetchKeySet(server.URL, fixedToken("svc"))
	if err != nil || keys.Current.PrivatePEM != "LEGACY" || keys.Staged != nil || keys.Previous != nil {
		t.Fatalf("keys=%+v err=%v", keys, err)
	}
}

func TestFetchKeySet_AnUnreadableRingNeverFallsBackToTheLegacyKey(t *testing.T) {
	for name, server := range map[string]*httptest.Server{
		"not json":       vaultServing(t, http.StatusOK, `{"ring":"{nope"}`),
		"no current key": vaultServing(t, http.StatusOK, `{"ring":"{}"}`),
		"forbidden":      vaultServing(t, http.StatusForbidden, ""),
	} {
		if _, err := fetchKeySet(server.URL, fixedToken("svc")); err == nil {
			t.Errorf("%s: must be an error, not the legacy key", name)
		}
	}
}

func TestWatchKeySet_AppliesAChangeAndKeepsTheHeldKeysWhenAFetchFails(t *testing.T) {
	var applied []string
	steps := []func() (auth.KeySet, error){
		func() (auth.KeySet, error) { return auth.KeySet{Current: auth.KeyMaterial{PrivatePEM: "A"}}, nil },
		func() (auth.KeySet, error) { return auth.KeySet{}, errors.New("vault down") },
		func() (auth.KeySet, error) { return auth.KeySet{Current: auth.KeyMaterial{PrivatePEM: "B"}}, nil },
	}
	var logged int
	for _, step := range steps {
		reloadKeys(step, func(set auth.KeySet) error { applied = append(applied, set.Current.PrivatePEM); return nil },
			func(string, ...interface{}) { logged++ })
	}
	if !slices.Equal(applied, []string{"A", "B"}) || logged != 1 {
		t.Fatalf("applied=%v logged=%d", applied, logged)
	}
}

func TestReloadKeys_ALogsAnApplyRefusalAndMovesOn(t *testing.T) {
	var logged int
	reloadKeys(func() (auth.KeySet, error) { return auth.KeySet{}, nil },
		func(auth.KeySet) error { return errors.New("refused") }, func(string, ...interface{}) { logged++ })
	if logged != 1 {
		t.Fatalf("logged = %d", logged)
	}
}

// A rotation signal reloads at once instead of waiting for the interval, and a burst of signals does not
// become a burst of vault reads.
func TestWatchKeySet_ASignalReloadsAtOnceAndABurstIsOneRead(t *testing.T) {
	var fetches atomic.Int32
	fetch := func() (auth.KeySet, error) {
		fetches.Add(1)
		return auth.KeySet{Current: auth.KeyMaterial{PrivatePEM: "A"}}, nil
	}
	signal, stop := make(chan struct{}, 8), make(chan struct{})
	done := make(chan struct{})
	go func() {
		watchKeySet(time.Hour, fetch, func(auth.KeySet) error { return nil }, func(string, ...interface{}) {}, signal, stop)
		close(done)
	}()
	for range 5 {
		signal <- struct{}{}
	}
	deadline := time.Now().Add(5 * time.Second)
	for fetches.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(4 * signalSettle)
	close(stop)
	<-done
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1 for a burst of 5 signals and an hour-long interval", got)
	}
}
