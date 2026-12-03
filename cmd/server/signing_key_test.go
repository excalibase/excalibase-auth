package main

import (
	"errors"
	"slices"
	"sync/atomic"

	"github.com/excalibase/auth/internal/auth"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	keys, err := waitForKeySet(newKeyLoader(server.URL, fixedToken("svc")), func(time.Duration) {},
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
	if _, err := waitForKeySet(newKeyLoader(server.URL, fixedToken("svc")), func(time.Duration) {},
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
	keys, err := newKeyLoader(server.URL, fixedToken("svc")).load()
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
	keys, err := newKeyLoader(server.URL, fixedToken("svc")).load()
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
		if _, err := newKeyLoader(server.URL, fixedToken("svc")).load(); err == nil {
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

// The legacy leaves are only a stand-in for a ring that was never written. Once the ring has been read,
// a 404 on it (a restored backup, a wiped path) must keep the held keys: the legacy key may be a retired one,
// for instance when a rotation wrote the ring but its mirror to the legacy leaves failed.
func TestKeyLoader_ARingThatVanishesNeverFallsBackToTheLegacyKey(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == ringPath {
			w.WriteHeader(status)
			if status == http.StatusOK {
				_, _ = w.Write([]byte(ringBody))
			}
			return
		}
		_, _ = w.Write([]byte(`{"key":"LEGACY-STALE"}`))
	}))
	t.Cleanup(server.Close)
	loader := newKeyLoader(server.URL, fixedToken("svc"))
	if keys, err := loader.load(); err != nil || keys.Current.PrivatePEM != "PRIV2" {
		t.Fatalf("first load: %+v %v", keys, err)
	}
	status = http.StatusNotFound
	keys, err := loader.reload()
	if err == nil || keys.Current.PrivatePEM == "LEGACY-STALE" {
		t.Fatalf("reload after the ring vanished = %+v, %v: want an error and no legacy key", keys, err)
	}
}

func TestKeyLoader_AnInstallThatNeverRotatedKeepsReadingTheLegacyKeyUntilARingAppears(t *testing.T) {
	status := http.StatusNotFound
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == ringPath {
			w.WriteHeader(status)
			if status == http.StatusOK {
				_, _ = w.Write([]byte(ringBody))
			}
			return
		}
		_, _ = w.Write([]byte(`{"key":"LEGACY"}`))
	}))
	t.Cleanup(server.Close)
	loader := newKeyLoader(server.URL, fixedToken("svc"))
	for range 2 {
		if keys, err := loader.reload(); err != nil || keys.Current.PrivatePEM != "LEGACY" {
			t.Fatalf("legacy reload: %+v %v", keys, err)
		}
	}
	status = http.StatusOK
	if keys, err := loader.reload(); err != nil || keys.Current.PrivatePEM != "PRIV2" {
		t.Fatalf("the first rotation's ring must be picked up: %+v %v", keys, err)
	}
	status = http.StatusNotFound
	if _, err := loader.reload(); err == nil {
		t.Fatal("once a ring was read, its disappearance is an error")
	}
}

func TestKeyReloadInterval_DefaultsToAMinuteAndRefusesNonsense(t *testing.T) {
	for value, want := range map[string]time.Duration{"": time.Minute, "1": time.Second, "30": 30 * time.Second, "60": time.Minute} {
		got, err := keyReloadIntervalFrom(value)
		if err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", value, got, err, want)
		}
	}
	for _, bad := range []string{"0", "-5", "abc", "1.5", "61", "86400"} {
		if _, err := keyReloadIntervalFrom(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

// Two bursts of signals closer together than the minimum gap are two reads, but not closer than the gap.
func TestWatchKeySet_SignalDrivenReadsKeepAMinimumGap(t *testing.T) {
	gap := 600 * time.Millisecond
	saved := signalMinGap
	signalMinGap = gap
	t.Cleanup(func() { signalMinGap = saved })
	var mu sync.Mutex
	var reads []time.Time
	fetch := func() (auth.KeySet, error) {
		mu.Lock()
		reads = append(reads, time.Now())
		mu.Unlock()
		return auth.KeySet{Current: auth.KeyMaterial{PrivatePEM: "A"}}, nil
	}
	signal, stop := make(chan struct{}, 8), make(chan struct{})
	done := make(chan struct{})
	go func() {
		watchKeySet(time.Hour, fetch, func(auth.KeySet) error { return nil }, func(string, ...interface{}) {}, signal, stop)
		close(done)
	}()
	signal <- struct{}{}
	time.Sleep(2 * signalSettle)
	signal <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(reads)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(stop)
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(reads) != 2 {
		t.Fatalf("reads = %d, want 2", len(reads))
	}
	if got := reads[1].Sub(reads[0]); got < gap-50*time.Millisecond {
		t.Fatalf("second read came %v after the first, want at least %v", got, gap)
	}
}
