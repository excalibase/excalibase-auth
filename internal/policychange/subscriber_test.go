package policychange

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/testutil/natsfake"
)

type recordingEvictor struct {
	mu      sync.Mutex
	evicted []string
	all     int
}

func (r *recordingEvictor) Evict(projectID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evicted = append(r.evicted, projectID)
}

func (r *recordingEvictor) EvictAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all++
}

func (r *recordingEvictor) snapshot() (evicted []string, all int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.evicted...), r.all
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func startSubscriber(t *testing.T, server *natsfake.Server, evictors ...Evictor) {
	t.Helper()
	subscriber, err := Start(server.URL(), evictors)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(subscriber.Close)
	server.WaitSubscribed("policies.proj-1.changed")
}

func TestASuspensionEventEvictsTheProjectEverywhere(t *testing.T) {
	server := natsfake.Start(t)
	first, second := &recordingEvictor{}, &recordingEvictor{}
	startSubscriber(t, server, first, second)

	server.Publish("policies.proj-1.changed", []byte(`{"projectId":"proj-1","kind":"suspension","op":"update"}`))

	for name, evictor := range map[string]*recordingEvictor{"first": first, "second": second} {
		waitFor(t, name+" evictor to be told", func() bool { evicted, _ := evictor.snapshot(); return len(evicted) == 1 })
		if evicted, _ := evictor.snapshot(); evicted[0] != "proj-1" {
			t.Fatalf("%s evicted %v", name, evicted)
		}
	}
}

func TestKindsThatTouchNothingAuthHoldsEvictNothing(t *testing.T) {
	server := natsfake.Start(t)
	evictor := &recordingEvictor{}
	startSubscriber(t, server, evictor)

	for _, kind := range []string{"permission", "function", "schema"} {
		server.Publish("policies.proj-1.changed", []byte(`{"kind":"`+kind+`"}`))
	}
	// A marker the evictor must see, after the three that it must not.
	server.Publish("policies.marker.changed", []byte(`{"kind":"suspension"}`))
	waitFor(t, "the marker", func() bool { evicted, _ := evictor.snapshot(); return len(evicted) > 0 })
	if evicted, _ := evictor.snapshot(); len(evicted) != 1 || evicted[0] != "marker" {
		t.Fatalf("evicted %v, want only the marker", evicted)
	}
}

func TestAnUnknownOrUnreadableKindStillEvicts(t *testing.T) {
	cases := map[string]string{
		"unknown kind":   `{"kind":"something-new"}`,
		"no kind":        `{}`,
		"not json":       `garbage`,
		"empty payload":  ``,
		"credential":     `{"kind":"credential"}`,
		"project change": `{"kind":"project"}`,
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			server := natsfake.Start(t)
			evictor := &recordingEvictor{}
			startSubscriber(t, server, evictor)

			server.Publish("policies.proj-1.changed", []byte(payload))

			waitFor(t, "the eviction", func() bool { evicted, _ := evictor.snapshot(); return len(evicted) == 1 })
		})
	}
}

func TestAMalformedSubjectEvictsNothing(t *testing.T) {
	evictor := &recordingEvictor{}
	for _, subject := range []string{"policies..changed", "policies.a.b.changed", "policies.*.changed", "other.proj-1.changed", "policies.proj-1.other", "policies.a b.changed"} {
		handle([]Evictor{evictor}, subject, []byte(`{"kind":"suspension"}`))
	}
	if evicted, all := evictor.snapshot(); len(evicted) != 0 || all != 0 {
		t.Fatalf("evicted %v / %d", evicted, all)
	}
}

func TestAReconnectEvictsEverythingForEventsMissedWhileAway(t *testing.T) {
	server := natsfake.Start(t)
	evictor := &recordingEvictor{}
	startSubscriber(t, server, evictor)
	_, before := evictor.snapshot()

	server.Restart()

	waitFor(t, "the catch-up eviction", func() bool { _, all := evictor.snapshot(); return all > before })
	server.WaitSubscribed("policies.proj-1.changed")
	server.Publish("policies.proj-1.changed", []byte(`{"kind":"suspension"}`))
	waitFor(t, "events to flow again", func() bool { evicted, _ := evictor.snapshot(); return len(evicted) == 1 })
}

func TestABusThatIsDownAtStartIsJoinedWhenItComesUp(t *testing.T) {
	addr := natsfake.Reserve(t)
	evictor := &recordingEvictor{}
	subscriber, err := Start("nats://"+addr, []Evictor{evictor})
	if err != nil {
		t.Fatalf("a bus that is not up yet must not stop auth from starting: %v", err)
	}
	t.Cleanup(subscriber.Close)

	server := natsfake.StartOn(t, addr)

	server.WaitSubscribed("policies.proj-1.changed")
	waitFor(t, "the catch-up eviction", func() bool { _, all := evictor.snapshot(); return all > 0 })
	server.Publish("policies.proj-1.changed", []byte(`{"kind":"suspension"}`))
	waitFor(t, "the event", func() bool { evicted, _ := evictor.snapshot(); return len(evicted) == 1 })
}

func TestWithoutAnAddressThereIsNoSubscriber(t *testing.T) {
	subscriber, err := Start("", nil)
	if err != nil || subscriber != nil {
		t.Fatalf("Start(\"\") = %v, %v, want nil, nil", subscriber, err)
	}
	subscriber.Close() // a nil subscriber closes safely
}

// The clear-out for events missed before the first connection must be done when
// Start returns: one that lands later would drop what the first requests cached.
func TestStartHasClearedEveryCacheWhenItReturnsConnected(t *testing.T) {
	server := natsfake.Start(t)
	evictor := &recordingEvictor{}
	subscriber, err := Start(server.URL(), []Evictor{evictor})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(subscriber.Close)

	if _, all := evictor.snapshot(); all != 1 {
		t.Fatalf("EvictAll ran %d times by the time Start returned, want exactly 1", all)
	}
	time.Sleep(100 * time.Millisecond)
	if _, all := evictor.snapshot(); all != 1 {
		t.Fatalf("the connect callback cleared again: EvictAll ran %d times", all)
	}
}

// The control plane signals a rotation on a subject of its own, so every auth pod reloads its keys at once.
func TestASigningKeysSignalRunsTheTriggerAndNothingElseDoes(t *testing.T) {
	server := natsfake.Start(t)
	evictor := &recordingEvictor{}
	subscriber, err := Start(server.URL(), []Evictor{evictor})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(subscriber.Close)
	server.WaitSubscribed("policies.proj-1.changed")
	var fired atomic.Int32
	if err := subscriber.OnSigningKeysChanged(func() { fired.Add(1) }); err != nil {
		t.Fatal(err)
	}
	server.WaitSubscribed("signing-keys.changed")

	// Each subject is delivered by its own goroutine, so one signal is awaited before the next is sent.
	server.Publish("policies.proj-1.changed", []byte(`{"kind":"suspension"}`))
	waitFor(t, "the policy eviction", func() bool { evicted, _ := evictor.snapshot(); return len(evicted) == 1 })
	server.Publish("signing-keys.changed", []byte(`{"kind":"signing_keys"}`))
	waitFor(t, "the trigger to fire", func() bool { return fired.Load() == 1 })
	if evicted, all := evictor.snapshot(); len(evicted) != 1 || all != 1 {
		t.Fatalf("a signing-keys signal must not evict: projects %v, everything %d times", evicted, all)
	}
}

func TestWithoutABusTheSigningKeysTriggerIsANoOp(t *testing.T) {
	var subscriber *Subscriber
	if err := subscriber.OnSigningKeysChanged(func() { t.Fatal("fired") }); err != nil {
		t.Fatal(err)
	}
}
