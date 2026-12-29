package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// queued starts one caller and returns once it waits in the line (or was answered).
func queued(t *testing.T, l *Line, ctx context.Context, address string, served func(address string)) <-chan error {
	t.Helper()
	before := l.Waiting()
	done := make(chan error, 1)
	go func() {
		release, err := l.Enter(ctx, address)
		if err == nil {
			served(address)
			release()
		}
		done <- err
	}()
	for deadline := time.Now().Add(2 * time.Second); l.Waiting() == before; {
		select {
		case err := <-done:
			done <- err
			return done
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never joined the line", address)
		}
		time.Sleep(50 * time.Microsecond)
	}
	return done
}

func take(t *testing.T, l *Line) func() {
	t.Helper()
	release, err := l.Enter(context.Background(), "holder")
	if err != nil {
		t.Fatalf("an empty line refused: %v", err)
	}
	return release
}

func nothing(string) {}

func TestLineAddressesTakeTurns(t *testing.T) {
	l := NewLine(1, 500, time.Minute)
	release := take(t, l)
	var mu sync.Mutex
	var order []string
	record := func(a string) { mu.Lock(); order = append(order, a); mu.Unlock() }
	var all []<-chan error
	for range 100 {
		all = append(all, queued(t, l, context.Background(), "flood", record))
	}
	all = append(all, queued(t, l, context.Background(), "home", record))
	release()
	for _, done := range all {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if order[1] != "home" {
		t.Fatalf("the second address was served after %v, want second", order[:5])
	}
}

func TestLineOneAddressHoldsAtMostItsShare(t *testing.T) {
	for _, tc := range []struct{ holds, share int }{{500, 200}, {250, 200}, {100, 80}, {1, 1}} {
		t.Run(fmt.Sprint(tc.holds), func(t *testing.T) { oneAddressHolds(t, tc.holds, tc.share) })
	}
}

func oneAddressHolds(t *testing.T, holds, share int) {
	l := NewLine(1, holds, time.Minute)
	release := take(t, l)
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range share {
		queued(t, l, ctx, "office", nothing)
	}
	start := time.Now()
	if _, err := l.Enter(ctx, "office"); !errors.Is(err, ErrNoTurn) {
		t.Fatalf("place %d of one address: %v", share+1, err)
	}
	if since := time.Since(start); since > time.Second {
		t.Fatalf("a full share was refused after %s, want at once", since)
	}
	if holds > share {
		queued(t, l, ctx, "home", nothing)
		if l.Waiting() != share+1 {
			t.Fatalf("another address was refused while the line had room")
		}
	}
}

func TestLineFullRefusesAtOnce(t *testing.T) {
	l := NewLine(1, 3, time.Minute)
	release := take(t, l)
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := range 3 {
		queued(t, l, ctx, fmt.Sprint(i), nothing)
	}
	start := time.Now()
	if _, err := l.Enter(ctx, "late"); !errors.Is(err, ErrNoTurn) || time.Since(start) > time.Second {
		t.Fatalf("full line: %v after %s", err, time.Since(start))
	}
}

func TestLineWaitEnds(t *testing.T) {
	l := NewLine(1, 10, 30*time.Millisecond)
	release := take(t, l)
	_, err := l.Enter(context.Background(), "a")
	if !errors.Is(err, ErrNoTurn) || l.Waiting() != 0 {
		t.Fatalf("after the wait: %v, %d still waiting", err, l.Waiting())
	}
	release()
	take(t, l)()
}

func TestLineWhoGoesAwayLeaves(t *testing.T) {
	l := NewLine(1, 10, time.Minute)
	release := take(t, l)
	ctx, cancel := context.WithCancel(context.Background())
	ran := false
	gone := queued(t, l, ctx, "a", func(string) { ran = true })
	stays := queued(t, l, context.Background(), "b", nothing)
	cancel()
	err := <-gone
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNoTurn) || ran {
		t.Fatalf("who went away got %v, ran=%v", err, ran)
	}
	if l.Waiting() != 1 {
		t.Fatalf("%d waiting after one left, want 1", l.Waiting())
	}
	release()
	if err := <-stays; err != nil {
		t.Fatal(err)
	}
	if _, err := l.Enter(ctx, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a request already gone took a free place: %v", err)
	}
}

// A place handed to someone who is leaving at that moment must not be lost.
func TestLineNoPlaceIsLostWhenLeavingAndServingMeet(t *testing.T) {
	l := NewLine(1, 100, time.Minute)
	for range 2000 {
		release := take(t, l)
		ctx, cancel := context.WithCancel(context.Background())
		done := queued(t, l, ctx, "a", nothing)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); release() }()
		go func() { defer wg.Done(); cancel() }()
		wg.Wait()
		<-done
		free, ok := l.TryEnter()
		if !ok {
			t.Fatal("the place was lost")
		}
		free()
	}
	if len(l.queues) != 0 || len(l.turns) != 0 || l.Waiting() != 0 {
		t.Fatalf("the empty line still remembers %d addresses, %d turns", len(l.queues), len(l.turns))
	}
}

func TestLineStopWaitingRefusesThoseWaiting(t *testing.T) {
	l := NewLine(1, 10, time.Minute)
	release := take(t, l)
	done := queued(t, l, context.Background(), "a", nothing)
	l.StopWaiting()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNoTurn) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("still waiting after the stop")
	}
	if _, err := l.Enter(context.Background(), "b"); !errors.Is(err, ErrNoTurn) {
		t.Fatalf("a newcomer joined a stopped line: %v", err)
	}
	release()
	take(t, l)()
}

func TestLineTryEnterOnlyWhenNobodyWaits(t *testing.T) {
	l := NewLine(1, 10, time.Minute)
	release := take(t, l)
	if _, ok := l.TryEnter(); ok {
		t.Fatal("took a held place")
	}
	release()
	free, ok := l.TryEnter()
	if !ok {
		t.Fatal("an idle line refused")
	}
	free()
}

func TestLineWithNoPlacesRefusesEverything(t *testing.T) {
	l := NewLine(0, LineCapacity(0, 8), time.Minute)
	if _, err := l.Enter(context.Background(), "a"); !errors.Is(err, ErrNoTurn) {
		t.Fatalf("got %v", err)
	}
}

func TestLineCapacityFollowsTheProcessorShare(t *testing.T) {
	for _, tc := range []struct {
		places     int
		processors float64
		holds      int
	}{{1, 0.5, 250}, {1, 0.2, 100}, {1, 4, 500}, {4, 8, 2000}, {1, 0.001, 1}, {0, 2, 0}} {
		if got := LineCapacity(tc.places, tc.processors); got != tc.holds {
			t.Errorf("places %d, processors %v: holds %d, want %d", tc.places, tc.processors, got, tc.holds)
		}
	}
}

func TestProcessorShareReadsTheContainersLimit(t *testing.T) {
	whole := float64(runtime.NumCPU())
	for name, tc := range map[string]struct {
		files map[string]string
		want  float64
	}{
		"v2":           {map[string]string{"cpu.max": "20000 100000\n"}, 0.2},
		"v2 unlimited": {map[string]string{"cpu.max": "max 100000\n"}, whole},
		"v1":           {map[string]string{"cpu/cpu.cfs_quota_us": "50000\n", "cpu/cpu.cfs_period_us": "100000\n"}, 0.5},
		"v1 unlimited": {map[string]string{"cpu/cpu.cfs_quota_us": "-1\n", "cpu/cpu.cfs_period_us": "100000\n"}, whole},
		"no files":     {nil, whole},
		"broken":       {map[string]string{"cpu.max": "lots"}, whole},
		"zero period":  {map[string]string{"cpu.max": "100 0"}, whole},
	} {
		root := t.TempDir()
		for file, content := range tc.files {
			path := filepath.Join(root, file)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := processorShare(root); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	if ProcessorShare() <= 0 {
		t.Error("no processor share on this machine")
	}
}
