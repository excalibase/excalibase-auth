package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var errStoreGone = errors.New("store gone")

// switchableStore is a shared store several replicas count in, which a test can
// stop and start.
type switchableStore struct {
	down   atomic.Bool
	asked  atomic.Int64
	memory Factory
	mu     sync.Mutex
	scopes map[string]Budget
}

func newSwitchableStore() *switchableStore {
	return &switchableStore{memory: MemoryFactory(), scopes: map[string]Budget{}}
}

func (s *switchableStore) factory(scope string, limit int, window time.Duration) Budget {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scopes[scope] == nil {
		s.scopes[scope] = s.memory(scope, limit, window)
	}
	return switchableBudget{s, s.scopes[scope]}
}

func (s *switchableStore) probe(context.Context) error {
	if s.down.Load() {
		return errStoreGone
	}
	return nil
}

type switchableBudget struct {
	store *switchableStore
	in    Budget
}

func (b switchableBudget) fail() error {
	b.store.asked.Add(1)
	if b.store.down.Load() {
		return errStoreGone
	}
	return nil
}

func (b switchableBudget) Allow(ctx context.Context, key string) (Decision, error) {
	if err := b.fail(); err != nil {
		return Decision{}, err
	}
	d, err := b.in.Allow(ctx, key)
	if d.Allowed {
		d.WindowStart = time.Unix(1, 0)
	}
	return d, err
}

func (b switchableBudget) Exhausted(ctx context.Context, key string) (Decision, error) {
	if err := b.fail(); err != nil {
		return Decision{}, err
	}
	return b.in.Exhausted(ctx, key)
}

func (b switchableBudget) Refund(ctx context.Context, key string, taken Decision) error {
	if err := b.fail(); err != nil {
		return err
	}
	return b.in.Refund(ctx, key, taken)
}

func (b switchableBudget) Reserve(ctx context.Context, key string) (Admission, error) {
	if err := b.fail(); err != nil {
		return Admission{}, err
	}
	admission, err := b.in.Reserve(ctx, key)
	if admission.Check != nil {
		admission.Check = switchableCheck{b, admission.Check}
	}
	return admission, err
}

type switchableCheck struct {
	budget switchableBudget
	in     Check
}

func (c switchableCheck) settle(ctx context.Context, outcome func(context.Context) error) error {
	if err := c.budget.fail(); err != nil {
		return err
	}
	return outcome(ctx)
}

func (c switchableCheck) Wrong(ctx context.Context) error   { return c.settle(ctx, c.in.Wrong) }
func (c switchableCheck) Right(ctx context.Context) error   { return c.settle(ctx, c.in.Right) }
func (c switchableCheck) Unknown(ctx context.Context) error { return c.settle(ctx, c.in.Unknown) }

func (b switchableBudget) Reset(ctx context.Context, key string) error {
	if err := b.fail(); err != nil {
		return err
	}
	return b.in.Reset(ctx, key)
}

type replica struct {
	fallback *Fallback
	budget   Budget
	logs     *[]string
	states   *[]bool
}

func newReplica(store *switchableStore, limit int) replica {
	logs, states := &[]string{}, &[]bool{}
	fallback := NewFallback(store.factory, MemoryFactory(), FallbackHooks{
		Probe: store.probe,
		Logf:  func(format string, args ...any) { *logs = append(*logs, fmt.Sprintf(format, args...)) },
		State: func(down bool) { *states = append(*states, down) },
	})
	return replica{fallback, fallback.Budget("auth.login_failures", limit, time.Hour), logs, states}
}

func allowed(t *testing.T, b Budget) bool {
	t.Helper()
	d, err := b.Allow(context.Background(), "k")
	if err != nil {
		t.Fatalf("Allow: %v", err)
	}
	return d.Allowed
}

func countAllowed(t *testing.T, replicas []replica, tries int) int {
	t.Helper()
	n := 0
	for i := range tries {
		if allowed(t, replicas[i%len(replicas)].budget) {
			n++
		}
	}
	return n
}

func TestFallbackSharesOneBudgetWhileTheStoreAnswers(t *testing.T) {
	store := newSwitchableStore()
	replicas := []replica{newReplica(store, 5), newReplica(store, 5), newReplica(store, 5)}
	if got := countAllowed(t, replicas, 20); got != 5 {
		t.Fatalf("3 replicas admitted %d of a limit of 5", got)
	}
}

func TestFallbackCountsPerReplicaWhileTheStoreIsDownAndComesBack(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 3)
	store.down.Store(true)

	for i := range 3 {
		if !allowed(t, r.budget) {
			t.Fatalf("try %d refused: an outage must not stop sign-ins", i+1)
		}
	}
	if allowed(t, r.budget) {
		t.Fatal("the replica's own limit does not hold during the outage")
	}
	peek, err := r.budget.Exhausted(context.Background(), "k")
	if err != nil || peek.Allowed {
		t.Fatalf("Exhausted during the outage = %+v, %v", peek, err)
	}
	asked := store.asked.Load()
	if asked != 1 {
		t.Fatalf("the store was asked %d times; only the first request may wait for a store that is down", asked)
	}
	if len(*r.logs) != 1 || !strings.Contains((*r.logs)[0], "auth.rate_limit.store_down") {
		t.Fatalf("logs = %v, want one store_down line", *r.logs)
	}

	r.fallback.ProbeOnce(context.Background())
	if len(*r.states) != 1 {
		t.Fatalf("states = %v: a failed probe changes nothing", *r.states)
	}
	store.down.Store(false)
	r.fallback.ProbeOnce(context.Background())
	if want := []bool{true, false}; fmt.Sprint(*r.states) != fmt.Sprint(want) {
		t.Fatalf("states = %v, want %v", *r.states, want)
	}
	if !strings.Contains((*r.logs)[len(*r.logs)-1], "auth.rate_limit.store_recovered") {
		t.Fatalf("logs = %v", *r.logs)
	}
	if !allowed(t, r.budget) || store.asked.Load() == asked {
		t.Fatal("the replica did not go back to the shared store")
	}
}

// Tries before an outage and after it add up to one shared limit.
func TestFallbackKeepsTheSharedCountAcrossAnOutage(t *testing.T) {
	store := newSwitchableStore()
	replicas := []replica{newReplica(store, 5), newReplica(store, 5), newReplica(store, 5)}
	before := countAllowed(t, replicas, 3)
	store.down.Store(true)
	store.down.Store(false)
	after := countAllowed(t, replicas, 10)
	if before+after != 5 {
		t.Fatalf("admitted %d before and %d after, want 5 in all", before, after)
	}
}

// A replica already holds what it saw itself when the store goes away, so an
// outage does not hand a guesser a fresh budget on it.
func TestFallbackRemembersWhatThisReplicaCountedBeforeTheOutage(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 3)
	countAllowed(t, []replica{r}, 3)
	store.down.Store(true)
	if allowed(t, r.budget) {
		t.Fatal("the outage gave the key a fresh budget")
	}
}

func TestFallbackRefundAndResetWorkDuringAnOutage(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 1)
	store.down.Store(true)
	taken, err := r.budget.Allow(context.Background(), "k")
	if err != nil || !taken.Allowed {
		t.Fatalf("%+v %v", taken, err)
	}
	if err := r.budget.Refund(context.Background(), "k", taken); err != nil || !allowed(t, r.budget) {
		t.Fatalf("the refunded hit was not given back: %v", err)
	}
	if err := r.budget.Reset(context.Background(), "k"); err != nil || !allowed(t, r.budget) {
		t.Fatalf("Reset did not restore the budget: %v", err)
	}
}

// A caller that hung up says nothing about the store.
func TestFallbackDoesNotBlameTheStoreForACancelledRequest(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 3)
	store.down.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d, err := r.budget.Allow(ctx, "k"); err == nil || d.Allowed {
		t.Fatalf("a cancelled request = %+v, %v; want an error and no admission", d, err)
	}
	if len(*r.states) != 0 {
		t.Fatalf("states = %v", *r.states)
	}
}

// A store that takes the connection and never answers must not hold a sign-in.
func TestSharedBudgetGivesUpOnAHungStoreQuickly(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	pool, err := pgxpool.New(context.Background(), "postgres://u:p@"+listener.Addr().String()+"/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = NewPostgres(pool).Budget("auth.login_ip", 5, time.Minute).Allow(context.Background(), "k")
	if waited := time.Since(start); err == nil || waited > time.Second {
		t.Fatalf("waited %s for a hung store, err %v", waited, err)
	}
}

func place(t *testing.T, b Budget) Admission {
	t.Helper()
	admission, err := b.Reserve(context.Background(), "k")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	return admission
}

func TestFallbackCountsFailuresForTheReplicaToo(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 2)
	for range 2 {
		if err := place(t, r.budget).Check.Wrong(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	store.down.Store(true)
	if got := place(t, r.budget); got.Check != nil || got.Busy {
		t.Fatalf("the outage gave the account a fresh budget: %+v", got)
	}
}

func TestFallbackForgetsTheReplicasFailuresAfterASignIn(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 2)
	ctx := context.Background()
	if err := place(t, r.budget).Check.Wrong(ctx); err != nil {
		t.Fatal(err)
	}
	if err := place(t, r.budget).Check.Right(ctx); err != nil {
		t.Fatal(err)
	}
	store.down.Store(true)
	for range 2 {
		if place(t, r.budget).Check == nil {
			t.Fatal("failures from before a sign-in are still held")
		}
	}
}

func TestFallbackTakesPlacesInMemoryDuringAnOutage(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 1)
	store.down.Store(true)
	first := place(t, r.budget)
	if first.Check == nil || len(*r.states) != 1 {
		t.Fatalf("the first ask of an outage: %+v, states %v", first, *r.states)
	}
	if second := place(t, r.budget); second.Check != nil || !second.Busy {
		t.Fatalf("second: %+v", second)
	}
}

// A check admitted before the outage settles without an error and is counted.
func TestFallbackSettlesACheckTheStoreWentAwayUnder(t *testing.T) {
	store := newSwitchableStore()
	r := newReplica(store, 1)
	check := place(t, r.budget).Check
	store.down.Store(true)
	if err := check.Wrong(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := place(t, r.budget); got.Check != nil || got.Busy {
		t.Fatalf("not counted: %+v", got)
	}
}
