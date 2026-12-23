package ratelimit

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// Why a single decision was made from this replica's own count.
const (
	ReasonStoreDown   = "store_down"
	ReasonPoolBusy    = "pool_busy"
	ReasonRequestTime = "request_time"
)

// FallbackHooks are what a Fallback tells the process around it. Probe asks the
// shared store whether it can count again; State hears every change between
// sharing (false) and counting per replica (true). Local, if set, hears every
// call answered from the replica's own count, with its reason.
type FallbackHooks struct {
	Probe func(context.Context) error
	Logf  func(format string, args ...any)
	State func(down bool)
	Local func(reason string)
}

// Fallback counts in a shared store and, while that store does not answer, in
// this replica's memory (EXC-1195): sign-ins keep working, each replica holding
// the limit on its own, until a probe finds the store again.
//
// The replica's memory counts along while the store answers, so a key it has
// seen does not get a fresh budget when the store goes away.
type Fallback struct {
	shared    Factory
	local     Factory
	hooks     FallbackHooks
	down      atomic.Bool
	downSince atomic.Int64
}

// NewFallback wraps shared with local.
func NewFallback(shared, local Factory, hooks FallbackHooks) *Fallback {
	return &Fallback{shared: shared, local: local, hooks: hooks}
}

// Budget is a Factory.
func (f *Fallback) Budget(scope string, limit int, window time.Duration) Budget {
	return &fallbackBudget{of: f, shared: f.shared(scope, limit, window), local: f.local(scope, limit, window)}
}

// Run probes every interval while the store is down, until ctx ends. Requests
// never wait for a store known to be down: only this does.
func (f *Fallback) Run(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.ProbeOnce(ctx)
		}
	}
}

// ProbeOnce goes back to the shared store when it answers again.
func (f *Fallback) ProbeOnce(ctx context.Context) {
	if !f.down.Load() || f.hooks.Probe(ctx) != nil {
		return
	}
	if f.down.CompareAndSwap(true, false) {
		after := time.Since(time.Unix(0, f.downSince.Load())).Round(time.Second)
		f.hooks.Logf("auth.rate_limit.store_recovered after=%s: every replica spends one budget again", after)
		f.hooks.State(false)
	}
}

// Trip starts counting per replica for an error met outside a request, such as
// the check at start.
func (f *Fallback) Trip(ctx context.Context, err error) { f.fail(ctx, err) }

// fail records a store error and reports whether the replica's own count may
// answer. A request that was cancelled says nothing about the store, and
// neither does a full pool or a request out of time: those answer this call
// locally and leave the next one to the store.
func (f *Fallback) fail(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	switch {
	case errors.Is(err, ErrStoreBusy):
		f.answeredLocally(ReasonPoolBusy)
		return true
	case errors.Is(err, ErrOutOfTime):
		f.answeredLocally(ReasonRequestTime)
		return true
	}
	f.answeredLocally(ReasonStoreDown)
	if f.down.CompareAndSwap(false, true) {
		f.downSince.Store(time.Now().UnixNano())
		f.hooks.Logf("auth.rate_limit.store_down cause=%s: each replica counts on its own until the shared store answers", Cause(err))
		f.hooks.State(true)
	}
	return true
}

func (f *Fallback) answeredLocally(reason string) {
	if f.hooks.Local != nil {
		f.hooks.Local(reason)
	}
}

type fallbackBudget struct {
	of     *Fallback
	shared Budget
	local  Budget
}

func (b *fallbackBudget) Allow(ctx context.Context, key string) (Decision, error) {
	if b.of.down.Load() {
		b.of.answeredLocally(ReasonStoreDown)
		return b.local.Allow(ctx, key)
	}
	decision, err := b.shared.Allow(ctx, key)
	if err != nil {
		if !b.of.fail(ctx, err) {
			return Decision{}, err
		}
		return b.local.Allow(ctx, key)
	}
	if decision.Allowed {
		// The mirror's own verdict is not used while the store answers.
		if _, err := b.local.Allow(ctx, key); err != nil {
			return Decision{}, err
		}
	}
	return decision, nil
}

func (b *fallbackBudget) Exhausted(ctx context.Context, key string) (Decision, error) {
	if b.of.down.Load() {
		b.of.answeredLocally(ReasonStoreDown)
	} else {
		decision, err := b.shared.Exhausted(ctx, key)
		if err == nil || !b.of.fail(ctx, err) {
			return decision, err
		}
	}
	return b.local.Exhausted(ctx, key)
}

// Refund gives the hit back in both places. A shared hit that cannot be given
// back stays spent, which errs on the side of the limit.
func (b *fallbackBudget) Refund(ctx context.Context, key string, taken Decision) error {
	if err := b.local.Refund(ctx, key, taken); err != nil {
		return err
	}
	if b.of.down.Load() {
		return nil
	}
	if err := b.shared.Refund(ctx, key, taken); err != nil && !b.of.fail(ctx, err) {
		return err
	}
	return nil
}

func (b *fallbackBudget) Reset(ctx context.Context, key string) error {
	if err := b.local.Reset(ctx, key); err != nil {
		return err
	}
	if b.of.down.Load() {
		return nil
	}
	if err := b.shared.Reset(ctx, key); err != nil && !b.of.fail(ctx, err) {
		return err
	}
	return nil
}

// Reserve takes a place in the shared store, or in this replica's memory while
// the store does not answer.
func (b *fallbackBudget) Reserve(ctx context.Context, key string) (Admission, error) {
	if b.of.down.Load() {
		b.of.answeredLocally(ReasonStoreDown)
		return b.local.Reserve(ctx, key)
	}
	// This replica's own count is asked too.
	own, err := b.local.Exhausted(ctx, key)
	if err != nil || !own.Allowed {
		return Admission{RetryAfter: own.RetryAfter}, err
	}
	admission, err := b.shared.Reserve(ctx, key)
	// The places are in the store, which is up: with no connection free, ask
	// again rather than hand out places of this replica's own.
	if errors.Is(err, ErrStoreBusy) && ctx.Err() == nil {
		return Admission{Busy: true}, nil
	}
	if err != nil {
		if !b.of.fail(ctx, err) {
			return Admission{}, err
		}
		return b.local.Reserve(ctx, key)
	}
	if admission.Check != nil {
		admission.Check = fallbackCheck{of: b, key: key, shared: admission.Check}
	}
	return admission, nil
}

// fallbackCheck settles in the shared store and keeps this replica's own count
// in step, so an outage does not start from a fresh budget.
type fallbackCheck struct {
	of     *fallbackBudget
	key    string
	shared Check
}

func (c fallbackCheck) Wrong(ctx context.Context) error {
	if _, err := c.of.local.Allow(ctx, c.key); err != nil {
		return err
	}
	return c.stored(ctx, c.shared.Wrong(ctx))
}

func (c fallbackCheck) Right(ctx context.Context) error {
	if err := c.of.local.Reset(ctx, c.key); err != nil {
		return err
	}
	return c.stored(ctx, c.shared.Right(ctx))
}

func (c fallbackCheck) Unknown(ctx context.Context) error {
	return c.stored(ctx, c.shared.Unknown(ctx))
}

// stored is the outcome of telling the shared store; the replica's own count
// already has it when the store cannot take it.
func (c fallbackCheck) stored(ctx context.Context, err error) error {
	if err != nil && !c.of.of.fail(ctx, err) {
		return err
	}
	return nil
}
