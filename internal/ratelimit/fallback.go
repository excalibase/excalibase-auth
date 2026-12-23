package ratelimit

import (
	"context"
	"sync/atomic"
	"time"
)

// FallbackHooks are what a Fallback tells the process around it. Probe asks the
// shared store whether it can count again; State hears every change between
// sharing (false) and counting per replica (true).
type FallbackHooks struct {
	Probe func(context.Context) error
	Logf  func(format string, args ...any)
	State func(down bool)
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
// answer. A request that was cancelled says nothing about the store.
func (f *Fallback) fail(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if f.down.CompareAndSwap(false, true) {
		f.downSince.Store(time.Now().UnixNano())
		f.hooks.Logf("auth.rate_limit.store_down cause=%s: each replica counts on its own until the shared store answers", Cause(err))
		f.hooks.State(true)
	}
	return true
}

type fallbackBudget struct {
	of     *Fallback
	shared Budget
	local  Budget
}

func (b *fallbackBudget) Allow(ctx context.Context, key string) (Decision, error) {
	if b.of.down.Load() {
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
	if !b.of.down.Load() {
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
