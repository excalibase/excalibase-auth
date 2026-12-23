package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// Budget is one named limit as the credential middleware spends it. Two
// backends implement it: the in-process Limiter (per replica) and Postgres
// (one budget shared by every replica). An error means the count is unknown;
// callers must refuse, never allow.
type Budget interface {
	// Allow spends one hit of key's budget. A refusal is not an error.
	Allow(ctx context.Context, key string) (Decision, error)
	// Exhausted reports, without spending, whether key's budget is used up.
	Exhausted(ctx context.Context, key string) (Decision, error)
	// Refund gives back the hit Allow returned as taken, if its window is
	// still the live one.
	Refund(ctx context.Context, key string, taken Decision) error
	// Reset forgets key, restoring its full budget.
	Reset(ctx context.Context, key string) error
	// Reserve admits one check of key's budget of failures.
	Reserve(ctx context.Context, key string) (Admission, error)
}

// Factory builds the budget for scope: limit hits per window per key.
type Factory func(scope string, limit int, window time.Duration) Budget

// StoredKey is the key a shared store keeps: sha256 of scope, "|", key, in
// hex. The platform's limiter stores sha256(scope|key) the same way, so
// scopes carry a "<service>." prefix to keep the services apart in one table.
func StoredKey(scope, key string) string {
	sum := sha256.Sum256([]byte(scope + "|" + key))
	return hex.EncodeToString(sum[:])
}

// MemoryFactory builds in-process budgets, counted per replica.
func MemoryFactory(opts ...Option) Factory {
	return func(_ string, limit int, window time.Duration) Budget {
		return &memoryBudget{limiter: New(limit, window, opts...), running: map[string]int{}}
	}
}

// memoryBudget adapts the token bucket to Budget; it never fails.
type memoryBudget struct {
	limiter *Limiter
	// mu keeps the failures left and the checks running in step.
	mu      sync.Mutex
	running map[string]int
}

func (m *memoryBudget) Allow(_ context.Context, key string) (Decision, error) {
	return m.limiter.Allow(key), nil
}

func (m *memoryBudget) Exhausted(_ context.Context, key string) (Decision, error) {
	return m.limiter.Exhausted(key), nil
}

func (m *memoryBudget) Refund(_ context.Context, key string, _ Decision) error {
	m.limiter.Refund(key)
	return nil
}

func (m *memoryBudget) Reset(_ context.Context, key string) error {
	m.limiter.Reset(key)
	return nil
}

func (m *memoryBudget) Reserve(_ context.Context, key string) (Admission, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	left := m.limiter.Available(key)
	if left < 1 {
		return Admission{RetryAfter: m.limiter.Exhausted(key).RetryAfter}, nil
	}
	if m.running[key] >= left {
		return Admission{Busy: true}, nil
	}
	m.running[key]++
	return Admission{Check: memoryCheck{m, key}}, nil
}

type memoryCheck struct {
	budget *memoryBudget
	key    string
}

func (c memoryCheck) done(count func()) error {
	c.budget.mu.Lock()
	defer c.budget.mu.Unlock()
	count()
	if c.budget.running[c.key]--; c.budget.running[c.key] <= 0 {
		delete(c.budget.running, c.key)
	}
	return nil
}

func (c memoryCheck) Wrong(context.Context) error {
	return c.done(func() { c.budget.limiter.Allow(c.key) })
}

func (c memoryCheck) Right(context.Context) error {
	return c.done(func() { c.budget.limiter.Reset(c.key) })
}

func (c memoryCheck) Unknown(context.Context) error { return c.done(func() {}) }
