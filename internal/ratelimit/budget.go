package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
		return memoryBudget{New(limit, window, opts...)}
	}
}

// memoryBudget adapts the token bucket to Budget; it never fails.
type memoryBudget struct{ limiter *Limiter }

func (m memoryBudget) Allow(_ context.Context, key string) (Decision, error) {
	return m.limiter.Allow(key), nil
}

func (m memoryBudget) Exhausted(_ context.Context, key string) (Decision, error) {
	return m.limiter.Exhausted(key), nil
}

func (m memoryBudget) Refund(_ context.Context, key string, _ Decision) error {
	m.limiter.Refund(key)
	return nil
}

func (m memoryBudget) Reset(_ context.Context, key string) error {
	m.limiter.Reset(key)
	return nil
}
