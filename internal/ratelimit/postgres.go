package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The statements follow the platform's limiter (server-go/internal/ratelimit)
// on the table its migration 000133 creates: fixed windows that open at a
// key's first hit and end when the database clock says so, so replicas with
// different clocks still agree. The upsert's WHERE skips the update when the
// window is live and full; the row lock the conflict takes serialises
// concurrent hits on one key, so the limit holds however many replicas count
// at once. When the upsert did nothing, the second branch reads the window
// that refused it. Auth runs no DDL: the table belongs to the platform.
const (
	takeSQL = `WITH taken AS (
  INSERT INTO shared_rate_limits AS c (key, hits, window_start, expires_at)
  VALUES ($1, 1, now(), now() + make_interval(secs => $3))
  ON CONFLICT (key) DO UPDATE SET
    hits = CASE WHEN c.expires_at <= now() THEN 1 ELSE c.hits + 1 END,
    window_start = CASE WHEN c.expires_at <= now() THEN now() ELSE c.window_start END,
    expires_at = CASE WHEN c.expires_at <= now() THEN now() + make_interval(secs => $3) ELSE c.expires_at END
  WHERE c.expires_at <= now() OR c.hits < $2
  RETURNING window_start, expires_at
)
SELECT true, window_start, EXTRACT(EPOCH FROM expires_at - now())::float8 FROM taken
UNION ALL
SELECT false, window_start, EXTRACT(EPOCH FROM expires_at - now())::float8 FROM shared_rate_limits
WHERE key = $1 AND NOT EXISTS (SELECT 1 FROM taken)`

	peekSQL = `SELECT hits, EXTRACT(EPOCH FROM expires_at - now())::float8 FROM shared_rate_limits
WHERE key = $1 AND expires_at > now()`

	refundSQL = `UPDATE shared_rate_limits SET hits = GREATEST(hits - 1, 0)
WHERE key = $1 AND window_start = $2 AND expires_at > now()`

	resetSQL = `DELETE FROM shared_rate_limits WHERE key = $1`

	sweepSQL = `DELETE FROM shared_rate_limits WHERE expires_at <= now() AND key IN (
  SELECT key FROM shared_rate_limits WHERE expires_at <= now() ORDER BY expires_at LIMIT $1)`

	checkSQL = `SELECT 1 FROM shared_rate_limits LIMIT 0`
)

const (
	// storeTimeout bounds what a credential request waits for the store: past
	// it the store counts as down.
	storeTimeout = 500 * time.Millisecond
	// maintenanceTimeout bounds a sweep batch, which no request waits for.
	maintenanceTimeout = 2 * time.Second
	// sweepBatch bounds one delete so a sweep never holds a long lock;
	// sweepMaxBatches bounds one run.
	sweepBatch      = 1000
	sweepMaxBatches = 100
)

// Postgres counts in a shared_rate_limits table every replica reaches, one
// round trip per hit.
type Postgres struct {
	pool *pgxpool.Pool
}

// NewPostgres counts in pool's shared_rate_limits table.
func NewPostgres(pool *pgxpool.Pool) *Postgres { return &Postgres{pool: pool} }

// Budget is a Factory: the shared budget for scope.
func (p *Postgres) Budget(scope string, limit int, window time.Duration) Budget {
	return &sharedBudget{store: p, scope: scope, limit: limit, window: window}
}

// Check proves the table is there and readable by this role.
func (p *Postgres) Check(ctx context.Context) error {
	if _, err := p.execWithin(ctx, storeTimeout, checkSQL); err != nil {
		return fmt.Errorf("ratelimit: check: %w", err)
	}
	return nil
}

// probeKey is a budget of the probe's own, far too large to run out.
const (
	probeScope = "auth.probe"
	probeLimit = 1 << 30
)

// Probe counts one hit, so a store that answers reads but refuses writes (a
// standby, a missing grant) does not pass.
func (p *Postgres) Probe(ctx context.Context) error {
	_, err := p.Budget(probeScope, probeLimit, time.Minute).Allow(ctx, probeScope)
	return err
}

// Sweep deletes ended windows in batches and says how many. Ended rows are
// harmless (the next hit reuses them), so this only bounds the table's size.
func (p *Postgres) Sweep(ctx context.Context) (int64, error) {
	var total int64
	for range sweepMaxBatches {
		tag, err := p.execWithin(ctx, maintenanceTimeout, sweepSQL, sweepBatch)
		if err != nil {
			return total, fmt.Errorf("ratelimit: sweep: %w", err)
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < sweepBatch {
			break
		}
	}
	return total, nil
}

// write runs a statement that changes a count, for a request.
func (p *Postgres) write(ctx context.Context, sql string, args ...any) error {
	return p.onConn(ctx, writeFloor, func(ctx context.Context, conn *pgxpool.Conn) error {
		_, err := conn.Exec(ctx, sql, args...)
		return err
	})
}

func (p *Postgres) execWithin(ctx context.Context, limit time.Duration, sql string, args ...any) (pgconn.CommandTag, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return p.pool.Exec(ctx, sql, args...)
}

// Cause names what went wrong with the store in words safe to log: the
// SQLSTATE, a timeout, or that it could not be reached. Never the DSN or the
// driver's message.
func Cause(err error) string {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr):
		return "sqlstate " + pgErr.Code
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "unreachable"
	}
}

// sharedBudget is one scope's limit in the shared table.
type sharedBudget struct {
	store  *Postgres
	scope  string
	limit  int
	window time.Duration
}

// spendsNothing is a budget that allows no hit: a zero limit, or a window
// with no length. It refuses without asking the store.
func (b *sharedBudget) spendsNothing() bool { return b.limit < 1 || b.window <= 0 }

func (b *sharedBudget) refusal() Decision {
	return Decision{RetryAfter: max(b.window, time.Second)}
}

func (b *sharedBudget) Allow(ctx context.Context, key string) (Decision, error) {
	if b.spendsNothing() {
		return b.refusal(), nil
	}
	var (
		allowed     bool
		windowStart time.Time
		remaining   float64
	)
	err := b.store.onConn(ctx, writeFloor, func(ctx context.Context, conn *pgxpool.Conn) error {
		return conn.QueryRow(ctx, takeSQL, StoredKey(b.scope, key), b.limit, b.window.Seconds()).
			Scan(&allowed, &windowStart, &remaining)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		// The window is full, but a hit racing this one created it after our
		// snapshot, so the fallback read did not see it: a refusal.
		return b.refusal(), nil
	}
	if err != nil {
		return Decision{}, fmt.Errorf("ratelimit: %s: count hit: %w", b.scope, err)
	}
	if !allowed {
		return Decision{RetryAfter: seconds(remaining)}, nil
	}
	return Decision{Allowed: true, WindowStart: windowStart}, nil
}

func (b *sharedBudget) Exhausted(ctx context.Context, key string) (Decision, error) {
	if b.spendsNothing() {
		return b.refusal(), nil
	}
	var (
		hits      int
		remaining float64
	)
	err := b.store.onConn(ctx, 0, func(ctx context.Context, conn *pgxpool.Conn) error {
		return conn.QueryRow(ctx, peekSQL, StoredKey(b.scope, key)).Scan(&hits, &remaining)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Decision{Allowed: true}, nil
	}
	if err != nil {
		return Decision{}, fmt.Errorf("ratelimit: %s: read window: %w", b.scope, err)
	}
	if hits >= b.limit {
		return Decision{RetryAfter: seconds(remaining)}, nil
	}
	return Decision{Allowed: true}, nil
}

// Refund does nothing for a hit that named no window (a refusal), and the
// statement does nothing once that window has ended.
func (b *sharedBudget) Refund(ctx context.Context, key string, taken Decision) error {
	if taken.WindowStart.IsZero() {
		return nil
	}
	if err := b.store.write(ctx, refundSQL, StoredKey(b.scope, key), taken.WindowStart); err != nil {
		return fmt.Errorf("ratelimit: %s: refund: %w", b.scope, err)
	}
	return nil
}

func (b *sharedBudget) Reset(ctx context.Context, key string) error {
	if err := b.store.write(ctx, resetSQL, StoredKey(b.scope, key)); err != nil {
		return fmt.Errorf("ratelimit: %s: reset: %w", b.scope, err)
	}
	return nil
}

// seconds turns the database's remaining window into a Retry-After, never
// below a second.
func seconds(remaining float64) time.Duration {
	return max(time.Duration(remaining*float64(time.Second)), time.Second)
}
