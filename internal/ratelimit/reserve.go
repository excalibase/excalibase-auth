package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Check is one password check Reserve admitted. It holds a place until one of
// its methods is called, once.
type Check interface {
	// Wrong counts a failure.
	Wrong(ctx context.Context) error
	// Right clears the key's failures.
	Right(ctx context.Context) error
	// Unknown counts nothing: no password was found to be right or wrong.
	Unknown(ctx context.Context) error
}

// Admission is Reserve's answer. Check is set when the check may run. Else
// Busy means checks still running hold what is left, so it is worth asking
// again, and otherwise failures used the budget up until RetryAfter.
type Admission struct {
	Check      Check
	Busy       bool
	RetryAfter time.Duration
}

const (
	// checkLease is how long a place is held if nothing gives it back, as when
	// the process stops mid-check.
	checkLease = 30 * time.Second
	// lateReleaseTimeout is what the second try at a release may take.
	lateReleaseTimeout = 2 * time.Second
	// maxPlaces bounds the rows one Reserve reads, whatever the limit.
	maxPlaces = 64

	placeScope = ".running"

	// The lock makes replicas take places for one key one at a time.
	lockKeySQL = `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`

	// One statement, so failures and places are read at the same instant.
	reserveSQL = `WITH failed AS (
  SELECT hits, EXTRACT(EPOCH FROM expires_at - now())::float8 AS remaining FROM shared_rate_limits
  WHERE key = $1 AND expires_at > now()
), busy AS (
  SELECT key FROM shared_rate_limits WHERE key = ANY($2) AND expires_at > now()
), taken AS (
  INSERT INTO shared_rate_limits AS c (key, hits, window_start, expires_at)
  SELECT place, 1, now(), now() + make_interval(secs => $4) FROM unnest($2::text[]) AS place
  WHERE place NOT IN (SELECT key FROM busy)
    AND COALESCE((SELECT hits FROM failed), 0) + (SELECT count(*) FROM busy) < $3
  LIMIT 1
  ON CONFLICT (key) DO UPDATE SET hits = 1, window_start = EXCLUDED.window_start, expires_at = EXCLUDED.expires_at
  RETURNING key, window_start
)
SELECT COALESCE((SELECT hits FROM failed), 0), COALESCE((SELECT remaining FROM failed), 0),
  (SELECT key FROM taken), (SELECT window_start FROM taken)`

	releaseSQL = `DELETE FROM shared_rate_limits WHERE key = $1 AND window_start = $2`
)

// Reserve takes a place for one check of key. Failures plus places held never
// exceed the limit, across every replica.
func (b *sharedBudget) Reserve(ctx context.Context, key string) (Admission, error) {
	if b.spendsNothing() {
		return Admission{RetryAfter: b.refusal().RetryAfter}, nil
	}
	places := make([]string, min(b.limit, maxPlaces))
	for i := range places {
		places[i] = StoredKey(b.scope+placeScope, key+"|"+strconv.Itoa(i))
	}
	failures := StoredKey(b.scope, key)
	var (
		failed    int
		remaining float64
		place     *string
		takenAt   *time.Time
	)
	batch := &pgx.Batch{}
	batch.Queue(lockKeySQL, failures)
	batch.Queue(reserveSQL, failures, places, b.limit, checkLease.Seconds()).QueryRow(func(row pgx.Row) error {
		return row.Scan(&failed, &remaining, &place, &takenAt)
	})
	// Closing runs the batch as one transaction, which the lock lasts for.
	err := b.store.onConn(ctx, writeFloor, func(ctx context.Context, conn *pgxpool.Conn) error {
		return conn.SendBatch(ctx, batch).Close()
	})
	if err != nil {
		return Admission{}, fmt.Errorf("ratelimit: %s: reserve: %w", b.scope, err)
	}
	switch {
	case failed >= b.limit:
		return Admission{RetryAfter: seconds(remaining)}, nil
	case place == nil || takenAt == nil:
		return Admission{Busy: true}, nil
	}
	return Admission{Check: &sharedCheck{budget: b, key: key, place: *place, takenAt: *takenAt}}, nil
}

type sharedCheck struct {
	budget     *sharedBudget
	key, place string
	takenAt    time.Time
}

// Wrong counts before it gives the place back; a failure that cannot be
// counted keeps the place until its lease ends.
func (c *sharedCheck) Wrong(ctx context.Context) error {
	if _, err := c.budget.Allow(ctx, c.key); err != nil {
		return err
	}
	return c.Unknown(ctx)
}

func (c *sharedCheck) Right(ctx context.Context) error {
	return errors.Join(c.budget.Reset(ctx, c.key), c.Unknown(ctx))
}

func (c *sharedCheck) Unknown(ctx context.Context) error {
	if err := c.budget.store.write(ctx, releaseSQL, c.place, c.takenAt); err != nil {
		go c.releaseLate()
		return fmt.Errorf("ratelimit: %s: release: %w", c.budget.scope, err)
	}
	return nil
}

// releaseLate tries once more, with more time and nobody waiting: a place left
// behind is held until its lease ends.
func (c *sharedCheck) releaseLate() {
	ctx, cancel := context.WithTimeout(context.Background(), lateReleaseTimeout)
	defer cancel()
	// A second failure is left to the lease.
	_, _ = c.budget.store.pool.Exec(ctx, releaseSQL, c.place, c.takenAt)
}
