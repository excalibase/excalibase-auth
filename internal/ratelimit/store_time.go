package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrStoreBusy means every connection of this replica's pool stayed in use:
	// this call could not be counted, which says nothing about the store.
	ErrStoreBusy = errors.New("ratelimit: no free store connection")
	// ErrOutOfTime means the request has used its allowance of waiting for the
	// store before the store's own limit was reached.
	ErrOutOfTime = errors.New("ratelimit: request's store time used up")
)

const (
	// requestStoreTime is what one request may wait for the store in all.
	requestStoreTime = 800 * time.Millisecond
	// writeFloor is what a charge or clear may still wait once the allowance is
	// gone, so that a slow store does not leave failures uncounted.
	writeFloor = 100 * time.Millisecond
)

type storeTimeKey struct{}

// WithStoreTime gives the store calls made under ctx one shared allowance.
func WithStoreTime(ctx context.Context) context.Context {
	left := &atomic.Int64{}
	left.Store(int64(requestStoreTime))
	return context.WithValue(ctx, storeTimeKey{}, left)
}

// StoreTime identifies the allowance ctx carries, nil if it has none.
func StoreTime(ctx context.Context) any {
	left, ok := ctx.Value(storeTimeKey{}).(*atomic.Int64)
	if !ok {
		return nil
	}
	return left
}

// timed runs step under the store's limit, or what is left of the request's
// allowance if that is less.
func timed(ctx context.Context, floor time.Duration, step func(context.Context) error) error {
	limit := storeTimeout
	left, ok := ctx.Value(storeTimeKey{}).(*atomic.Int64)
	if ok {
		limit = min(limit, max(time.Duration(left.Load()), floor))
	}
	if limit <= 0 {
		return ErrOutOfTime
	}
	stepCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	start := time.Now()
	err := step(stepCtx)
	if ok {
		left.Add(-int64(time.Since(start)))
	}
	if err != nil && limit < storeTimeout && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrOutOfTime, err)
	}
	return err
}

// onConn waits for a connection and then runs query on it, each under its own
// limit, so a full pool is told apart from a store that does not answer.
func (p *Postgres) onConn(ctx context.Context, floor time.Duration, query func(context.Context, *pgxpool.Conn) error) error {
	var conn *pgxpool.Conn
	err := timed(ctx, floor, func(waitCtx context.Context) (err error) {
		conn, err = p.pool.Acquire(waitCtx)
		return err
	})
	if err != nil {
		// Connections in use are being answered or will fail on their own; only a
		// pool that cannot even connect says the store is gone.
		if stat := p.pool.Stat(); ctx.Err() == nil && stat.AcquiredConns() >= stat.MaxConns() {
			return fmt.Errorf("%w: %w", ErrStoreBusy, err)
		}
		return err
	}
	defer conn.Release()
	return timed(ctx, floor, func(queryCtx context.Context) error { return query(queryCtx, conn) })
}
