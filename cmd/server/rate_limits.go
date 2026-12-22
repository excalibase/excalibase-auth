package main

import (
	"context"
	"errors"
	"time"

	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/deadpeer"
	custommw "github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/jackc/pgx/v5/pgxpool"
)

// rateLimitSweepEvery is how often ended windows are deleted from the shared
// table. Every replica sweeps; batches keep each delete short.
const rateLimitSweepEvery = 10 * time.Minute

// noStop is the stop for the in-process limiter, which owns nothing to close.
func noStop() {
	// nothing to release
}

var errRateLimitDSN = errors.New("RATE_LIMIT_DATABASE_URL is not a valid Postgres connection string")

// newRateLimits builds the credential limits: one budget shared by every
// replica when RATE_LIMIT_DATABASE_URL names the store, else counted in
// process. The returned stop ends the sweeper and closes the pool.
func newRateLimits(ctx context.Context, settings config.RateLimit, logf func(string, ...any)) (*custommw.RateLimits, func(), error) {
	limits := custommw.RateLimitConfigFrom(settings)
	if settings.DatabaseURL == "" {
		logf("WARNING: RATE_LIMIT_DATABASE_URL is not set, so rate limits are counted per replica: " +
			"N replicas allow a client N times every limit. Set it whenever more than one replica runs.")
		return custommw.NewRateLimits(limits), noStop, nil
	}
	poolConfig, err := rateLimitPoolConfig(settings.DatabaseURL)
	if err != nil {
		return nil, nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, nil, errRateLimitDSN
	}
	store := ratelimit.NewPostgres(pool)
	if err := store.Check(ctx); err != nil {
		logf("auth.rate_limit.store_check_failed cause=%s: credential endpoints answer 503 until the shared store answers", ratelimit.Cause(err))
	} else {
		logf("rate limits are shared through Postgres")
	}
	sweepCtx, cancel := context.WithCancel(ctx)
	go sweepRateLimits(sweepCtx, store, rateLimitSweepEvery, logf)
	stop := func() {
		cancel()
		pool.Close()
	}
	return custommw.NewRateLimitsFrom(limits, store.Budget), stop, nil
}

// rateLimitPoolConfig is the pool config of the shared store. The parse error
// is dropped: it would echo the connection string.
func rateLimitPoolConfig(databaseURL string) (*pgxpool.Config, error) {
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errRateLimitDSN
	}
	// No statement timeout covers a connect the pool carries on with after its
	// request gave up, so the socket itself has to give up.
	poolConfig.ConnConfig.DialFunc = deadpeer.DialContext
	return poolConfig, nil
}

func sweepRateLimits(ctx context.Context, store *ratelimit.Postgres, every time.Duration, logf func(string, ...any)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := store.Sweep(ctx); err != nil {
				logf("auth.rate_limit.sweep_failed cause=%s", ratelimit.Cause(err))
			}
		}
	}
}
