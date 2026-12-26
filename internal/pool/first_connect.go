package pool

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"runtime/debug"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/store"
	"github.com/go-sql-driver/mysql"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5/pgxpool"
)

// open runs one attempt per project at a time, and callers that arrive while it
// runs share its outcome. The attempt is not cancelled with the caller that
// started it: a migration cut off halfway would fail for everyone.
func (m *Manager) open(ctx context.Context, orgSlug, projectID string) (store.Store, error) {
	done := m.opening.DoChan(projectID, func() (_ any, err error) {
		// DoChan re-panics on a goroutine of its own, which would end the process.
		defer recoverConnect(projectID, &err)
		return m.createStore(context.WithoutCancel(ctx), orgSlug, projectID)
	})
	select {
	case <-ctx.Done():
		return nil, transient(ctx.Err())
	case result := <-done:
		if result.Err != nil {
			return nil, result.Err
		}
		return result.Val.(store.Store), nil
	}
}

// recoverConnect turns a panic into a failed attempt. The panic value can carry
// a connection string, so only its type is logged, with the stack.
func recoverConnect(projectID string, err *error) {
	cause := recover()
	if cause == nil {
		return
	}
	log.Printf("ERROR: panic while connecting project %s (%T)\n%s", projectID, cause, debug.Stack())
	*err = fmt.Errorf("connect project %s: panic", projectID)
}

// causedByOutage also looks inside the migration library's errors, which keep
// their cause where errors.Is does not reach.
func causedByOutage(err error) bool {
	if store.IsDown(err) {
		return true
	}
	var byValue database.Error
	if errors.As(err, &byValue) {
		return causedByOutage(byValue.OrigErr)
	}
	var byPointer *database.Error
	return errors.As(err, &byPointer) && causedByOutage(byPointer.OrigErr)
}

// migrationOutage decides what a failed migration means. It is an outage when
// the error says so or the database no longer answers; the store is then not
// kept, so that the next request migrates again. Any other failure is logged
// and the project is served with the schema it has.
func migrationOutage(projectID string, err error, answers func() bool) error {
	if causedByOutage(err) || !answers() {
		return fmt.Errorf("%w: migrate %s: %w", store.ErrUnavailable, projectID, err)
	}
	countMigrationFailure(projectID, err)
	return nil
}

// countDirty names a project whose sign-in tables are half migrated.
func countDirty(projectID string, version uint) {
	log.Printf("auth.migrate.dirty project=%s version=%d", projectID, version)
	metrics.MigrationFailures.WithLabelValues("dirty").Inc()
}

// countMigrationFailure makes a project left on old tables visible to staff. A
// dirty version is a half-finished migration that only a person can finish.
func countMigrationFailure(projectID string, err error) {
	var dirty migrate.ErrDirty
	if !errors.As(err, &dirty) {
		metrics.MigrationFailures.WithLabelValues("other").Inc()
		return
	}
	countDirty(projectID, uint(max(dirty.Version, 0)))
}

func poolAnswers(ctx context.Context, pool *pgxpool.Pool) bool {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	return pool.Ping(ctx) == nil
}

func mysqlAnswers(ctx context.Context, config *mysql.Config) bool {
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return false
	}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	return db.PingContext(ctx) == nil
}
