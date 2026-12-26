package pgstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const undefinedTableState = "42P01"

// SchemaVersion implements store.Store. The table is the one the migrations
// write: its name, dot included, lies in the auth schema.
func (s *Store) SchemaVersion(ctx context.Context) (uint, bool, error) {
	var (
		version int64
		dirty   bool
	)
	err := s.pool.QueryRow(ctx, `SELECT version, dirty FROM auth."auth.schema_migrations" LIMIT 1`).Scan(&version, &dirty)
	var pgErr *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pgErr) && pgErr.Code == undefinedTableState {
		return 0, false, nil
	}
	return uint(max(version, 0)), dirty, err
}
