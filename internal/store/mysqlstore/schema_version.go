package mysqlstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/go-sql-driver/mysql"
)

const noSuchTable = 1146

// SchemaVersion implements store.Store.
func (s *Store) SchemaVersion(ctx context.Context) (uint, bool, error) {
	var (
		version int64
		dirty   bool
	)
	err := s.db.QueryRowContext(ctx, "SELECT version, dirty FROM schema_migrations LIMIT 1").Scan(&version, &dirty)
	var myErr *mysql.MySQLError
	if errors.Is(err, sql.ErrNoRows) || errors.As(err, &myErr) && myErr.Number == noSuchTable {
		return 0, false, nil
	}
	return uint(max(version, 0)), dirty, err
}
