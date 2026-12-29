package mysqlstore

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
)

// recentSessions are the account's sign-ins, keep aside, that may hold a
// living access token; see pgstore. The read locks, so it sees what was
// committed before the account was held and not this transaction's snapshot.
func (s *Store) recentSessions(ctx context.Context, tx *sql.Tx, userID int64, keep uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT family_id FROM refresh_tokens
		 WHERE user_id = ? AND family_id <> ? AND created_at > NOW(6) - INTERVAL ? MICROSECOND FOR SHARE`,
		userID, keep.String(), s.listing.Lifetime.Microseconds())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []uuid.UUID
	seen := map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if !seen[id] {
			seen[id], ids = true, append(ids, id)
		}
	}
	return ids, rows.Err()
}

// listSessions sees to it that the platform has been told of them.
func (s *Store) listSessions(ctx context.Context, tx *sql.Tx, userID int64, keep uuid.UUID) error {
	ids, err := s.recentSessions(ctx, tx, userID, keep)
	if err != nil {
		return err
	}
	return s.listing.Tell(ctx, ids)
}
