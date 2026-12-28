package pgstore

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// recentSessions are the account's sign-ins, keep aside, that may hold a
// living access token: those given a token within the listing's lifetime,
// ended or not, so a repeat lists them again. The caller holds the account.
func (s *Store) recentSessions(ctx context.Context, tx pgx.Tx, userID int64, keep uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx,
		`SELECT DISTINCT family_id FROM auth.refresh_tokens
		 WHERE user_id = $1 AND family_id <> $2 AND created_at > NOW() - make_interval(secs => $3)`,
		userID, keep, s.listing.Lifetime.Seconds())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// listSessions sees to it that the platform has been told of them.
func (s *Store) listSessions(ctx context.Context, tx pgx.Tx, userID int64, keep uuid.UUID) error {
	ids, err := s.recentSessions(ctx, tx, userID, keep)
	if err != nil {
		return err
	}
	return s.listing.Tell(ctx, ids)
}
