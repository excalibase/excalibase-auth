// Package pgstore keeps a Postgres project's end users in its auth schema.
// Connections carry search_path=auth.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/excalibase/auth/internal/domain"
	"github.com/excalibase/auth/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store is store.Store over a pgx pool.
type Store struct {
	// listing is told of the sign-ins an ending ends.
	listing store.SessionListing
	pool    *pgxpool.Pool
}

var _ store.Store = (*Store)(nil)

// New wraps a pool whose connections reach the project's auth schema.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Pool is the underlying pool, for tests that read the database directly.
func (s *Store) Pool() *pgxpool.Pool {
	return s.pool
}

// SetSessionListing sets who is told of ended sign-ins.
func (s *Store) SetSessionListing(listing store.SessionListing) { s.listing = listing }

// Close closes the pool; borrowed connections are waited for.
func (s *Store) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// sameAddress matches $1 in any spelling of its ASCII letters. The first half
// uses the index on lower(email); the second, under the C collation, keeps
// Unicode folding (the Kelvin sign, dotted I) from joining two addresses.
const sameAddress = `lower(email) = lower($1::text) AND lower(email COLLATE "C") = lower($1::text COLLATE "C")`

// holdAddress makes whoever creates or moves an account to an address, in any
// spelling, wait for the one before. Taken first in its transaction.
func holdAddress(ctx context.Context, tx pgx.Tx, email string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('excalibase.auth.address:' || $1::text, 0))",
		store.AddressKey(email))
	return err
}

// InsertUser creates the account unless the address, in any spelling, is taken.
func (s *Store) InsertUser(ctx context.Context, email, passwordHash, fullName string) (int64, bool, error) {
	var id int64
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := holdAddress(ctx, tx, email); err != nil {
			return err
		}
		return tx.QueryRow(ctx, insertUser, email, passwordHash, fullName, store.EmailProvider, store.AddressKey(email)).Scan(&id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

const insertUser = `INSERT INTO auth.users (email, password, full_name, role, enabled, created_at, updated_at)
	SELECT $1::text, $2, $3, 'user', true, NOW(), NOW()
	WHERE NOT EXISTS (SELECT 1 FROM auth.identities WHERE provider = $4 AND subject = $5)
	AND NOT EXISTS (SELECT 1 FROM auth.users WHERE ` + sameAddress + `)
	ON CONFLICT (email) DO NOTHING RETURNING id`

func (s *Store) ReplaceUnverified(ctx context.Context, email, passwordHash, fullName string) (userID int64, name string, err error) {
	err = s.listing.Ending(ctx, func(ctx context.Context) error {
		userID, name, err = s.replaceUnverified(ctx, email, passwordHash, fullName)
		return err
	})
	return userID, name, err
}

func (s *Store) replaceUnverified(ctx context.Context, email, passwordHash, fullName string) (int64, string, error) {
	var account store.Account
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var err error
		if account, err = accountBySpelling(ctx, tx, email, " FOR UPDATE"); err != nil {
			return err
		}
		if account.EmailVerified {
			return store.ErrNotFound
		}
		if _, err := tx.Exec(ctx, "UPDATE auth.users SET password = $2, full_name = $3, updated_at = NOW() WHERE id = $1",
			account.ID, passwordHash, fullName); err != nil {
			return err
		}
		// With the password, so the old one's sessions never outlive it.
		return s.endSessionsAndLinks(ctx, tx, account.ID)
	})
	if err != nil {
		return 0, "", err
	}
	return account.ID, account.Email, nil
}

// accountBySpelling is the account of exactly this address, else the only one
// with it in another spelling; two such are nobody.
func accountBySpelling(ctx context.Context, db querier, email, lock string) (store.Account, error) {
	rows, err := db.Query(ctx, "SELECT "+accountColumns+", email = $1::text FROM auth.users WHERE "+sameAddress+
		" ORDER BY email = $1::text DESC, id LIMIT 2"+lock, email)
	if err != nil {
		return store.Account{}, err
	}
	defer rows.Close()
	var matches []store.SpelledAccount
	for rows.Next() {
		var match store.SpelledAccount
		if err := rows.Scan(append(accountFields(&match.Account), &match.Exact)...); err != nil {
			return store.Account{}, err
		}
		matches = append(matches, match)
	}
	if err := rows.Err(); err != nil {
		return store.Account{}, err
	}
	return store.PickSpelled(matches)
}

// AccountByEmail takes the exact address, else the single one in another spelling.
func (s *Store) AccountByEmail(ctx context.Context, email string) (store.Account, error) {
	return accountBySpelling(ctx, s.pool, email, "")
}

// accountColumns reads an account; a provider-made account has no password.
const accountColumns = "id, COALESCE(email, ''), COALESCE(password, ''), full_name, role, allowed_roles, enabled, email_verified, is_guest"

// accountFields are the scan targets of accountColumns, in order.
func accountFields(account *store.Account) []any {
	return []any{&account.ID, &account.Email, &account.PasswordHash, &account.FullName, &account.Role,
		&account.AllowedRoles, &account.Enabled, &account.EmailVerified, &account.IsGuest}
}

func scanAccount(row pgx.Row) (store.Account, error) {
	var account store.Account
	err := row.Scan(accountFields(&account)...)
	return account, notFound(err)
}

func (s *Store) AccountByID(ctx context.Context, id int64) (store.Account, error) {
	return scanAccount(s.pool.QueryRow(ctx, "SELECT "+accountColumns+" FROM auth.users WHERE id = $1", id))
}

func (s *Store) TouchLastLogin(ctx context.Context, userID int64) error {
	_, err := s.pool.Exec(ctx, "UPDATE users SET last_login_at = NOW() WHERE id = $1", userID)
	return err
}

func (s *Store) MarkVerified(ctx context.Context, userID int64, keepPassword bool, replacement string) (address string, err error) {
	err = s.listing.Ending(ctx, func(ctx context.Context) error {
		address, err = s.proveAddress(ctx, userID, keepPassword, replacement)
		return err
	})
	return address, err
}

func (s *Store) proveAddress(ctx context.Context, userID int64, keepPassword bool, replacement string) (string, error) {
	var address string
	err := s.inTx(ctx, func(tx pgx.Tx) (err error) {
		address, err = s.markVerified(ctx, tx, userID, keepPassword, replacement)
		return err
	})
	return address, err
}

func (s *Store) markVerified(ctx context.Context, tx pgx.Tx, userID int64, keepPassword bool, replacement string) (string, error) {
	var address string
	if err := tx.QueryRow(ctx,
		`UPDATE auth.users SET email_verified = true, email_verified_at = NOW(), updated_at = NOW(),
		        password = CASE WHEN $2 THEN password ELSE $3 END
		 WHERE id = $1 RETURNING COALESCE(email, '')`,
		userID, keepPassword, replacement,
	).Scan(&address); err != nil {
		return "", notFound(err)
	}
	if _, err := tx.Exec(ctx,
		"UPDATE auth.refresh_tokens SET revoked = true WHERE user_id = $1 AND revoked = false", userID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, endChangesQuery, userID); err != nil {
		return "", err
	}
	return address, s.listSessions(ctx, tx, userID, uuid.Nil)
}

func (s *Store) VerifyByLink(ctx context.Context, rowID, userID int64, keepPassword bool, replacement string) (address string, claimed bool, err error) {
	err = s.listing.Ending(ctx, func(ctx context.Context) error {
		address, claimed, err = s.verifyByLink(ctx, rowID, userID, keepPassword, replacement)
		return err
	})
	return address, claimed, err
}

func (s *Store) verifyByLink(ctx context.Context, rowID, userID int64, keepPassword bool, replacement string) (string, bool, error) {
	var address string
	claimed, err := s.spendLink(ctx, store.EmailVerification, userID, rowID, func(tx pgx.Tx) (err error) {
		address, err = s.markVerified(ctx, tx, userID, keepPassword, replacement)
		return err
	})
	return address, claimed, err
}

func (s *Store) ResetPasswordByLink(ctx context.Context, rowID, userID int64, passwordHash string) (claimed bool, err error) {
	err = s.listing.Ending(ctx, func(ctx context.Context) error {
		claimed, err = s.resetPasswordByLink(ctx, rowID, userID, passwordHash)
		return err
	})
	return claimed, err
}

func (s *Store) resetPasswordByLink(ctx context.Context, rowID, userID int64, passwordHash string) (bool, error) {
	return s.spendLink(ctx, store.PasswordReset, userID, rowID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			"UPDATE auth.users SET password = $1, updated_at = NOW() WHERE id = $2", passwordHash, userID); err != nil {
			return err
		}
		return s.endSessionsAndLinks(ctx, tx, userID)
	})
}

// spendLink consumes a link row and applies what it stands for, or neither.
func (s *Store) spendLink(ctx context.Context, kind store.TokenKind, userID, rowID int64, apply func(pgx.Tx) error) (bool, error) {
	queries, err := queriesFor(kind)
	if err != nil {
		return false, err
	}
	claimed := false
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, holdAccount, userID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, queries.consume, rowID)
		if err != nil || tag.RowsAffected() != 1 {
			return err
		}
		claimed = true
		return apply(tx)
	})
	return claimed && err == nil, err
}

func (s *Store) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", store.ErrUnavailable, err)
	}
	defer tx.Rollback(ctx)
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ListUsers(ctx context.Context, limit, offset int) ([]domain.ManagedUser, error) {
	rows, err := s.pool.Query(ctx,
		"SELECT "+managedUserColumns+" FROM auth.users ORDER BY id LIMIT $1 OFFSET $2", limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := make([]domain.ManagedUser, 0)
	for rows.Next() {
		user, err := scanManagedUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

const managedUserColumns = "id, COALESCE(email, ''), role, allowed_roles, enabled, email_verified, is_guest"

func scanManagedUser(row pgx.Row) (domain.ManagedUser, error) {
	var user domain.ManagedUser
	err := row.Scan(&user.ID, &user.Email, &user.Role, &user.AllowedRoles, &user.Enabled, &user.EmailVerified, &user.IsGuest)
	if user.AllowedRoles == nil {
		user.AllowedRoles = []string{user.Role}
	}
	return user, err
}

func (s *Store) ApplyRoleChange(ctx context.Context, change store.RoleChange) (user domain.ManagedUser, err error) {
	err = s.listing.Ending(ctx, func(ctx context.Context) error {
		user, err = s.applyRoleChange(ctx, change)
		return err
	})
	return user, err
}

func (s *Store) applyRoleChange(ctx context.Context, change store.RoleChange) (domain.ManagedUser, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.ManagedUser{}, err
	}
	defer tx.Rollback(ctx)

	before, err := scanManagedUser(tx.QueryRow(ctx,
		"SELECT "+managedUserColumns+" FROM auth.users WHERE id = $1 FOR UPDATE", change.UserID))
	if err != nil {
		return domain.ManagedUser{}, notFound(err)
	}
	statements := []struct {
		sql  string
		args []any
	}{
		{`UPDATE auth.users SET role = $2, allowed_roles = $3, updated_at = NOW() WHERE id = $1`,
			[]any{change.UserID, change.Role, change.Stored}},
		{`UPDATE auth.refresh_tokens SET revoked = true WHERE user_id = $1 AND revoked = false`,
			[]any{change.UserID}},
		{endChangesQuery, []any{change.UserID}},
		{`INSERT INTO auth.role_changes (user_id, old_role, new_role, old_allowed_roles, new_allowed_roles, actor)
		  VALUES ($1, $2, $3, $4, $5, $6)`,
			[]any{change.UserID, before.Role, change.Role, before.AllowedRoles, change.Allowed, change.Actor}},
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			return domain.ManagedUser{}, err
		}
	}
	if err := s.listSessions(ctx, tx, change.UserID, uuid.Nil); err != nil {
		return domain.ManagedUser{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.ManagedUser{}, err
	}
	after := before
	after.Role, after.AllowedRoles = change.Role, change.Allowed
	return after, nil
}

// InsertRefreshToken holds the account's row while it writes, so a new
// password either sees this session and ends it, or is seen here first.
func (s *Store) InsertRefreshToken(ctx context.Context, hash string, userID int64, session store.RefreshSession) error {
	tag, err := s.pool.Exec(ctx, insertSessionToken,
		hash, session.FamilyID, userID, session.Expiry, authTime(session), store.LevelOf(session.AAL), store.JoinAMR(session.AMR),
		session.PasswordHash,
	)
	switch {
	case err != nil || tag.RowsAffected() > 0:
		return err
	case session.PasswordHash != "":
		return store.ErrPasswordChanged
	}
	return store.ErrNotFound
}

const insertSessionToken = `INSERT INTO auth.refresh_tokens (token_hash, family_id, user_id, expiry_date, last_auth_at, aal, amr, created_at, revoked)
	SELECT $1, $2, u.id, $4, $5, $6, $7, NOW(), false FROM auth.users u
	WHERE u.id = $3 AND ($8 = '' OR u.password = $8)
	FOR SHARE OF u`

// holdAccountOfToken makes a new password wait for the rotation, and the
// rotation for a new password, before either touches the sessions.
const holdAccountOfToken = `SELECT 1 FROM auth.users u JOIN auth.refresh_tokens t ON t.user_id = u.id
	WHERE t.token_hash = $1 FOR SHARE OF u`

const insertRefreshToken = `INSERT INTO auth.refresh_tokens (token_hash, family_id, user_id, expiry_date, last_auth_at, aal, amr, created_at, revoked)
	VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), false)`

// authTime is the session's sign-in time, NULL when it predates the column.
func authTime(session store.RefreshSession) *time.Time {
	if session.AuthTime.IsZero() {
		return nil
	}
	return &session.AuthTime
}

// RotateRefreshToken revokes the live token in one statement, so of two
// concurrent uses exactly one gets a row back.
func (s *Store) RotateRefreshToken(ctx context.Context, presented, successor string, accept func(store.Account) error) (store.Account, store.RefreshSession, error) {
	return s.rotate(ctx, presented, successor, func(account store.Account, _ *store.RefreshSession) error {
		return accept(account)
	})
}

func (s *Store) ElevateRefreshToken(ctx context.Context, userID int64, presented, successor, method string) (store.Account, store.RefreshSession, error) {
	return s.rotate(ctx, presented, successor, func(account store.Account, session *store.RefreshSession) error {
		if account.ID != userID {
			return store.ErrNotFound
		}
		session.AAL = store.AAL2
		session.AMR = store.WithMethod(session.AMR, method)
		return nil
	})
}

// rotate spends the live token and stores its successor in the session that
// shape leaves; shape's error rolls everything back.
func (s *Store) rotate(ctx context.Context, presented, successor string, shape func(store.Account, *store.RefreshSession) error) (store.Account, store.RefreshSession, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return store.Account{}, store.RefreshSession{}, fmt.Errorf("%w: %w", store.ErrUnavailable, err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, holdAccountOfToken, presented); err != nil {
		return store.Account{}, store.RefreshSession{}, err
	}

	var (
		userID   int64
		session  store.RefreshSession
		signedIn *time.Time
		amr      string
	)
	if err := tx.QueryRow(ctx,
		`UPDATE auth.refresh_tokens SET revoked = true
		 WHERE token_hash = $1 AND revoked = false AND expiry_date > NOW()
		 RETURNING user_id, family_id, expiry_date, last_auth_at, aal, amr`,
		presented,
	).Scan(&userID, &session.FamilyID, &session.Expiry, &signedIn, &session.AAL, &amr); err != nil {
		return store.Account{}, store.RefreshSession{}, notFound(err)
	}
	if signedIn != nil {
		session.AuthTime = *signedIn
	}
	session.AMR = store.SplitAMR(amr)
	account, err := scanAccount(tx.QueryRow(ctx, "SELECT "+accountColumns+" FROM auth.users WHERE id = $1", userID))
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, store.RefreshSession{}, store.ErrNoAccount
	}
	if err != nil {
		return store.Account{}, store.RefreshSession{}, err
	}
	account.PasswordHash = ""
	if err := shape(account, &session); err != nil {
		return store.Account{}, store.RefreshSession{}, err
	}
	if _, err := tx.Exec(ctx, insertRefreshToken, successor, session.FamilyID, userID, session.Expiry, signedIn,
		store.LevelOf(session.AAL), store.JoinAMR(session.AMR)); err != nil {
		return store.Account{}, store.RefreshSession{}, err
	}
	return account, session, tx.Commit(ctx)
}

// LiveSuccessor counts the age by the database's clock, which every replica shares.
func (s *Store) LiveSuccessor(ctx context.Context, hash string, within time.Duration) (int64, store.RefreshSession, error) {
	var (
		userID   int64
		session  store.RefreshSession
		signedIn *time.Time
		amr      string
	)
	err := s.pool.QueryRow(ctx,
		`SELECT user_id, family_id, expiry_date, last_auth_at, aal, amr FROM auth.refresh_tokens
		 WHERE token_hash = $1 AND revoked = false AND expiry_date > NOW()
		 AND created_at > NOW() - make_interval(secs => $2)`,
		hash, within.Seconds(),
	).Scan(&userID, &session.FamilyID, &session.Expiry, &signedIn, &session.AAL, &amr)
	if signedIn != nil {
		session.AuthTime = *signedIn
	}
	session.AMR = store.SplitAMR(amr)
	return userID, session, notFound(err)
}

func (s *Store) RefreshTokenState(ctx context.Context, hash string) (store.RefreshState, error) {
	var state store.RefreshState
	err := s.pool.QueryRow(ctx,
		"SELECT revoked, family_id, user_id FROM auth.refresh_tokens WHERE token_hash = $1", hash,
	).Scan(&state.Revoked, &state.FamilyID, &state.UserID)
	return state, notFound(err)
}

func (s *Store) SessionLive(ctx context.Context, familyID uuid.UUID) (bool, error) {
	var live bool
	err := s.pool.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM auth.refresh_tokens WHERE family_id = $1 AND revoked = false)", familyID,
	).Scan(&live)
	return live, err
}

// Whatever ends a session holds its account's row first, as whatever saves one
// does: a rotation under way finishes first and is ended with the rest.
const (
	holdAccount       = `SELECT 1 FROM auth.users WHERE id = $1 FOR NO KEY UPDATE`
	holdFamilyAccount = `SELECT 1 FROM auth.users WHERE id IN (SELECT user_id FROM auth.refresh_tokens WHERE family_id = $1) FOR NO KEY UPDATE`
	holdTokenAccount  = `SELECT 1 FROM auth.users WHERE id IN (SELECT user_id FROM auth.refresh_tokens WHERE token_hash = $1) FOR NO KEY UPDATE`
)

// endHeld runs one revoking statement with the account held.
func (s *Store) endHeld(ctx context.Context, hold string, key any, revoke string, args ...any) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, hold, key); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, revoke, args...)
		return err
	})
}

func (s *Store) RevokeRefreshFamily(ctx context.Context, familyID uuid.UUID) error {
	ctx, done := store.Detached(ctx)
	defer done()
	err := s.endHeld(ctx, holdFamilyAccount, familyID,
		"UPDATE auth.refresh_tokens SET revoked = true WHERE family_id = $1 AND revoked = false", familyID)
	if err == nil {
		s.listing.TellAfter(ctx, []uuid.UUID{familyID})
	}
	return err
}

// RevokeRefreshToken ends the token's session: its successors, if it was
// rotated meanwhile, go with it.
func (s *Store) RevokeRefreshToken(ctx context.Context, hash string) error {
	ctx, done := store.Detached(ctx)
	defer done()
	var ended []uuid.UUID
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, holdTokenAccount, hash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`UPDATE auth.refresh_tokens SET revoked = true
			 WHERE family_id = (SELECT family_id FROM auth.refresh_tokens WHERE token_hash = $1) AND revoked = false`,
			hash); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT family_id FROM auth.refresh_tokens WHERE token_hash = $1", hash)
		if err != nil {
			return err
		}
		ended, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err == nil {
		s.listing.TellAfter(ctx, ended)
	}
	return err
}

// RevokeUserRefreshTokens also ends the links the account has in flight, which
// a session it no longer holds may have started.
func (s *Store) RevokeUserRefreshTokens(ctx context.Context, userID int64) error {
	return s.listing.Ending(ctx, func(ctx context.Context) error {
		return s.inTx(ctx, func(tx pgx.Tx) error { return s.endSessionsAndLinks(ctx, tx, userID) })
	})
}

func (s *Store) endSessionsAndLinks(ctx context.Context, tx pgx.Tx, userID int64) error {
	for _, statement := range []string{
		holdAccount,
		"UPDATE auth.refresh_tokens SET revoked = true WHERE user_id = $1 AND revoked = false",
		"DELETE FROM auth.flow_states WHERE link_user_id = $1",
		"DELETE FROM auth.auth_codes WHERE user_id = $1 AND link_provider IS NOT NULL",
		"UPDATE auth.email_otps SET consumed_at = NOW() WHERE link_user_id = $1 AND consumed_at IS NULL",
		endChangesQuery,
	} {
		if _, err := tx.Exec(ctx, statement, userID); err != nil {
			return err
		}
	}
	return s.listSessions(ctx, tx, userID, uuid.Nil)
}

// tokenQueries are literals per table, so no identifier is ever interpolated.
type tokenQueries struct {
	insert, selectByHash, consume, invalidate string
}

var tokenTables = map[store.TokenKind]tokenQueries{
	store.EmailVerification: {
		insert: `INSERT INTO auth.email_verification_tokens (token_hash, user_id, expires_at, confirms_password, created_at)
		         VALUES ($1, $2, $3, $4, NOW())`,
		selectByHash: `SELECT id, user_id, token_hash, confirms_password FROM auth.email_verification_tokens
		               WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()`,
		consume:    `UPDATE auth.email_verification_tokens SET consumed_at = NOW() WHERE id = $1 AND consumed_at IS NULL`,
		invalidate: `UPDATE auth.email_verification_tokens SET consumed_at = NOW() WHERE user_id = $1 AND consumed_at IS NULL`,
	},
	store.PasswordReset: {
		insert: `INSERT INTO auth.password_reset_tokens (token_hash, user_id, expires_at, created_at)
		         VALUES ($1, $2, $3, NOW())`,
		selectByHash: `SELECT id, user_id, token_hash, false FROM auth.password_reset_tokens
		               WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()`,
		consume:    `UPDATE auth.password_reset_tokens SET consumed_at = NOW() WHERE id = $1 AND consumed_at IS NULL`,
		invalidate: `UPDATE auth.password_reset_tokens SET consumed_at = NOW() WHERE user_id = $1 AND consumed_at IS NULL`,
	},
}

var errUnknownTokenKind = errors.New("unknown token kind")

func queriesFor(kind store.TokenKind) (tokenQueries, error) {
	queries, ok := tokenTables[kind]
	if !ok {
		return tokenQueries{}, errUnknownTokenKind
	}
	return queries, nil
}

func (s *Store) IssueToken(ctx context.Context, kind store.TokenKind, userID int64, hash string, expiresAt time.Time, confirmsPassword bool) error {
	queries, err := queriesFor(kind)
	if err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, queries.invalidate, userID); err != nil {
		return err
	}
	args := []any{hash, userID, expiresAt}
	if kind == store.EmailVerification {
		args = append(args, confirmsPassword)
	}
	_, err = s.pool.Exec(ctx, queries.insert, args...)
	return err
}

func (s *Store) LookupToken(ctx context.Context, kind store.TokenKind, hash string) (store.SingleUseToken, error) {
	queries, err := queriesFor(kind)
	if err != nil {
		return store.SingleUseToken{}, err
	}
	var found store.SingleUseToken
	err = s.pool.QueryRow(ctx, queries.selectByHash, hash).Scan(&found.RowID, &found.UserID, &found.Hash, &found.ConfirmsPassword)
	return found, notFound(err)
}

func (s *Store) CreateAPIKey(ctx context.Context, hash, prefix, keyType, name string) (int64, time.Time, error) {
	var (
		id        int64
		createdAt time.Time
	)
	err := s.pool.QueryRow(ctx,
		`INSERT INTO auth.api_keys (key_hash, key_prefix, key_type, name)
		 VALUES ($1, $2, $3, $4)
		 RETURNING id, created_at`,
		hash, prefix, keyType, name,
	).Scan(&id, &createdAt)
	return id, createdAt, err
}

func (s *Store) ListAPIKeys(ctx context.Context) ([]store.APIKeyListing, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, key_prefix, key_type, COALESCE(name, ''), created_at, last_used_at
		 FROM auth.api_keys
		 WHERE revoked_at IS NULL
		 ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]store.APIKeyListing, 0)
	for rows.Next() {
		var key store.APIKeyListing
		if err := rows.Scan(&key.ID, &key.Prefix, &key.Type, &key.Name, &key.CreatedAt, &key.LastUsedAt); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (s *Store) RevokeAPIKey(ctx context.Context, id int64) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE auth.api_keys
		 SET revoked_at = NOW()
		 WHERE id = $1 AND revoked_at IS NULL`,
		id,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) APIKeyByHash(ctx context.Context, hash string) (store.APIKey, error) {
	var key store.APIKey
	err := s.pool.QueryRow(ctx,
		"SELECT id, key_type, created_by FROM auth.api_keys WHERE key_hash = $1 AND revoked_at IS NULL",
		hash,
	).Scan(&key.ID, &key.Type, &key.CreatedBy)
	return key, notFound(err)
}

func (s *Store) APIKeyRevoked(ctx context.Context, id int64) (bool, error) {
	var revoked bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM auth.api_keys WHERE id = $1 AND revoked_at IS NOT NULL)", id).Scan(&revoked)
	return revoked, err
}

func (s *Store) TouchAPIKey(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, "UPDATE auth.api_keys SET last_used_at = NOW() WHERE id = $1", id)
	return err
}
