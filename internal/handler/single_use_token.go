package handler

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
)

// errTokenNotRedeemable covers every reason a link can't be used — unknown,
// already consumed, or expired. The three are deliberately indistinguishable to
// the caller so a probe can't tell "never existed" from "already used".
var errTokenNotRedeemable = errors.New("invalid_or_expired_token")

// singleUseTokens are hashed, expiring, one-shot links of one kind; the store
// holds a fixed table per kind.
type singleUseTokens struct {
	kind store.TokenKind
}

var (
	emailVerificationTokens = singleUseTokens{kind: store.EmailVerification}
	passwordResetTokens     = singleUseTokens{kind: store.PasswordReset}
)

// issue invalidates any outstanding tokens for the user and mints a new one.
// Returns the plaintext, which exists only in the email that follows — the
// database holds nothing but its hash.
func (s singleUseTokens) issue(ctx context.Context, db store.Store, userID int64, ttl time.Duration, confirmsPassword bool) (string, error) {
	plaintext, hash, err := token.New()
	if err != nil {
		return "", err
	}
	if err := db.IssueToken(ctx, s.kind, userID, hash, time.Now().Add(ttl), confirmsPassword); err != nil {
		return "", err
	}
	return plaintext, nil
}

// writeRedeemFailure says the link cannot be used only when it is not there.
func writeRedeemFailure(w http.ResponseWriter, err error) {
	status, failure := http.StatusBadRequest, errTokenNotRedeemable
	if !errors.Is(err, errTokenNotRedeemable) {
		status, failure = storeRefusal(err, status, failure)
	}
	httpError(w, failure.Error(), status)
}

// peek reports the user a live token belongs to without consuming it.
func (s singleUseTokens) peek(ctx context.Context, db store.Store, plaintext string) (int64, error) {
	found, err := s.lookup(ctx, db, plaintext)
	return found.UserID, err
}

func (s singleUseTokens) lookup(ctx context.Context, db store.Store, plaintext string) (store.SingleUseToken, error) {
	if plaintext == "" {
		return store.SingleUseToken{}, errTokenNotRedeemable
	}
	hash := token.Hash(plaintext)
	found, err := db.LookupToken(ctx, s.kind, hash)
	if errors.Is(err, store.ErrNotFound) {
		return store.SingleUseToken{}, errTokenNotRedeemable
	}
	if err != nil {
		return store.SingleUseToken{}, err
	}
	// The row was found by an equality match the database performed; repeat it
	// in constant time so the decisive comparison carries no timing signal.
	if !token.Equal(found.Hash, hash) {
		return store.SingleUseToken{}, errTokenNotRedeemable
	}
	return found, nil
}
