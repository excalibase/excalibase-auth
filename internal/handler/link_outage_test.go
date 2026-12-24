package handler

import (
	"context"
	"errors"
	"testing"

	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
)

// linkStore holds one link and fails where the test says.
type linkStore struct {
	store.Store
	lookupErr, claimErr error
	claims              *int
}

func (s linkStore) LookupToken(context.Context, store.TokenKind, string) (store.SingleUseToken, error) {
	return store.SingleUseToken{RowID: 1, UserID: 7, Hash: token.Hash("link")}, s.lookupErr
}

func (s linkStore) ClaimToken(context.Context, store.TokenKind, int64) (bool, error) {
	*s.claims++
	return false, s.claimErr
}

func TestAnOutageIsNotReportedAsASpentLink(t *testing.T) {
	ctx := context.Background()
	claims := 0
	down := linkStore{lookupErr: store.ErrUnavailable, claims: &claims}
	if _, err := passwordResetTokens.redeem(ctx, down, "link"); !store.IsOutage(err) {
		t.Fatalf("redeem, lookup down: %v", err)
	}
	if _, err := passwordResetTokens.peek(ctx, down, "link"); !store.IsOutage(err) {
		t.Fatalf("peek: %v", err)
	}
	if claims != 0 {
		t.Fatal("the link was spent without having been read")
	}
	if _, err := passwordResetTokens.redeem(ctx, linkStore{claimErr: store.ErrUnavailable, claims: &claims}, "link"); !store.IsOutage(err) {
		t.Fatalf("redeem, claim down: %v", err)
	}
	for name, db := range map[string]linkStore{
		"unknown link":   {lookupErr: store.ErrNotFound, claims: &claims},
		"taken already":  {claims: &claims},
		"refused claim":  {claimErr: errors.New("refused"), claims: &claims},
		"refused lookup": {lookupErr: errors.New("refused"), claims: &claims},
	} {
		if _, err := passwordResetTokens.redeem(ctx, db, "link"); !errors.Is(err, errTokenNotRedeemable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
