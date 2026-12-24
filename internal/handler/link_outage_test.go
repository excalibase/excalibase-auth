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
	lookupErr error
}

func (s linkStore) LookupToken(context.Context, store.TokenKind, string) (store.SingleUseToken, error) {
	return store.SingleUseToken{RowID: 1, UserID: 7, Hash: token.Hash("link")}, s.lookupErr
}

func TestAnOutageIsNotReportedAsASpentLink(t *testing.T) {
	ctx := context.Background()
	if _, err := passwordResetTokens.peek(ctx, linkStore{lookupErr: store.ErrUnavailable}, "link"); !store.IsOutage(err) {
		t.Fatalf("lookup down: %v", err)
	}
	for name, db := range map[string]linkStore{
		"unknown link":   {lookupErr: store.ErrNotFound},
		"refused lookup": {lookupErr: errors.New("refused")},
	} {
		if _, err := passwordResetTokens.peek(ctx, db, "link"); !errors.Is(err, errTokenNotRedeemable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
