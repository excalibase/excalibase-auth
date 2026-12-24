package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
	if _, err := passwordResetTokens.peek(ctx, linkStore{lookupErr: store.ErrNotFound}, "link"); !errors.Is(err, errTokenNotRedeemable) {
		t.Errorf("unknown link: %v", err)
	}
	// A lookup that failed says nothing about the link.
	_, err := passwordResetTokens.peek(ctx, linkStore{lookupErr: errors.New("refused")}, "link")
	answer := httptest.NewRecorder()
	writeRedeemFailure(answer, err)
	if answer.Code != http.StatusInternalServerError {
		t.Errorf("failed lookup: %d %v", answer.Code, err)
	}
}
