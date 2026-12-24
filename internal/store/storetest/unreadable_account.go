package storetest

import (
	"context"
	"errors"
	"testing"

	"github.com/excalibase/auth/internal/store"
)

// An account that cannot be read says nothing about the token: only a missing
// account refuses it.
func runUnreadableAccount(t *testing.T, fx Fixture) {
	db, ctx := fx.Store, context.Background()
	id, _ := provenUser(t, db, "unreadable-account")
	digest, _ := liveSession(t, db, id)
	restore := fx.BreakAccountReads(t)
	_, _, err := db.RotateRefreshToken(ctx, digest, hash(t), func(store.Account) error { return nil })
	restore()
	if err == nil || errors.Is(err, store.ErrNoAccount) || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rotation: %v, want the database's own error", err)
	}
	if _, _, err := db.RotateRefreshToken(ctx, digest, hash(t), func(store.Account) error { return nil }); err != nil {
		t.Fatalf("the token afterwards: %v", err)
	}
}
