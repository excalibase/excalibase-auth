package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store"
)

// An address change confirmed while another write of the account is under way
// waits its turn: neither is aborted for the other.
func runConfirmMeets(t *testing.T, fx Fixture) {
	db := fx.Store
	t.Run("a confirm during signing out everywhere", func(t *testing.T) {
		id, link := pendingChange(t, db, "confirm-meets-sign-out")
		liveSession(t, db, id)
		stop := fx.SlowSessionEnding(t)
		defer stop()
		meet(t,
			func() error { return db.RevokeUserRefreshTokens(context.Background(), id) },
			func() error { _, err := confirm(db, id, link); return err })
	})
	t.Run("a reset during a confirm", func(t *testing.T) {
		id, link := pendingChange(t, db, "confirm-meets-reset")
		reset := issuedReset(t, db, id)
		stop := fx.SlowAccountWrite(t)
		defer stop()
		meet(t,
			func() error { _, err := confirm(db, id, link); return err },
			func() error {
				_, err := db.ResetPasswordByLink(context.Background(), reset.RowID, id, "newer-hash")
				return err
			})
	})
}

func pendingChange(t *testing.T, db store.Store, name string) (int64, string) {
	t.Helper()
	id, _ := provenUser(t, db, name)
	link, _ := requestChange(t, db, id, uniqueEmail(name+"-new"))
	return id, link
}

func issuedReset(t *testing.T, db store.Store, id int64) store.SingleUseToken {
	t.Helper()
	ctx, link := context.Background(), hash(t)
	if err := db.IssueToken(ctx, store.PasswordReset, id, link, time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	found, err := db.LookupToken(ctx, store.PasswordReset, link)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// meet starts second while first is under way. Either may find that the other
// left it nothing to do; neither may fail otherwise.
func meet(t *testing.T, first, second func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- first() }()
	time.Sleep(500 * time.Millisecond)
	for _, err := range []error{second(), <-done} {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Error(err)
		}
	}
}
