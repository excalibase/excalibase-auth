package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store"
)

// What is saved for a password that was checked, or around a new one.
func runCheckedPassword(t *testing.T, fx Fixture) {
	db := fx.Store
	t.Run("a sign-in during a reset leaves no session", func(t *testing.T) { signInMeetsReset(t, fx) })
	t.Run("a session is saved only for the password that was checked", func(t *testing.T) { sessionNeedsCheckedPassword(t, db) })
	t.Run("a change writes only over the password that was checked", func(t *testing.T) { changeNeedsCheckedPassword(t, db) })
	for name, renew := range map[string]func(*testing.T, store.Store, int64) error{
		"change": func(t *testing.T, db store.Store, id int64) error {
			return db.ChangePassword(context.Background(), id, "newer-hash", passwordOf(t, db, id))
		},
		"reset": resetByLink,
	} {
		t.Run("a rotation under way while a "+name+" arrives leaves no session", func(t *testing.T) {
			rotationMeetsNewPassword(t, db, renew)
		})
	}
}

func passwordOf(t *testing.T, db store.Store, id int64) string {
	t.Helper()
	account, err := db.AccountByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return account.PasswordHash
}

func resetByLink(t *testing.T, db store.Store, id int64) error {
	ctx := context.Background()
	link := hash(t)
	if err := db.IssueToken(ctx, store.PasswordReset, id, link, time.Now().Add(time.Hour), false); err != nil {
		return err
	}
	found, err := db.LookupToken(ctx, store.PasswordReset, link)
	if err != nil {
		return err
	}
	claimed, err := db.ResetPasswordByLink(ctx, found.RowID, id, "newer-hash")
	if err == nil && !claimed {
		return errors.New("the link was not claimed")
	}
	return err
}

func sessionNeedsCheckedPassword(t *testing.T, db store.Store) {
	ctx := context.Background()
	id, _ := newUser(t, db, "checked-session")
	checked := passwordOf(t, db, id)
	if err := resetByLink(t, db, id); err != nil {
		t.Fatal(err)
	}
	stale, current := session(time.Hour), session(time.Hour)
	stale.PasswordHash, current.PasswordHash = checked, passwordOf(t, db, id)

	refused := hash(t)
	if err := db.InsertRefreshToken(ctx, refused, id, stale); !errors.Is(err, store.ErrPasswordChanged) {
		t.Fatalf("a session for the replaced password: %v", err)
	}
	if _, err := db.RefreshTokenState(ctx, refused); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the refused session was stored: %v", err)
	}
	if err := db.InsertRefreshToken(ctx, hash(t), id, current); err != nil {
		t.Fatalf("a session for the current password: %v", err)
	}
	if err := db.InsertRefreshToken(ctx, hash(t), id, session(time.Hour)); err != nil {
		t.Fatalf("a session that checked no password: %v", err)
	}
}

func changeNeedsCheckedPassword(t *testing.T, db store.Store) {
	ctx := context.Background()
	id, _ := newUser(t, db, "checked-change")
	checked := passwordOf(t, db, id)
	if err := resetByLink(t, db, id); err != nil {
		t.Fatal(err)
	}
	live, _ := liveSession(t, db, id)

	if err := db.ChangePassword(ctx, id, "overwriting-hash", checked); !errors.Is(err, store.ErrPasswordChanged) {
		t.Fatalf("a change over a password it never saw: %v", err)
	}
	if got := passwordOf(t, db, id); got != "newer-hash" {
		t.Fatalf("password %q, want the reset's", got)
	}
	if revoked(t, db, live) {
		t.Fatal("a refused change ended a session")
	}
}

func rotationMeetsNewPassword(t *testing.T, db store.Store, renew func(*testing.T, store.Store, int64) error) {
	id, _ := newUser(t, db, "rotation-meets")
	presented, _ := liveSession(t, db, id)
	successor := rotationMeets(t, db, presented, func() error { return renew(t, db, id) })
	if !revoked(t, db, successor) {
		t.Fatal("the rotated session outlived the new password")
	}
}

// rotationMeets rotates presented and runs arrives while the rotation holds its
// transaction open. It returns the successor.
func rotationMeets(t *testing.T, db store.Store, presented string, arrives func() error) string {
	t.Helper()
	successor := hash(t)
	done := make(chan error, 1)
	_, _, err := db.RotateRefreshToken(context.Background(), presented, successor, func(store.Account) error {
		go func() { done <- arrives() }()
		// Long enough for it to finish if nothing makes it wait.
		time.Sleep(time.Second)
		return nil
	})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("while rotating: %v", err)
	}
	return successor
}

// The sign-in arrives while the reset has written but not committed.
func signInMeetsReset(t *testing.T, fx Fixture) {
	db, ctx := fx.Store, context.Background()
	id, _ := newUser(t, db, "sign-in-meets")
	liveSession(t, db, id)
	signIn := session(time.Hour)
	signIn.PasswordHash = passwordOf(t, db, id)
	stop := fx.SlowSessionEnding(t)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- resetByLink(t, db, id) }()
	time.Sleep(500 * time.Millisecond)

	digest := hash(t)
	saveErr := db.InsertRefreshToken(ctx, digest, id, signIn)
	if err := <-done; err != nil {
		t.Fatalf("reset: %v", err)
	}
	if saveErr != nil && !errors.Is(saveErr, store.ErrPasswordChanged) {
		t.Fatalf("sign-in: %v", saveErr)
	}
	if saveErr == nil && !revoked(t, db, digest) {
		t.Fatal("the session outlived the reset")
	}
}
