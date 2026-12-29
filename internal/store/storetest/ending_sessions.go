package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store"
	"github.com/google/uuid"
)

// Ending a session ends it for good, whatever it is doing at that moment.
func runEndingSessions(t *testing.T, fx Fixture) {
	ctx, db := context.Background(), fx.Store
	for name, end := range map[string]func(userID int64, presented string, family uuid.UUID) error{
		"signing out everywhere": func(userID int64, _ string, _ uuid.UUID) error {
			return db.RevokeUserRefreshTokens(ctx, userID)
		},
		"signing out the others": func(userID int64, _ string, _ uuid.UUID) error {
			return db.RevokeOtherSessions(ctx, userID, uuid.New())
		},
		"ending its family": func(_ int64, _ string, family uuid.UUID) error {
			return db.RevokeRefreshFamily(ctx, family)
		},
		"signing it out": func(_ int64, presented string, _ uuid.UUID) error {
			return db.RevokeRefreshToken(ctx, presented)
		},
	} {
		t.Run(name+" waits for the account", func(t *testing.T) {
			id, _ := newUser(t, db, "ending-waits")
			presented, current := liveSession(t, db, id)
			waitsForAccount(t, fx, id, func() error { return end(id, presented, current.FamilyID) })
		})
		t.Run(name+" during a rotation leaves no session", func(t *testing.T) {
			id, _ := newUser(t, db, "ending-meets")
			presented, current := liveSession(t, db, id)
			successor := rotationMeets(t, db, presented, func() error { return end(id, presented, current.FamilyID) })
			if !revoked(t, db, successor) {
				t.Fatal("the rotated session is still live")
			}
		})
	}
	t.Run("ending what is not there is no error", func(t *testing.T) { endingNothing(t, db) })
	t.Run("a session is live until it is ended", func(t *testing.T) { sessionLiveness(t, db) })
}

// waitsForAccount shows that act takes the account's row before it writes.
func waitsForAccount(t *testing.T, fx Fixture, id int64, act func() error) {
	t.Helper()
	release := fx.HoldAccount(t, id)
	done := make(chan error, 1)
	go func() { done <- act() }()
	select {
	case err := <-done:
		release()
		t.Fatalf("done while the account was held: %v", err)
	case <-time.After(500 * time.Millisecond):
		release()
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func endingNothing(t *testing.T, db store.Store) {
	ctx := context.Background()
	for name, err := range map[string]error{
		"account": db.RevokeUserRefreshTokens(ctx, 987654321),
		"others":  db.RevokeOtherSessions(ctx, 987654321, uuid.New()),
		"family":  db.RevokeRefreshFamily(ctx, uuid.New()),
		"token":   db.RevokeRefreshToken(ctx, hash(t)),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func sessionLiveness(t *testing.T, db store.Store) {
	ctx := context.Background()
	id, _ := newUser(t, db, "live-session")
	presented, current := liveSession(t, db, id)
	_, other := liveSession(t, db, id)
	live := func(family uuid.UUID, want bool) {
		t.Helper()
		got, err := db.SessionLive(ctx, family)
		if err != nil || got != want {
			t.Fatalf("session live: %v %v, want %v", got, err, want)
		}
	}
	live(current.FamilyID, true)
	live(uuid.New(), false)
	if _, _, err := db.RotateRefreshToken(ctx, presented, hash(t), acceptAll); err != nil {
		t.Fatal(err)
	}
	live(current.FamilyID, true)
	if err := db.RevokeRefreshFamily(ctx, current.FamilyID); err != nil {
		t.Fatal(err)
	}
	live(current.FamilyID, false)
	live(other.FamilyID, true)
	if err := db.DeleteUser(ctx, id); err != nil {
		t.Fatal(err)
	}
	live(other.FamilyID, false)
}
