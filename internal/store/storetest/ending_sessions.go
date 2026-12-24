package storetest

import (
	"context"
	"testing"

	"github.com/excalibase/auth/internal/store"
	"github.com/google/uuid"
)

// Ending a session ends it for good, whatever it is doing at that moment.
func runEndingSessions(t *testing.T, db store.Store) {
	ctx := context.Background()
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
