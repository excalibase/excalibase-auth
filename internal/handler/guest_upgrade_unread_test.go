package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
)

type unreadAccount struct {
	store.Store
	err error
}

func (s unreadAccount) AccountByID(context.Context, int64) (store.Account, error) {
	return store.Account{}, s.err
}

// An account that cannot be read may be a guest: the sign-up hook is not skipped.
func TestAGuestUpgradeIsNotAllowedWhenTheAccountCannotBeRead(t *testing.T) {
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"authHooks": map[string]string{"beforeUserCreated": "https://hook.test/x"}})
	}))
	t.Cleanup(provisioning.Close)
	h := NewAuthHandler(pool.NewManager(provisioning.URL, token.Literal("test-pat"), time.Hour), nil, 60)
	down := errors.New("down")

	if err := h.guestUpgradeAllowed(context.Background(), unreadAccount{err: down}, "proj", 1, "google", "a@b.test"); !errors.Is(err, down) {
		t.Errorf("unread account: %v, want the read's error", err)
	}
	if err := h.guestUpgradeAllowed(context.Background(), unreadAccount{err: store.ErrNotFound}, "proj", 1, "google", "a@b.test"); err != nil {
		t.Errorf("no such account: %v", err)
	}
}
