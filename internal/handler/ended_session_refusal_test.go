package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/excalibase/auth/internal/oauth"
	"github.com/excalibase/auth/internal/store"
)

// unlisting is a store whose takeover could not list the sign-ins it ends.
type unlisting struct{ store.Store }

var errUnlisted = fmt.Errorf("%w: %w", store.ErrSessionsNotListed, context.DeadlineExceeded)

func (unlisting) SignInWithIdentity(context.Context, store.IdentityClaim, bool) (store.Account, store.IdentityOutcome, error) {
	return store.Account{}, 0, errUnlisted
}

func (unlisting) SignInWithEmail(context.Context, string, string, bool) (store.Account, store.IdentityOutcome, error) {
	return store.Account{}, 0, errUnlisted
}

// A provider or emailed-code sign-in that would take an account over says to
// try again, not that the project database is down.
func TestATakeoverThatCannotBeListedIsTemporary(t *testing.T) {
	h := &AuthHandler{}
	ctx := context.Background()
	if _, _, code := h.signInIdentity(ctx, unlisting{}, "p", "github", oauth.Identity{Email: "a@example.test"}, true); code != codeUnavailable {
		t.Errorf("provider: %q", code)
	}
	_, _, status, err := h.signInByEmail(ctx, unlisting{}, "p", store.EmailOTP{Email: "a@example.test"}, true)
	if status != http.StatusServiceUnavailable || !errors.Is(err, errSessionsNotListed) {
		t.Errorf("emailed code: %d %v", status, err)
	}
}
