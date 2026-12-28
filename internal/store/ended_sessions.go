package store

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
)

// ErrSessionsNotListed means the sign-ins an action would end could not be put
// on the platform's list, so the action was not carried out.
var ErrSessionsNotListed = errors.New("the ended sign-ins could not be listed")

const (
	// endingTimeout bounds an ending whose caller has gone.
	endingTimeout = time.Minute
	// askedOutside is how often one ending asks with nothing held: again only
	// for sign-ins made while it was asked. The next question holds the account.
	askedOutside = 4
)

var (
	errAskFirst      = errors.New("the platform was not told of every sign-in yet")
	errOutsideEnding = errors.New("sign-ins ended outside SessionListing.Ending")
)

// Detached keeps an ending that has begun going when its caller hangs up, so
// that what was listed is also ended.
func Detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), endingTimeout)
}

// SessionListing tells the platform which sign-ins are ending, so that it
// refuses their access tokens too. The zero value tells nobody.
type SessionListing struct {
	// Lifetime is how long ago a sign-in may have got an access token that is
	// still good.
	Lifetime time.Duration
	List     func(ctx context.Context, sessionIDs []uuid.UUID) error
}

// telling is what one ending has told the platform, and what it still must.
type telling struct {
	told, missing map[uuid.UUID]bool
	asked         int
}

type tellingKey struct{}

// Ending runs an action that may end sign-ins; end is its whole transaction and
// calls Tell before it commits. When the platform was not told of a sign-in
// yet, the transaction is undone, the platform is asked while no row, address
// or connection is held, and end runs again. Only when sign-ins keep coming is
// it asked inside the transaction, where the held account lets no more in:
// else whoever knows the password could keep the owner from ending theirs.
// Until the platform was asked, a caller that hangs up stops the action.
func (l SessionListing) Ending(ctx context.Context, end func(ctx context.Context) error) error {
	state := &telling{told: map[uuid.UUID]bool{}, missing: map[uuid.UUID]bool{}}
	ctx = context.WithValue(ctx, tellingKey{}, state)
	for {
		err := end(ctx)
		if !errors.Is(err, errAskFirst) {
			return err
		}
		if state.asked == 0 {
			var done context.CancelFunc
			ctx, done = Detached(ctx)
			defer done()
		}
		if err := l.ask(ctx, state); err != nil {
			return err
		}
	}
}

// Tell is asked inside the transaction, with every sign-in it ends: an error
// undoes it, and Ending does the rest.
func (l SessionListing) Tell(ctx context.Context, sessionIDs []uuid.UUID) error {
	if len(sessionIDs) == 0 || l.List == nil {
		return nil
	}
	state, ok := ctx.Value(tellingKey{}).(*telling)
	if !ok {
		return fmt.Errorf("%w: %w", ErrSessionsNotListed, errOutsideEnding)
	}
	for _, id := range sessionIDs {
		if !state.told[id] {
			state.missing[id] = true
		}
	}
	switch {
	case len(state.missing) == 0:
		return nil
	case state.asked < askedOutside:
		return errAskFirst
	default:
		return l.ask(ctx, state)
	}
}

// ask tells the platform of what is missing.
func (l SessionListing) ask(ctx context.Context, state *telling) error {
	state.asked++
	if err := l.send(ctx, slices.Collect(maps.Keys(state.missing))); err != nil {
		return err
	}
	maps.Copy(state.told, state.missing)
	clear(state.missing)
	return nil
}

func (l SessionListing) send(ctx context.Context, sessionIDs []uuid.UUID) error {
	if err := l.List(ctx, sessionIDs); err != nil {
		log.Printf("WARN: auth.sessions.not_listed count=%d: %v", len(sessionIDs), err)
		return fmt.Errorf("%w: %w", ErrSessionsNotListed, err)
	}
	return nil
}

// TellAfter tells of an ending that goes through whatever happens: a plain
// sign-out and a replayed refresh token. It is asked after the commit and
// holds no connection; a caller that has gone does not stop it.
func (l SessionListing) TellAfter(ctx context.Context, sessionIDs []uuid.UUID) {
	if len(sessionIDs) == 0 || l.List == nil {
		return
	}
	// send has logged the failure.
	_ = l.send(context.WithoutCancel(ctx), sessionIDs)
}
