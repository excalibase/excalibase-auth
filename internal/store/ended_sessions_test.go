package store

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// asker is the platform's list, and how often it was asked.
type asker struct {
	calls  int
	listed []uuid.UUID
	fail   error
	during func(ctx context.Context)
}

func (a *asker) listing() SessionListing {
	return SessionListing{List: func(ctx context.Context, ids []uuid.UUID) error {
		a.calls++
		a.listed = append(a.listed, ids...)
		if a.during != nil {
			a.during(ctx)
		}
		return a.fail
	}}
}

// The platform is asked between two runs of the transaction, not inside one.
func TestAnEndingAsksOutsideItsTransaction(t *testing.T) {
	inside, runs := false, 0
	platform := &asker{during: func(context.Context) {
		if inside {
			t.Error("asked inside the transaction")
		}
	}}
	listing := platform.listing()
	ids := []uuid.UUID{uuid.New(), uuid.New()}
	err := listing.Ending(context.Background(), func(ctx context.Context) error {
		inside = true
		defer func() { inside = false }()
		runs++
		return listing.Tell(ctx, ids)
	})
	if err != nil || runs != 2 || platform.calls != 1 || len(platform.listed) != 2 {
		t.Errorf("%v after %d runs, asked %d times for %d", err, runs, platform.calls, len(platform.listed))
	}
}

// A sign-in made while the platform was asked is asked for by itself. When they
// keep coming, the last question is asked inside the transaction, which holds
// the account, so the ending goes through.
func TestASignInDuringTheQuestionIsAskedForToo(t *testing.T) {
	for name, tc := range map[string]struct {
		late, calls, runs int
	}{"one": {1, 2, 3}, "without end": {1000, askedOutside + 1, askedOutside + 1}} {
		t.Run(name, func(t *testing.T) {
			platform := &asker{}
			listing := platform.listing()
			ids, inside, runs := []uuid.UUID{uuid.New()}, false, 0
			platform.during = func(context.Context) {
				if inside != (platform.calls > askedOutside) {
					t.Errorf("question %d inside the transaction: %v", platform.calls, inside)
				}
				if !inside && len(ids) <= tc.late {
					ids = append(ids, uuid.New())
				}
			}
			err := listing.Ending(context.Background(), func(ctx context.Context) error {
				inside = true
				defer func() { inside = false }()
				runs++
				return listing.Tell(ctx, slices.Clone(ids))
			})
			if err != nil || platform.calls != tc.calls || runs != tc.runs || len(platform.listed) != tc.calls {
				t.Errorf("%v, %d runs, asked %d times for %d", err, runs, platform.calls, len(platform.listed))
			}
		})
	}
}

func TestAnEndingThatEndsNothingAsksNothing(t *testing.T) {
	platform := &asker{fail: errors.New("down")}
	refused := errors.New("refused by the database")
	for _, want := range []error{nil, refused} {
		runs := 0
		err := platform.listing().Ending(context.Background(), func(ctx context.Context) error {
			runs++
			return errors.Join(platform.listing().Tell(ctx, nil), want)
		})
		if !errors.Is(err, want) || runs != 1 || platform.calls != 0 {
			t.Errorf("want %v: %v after %d runs, asked %d times", want, err, runs, platform.calls)
		}
	}
}

func TestAnUnlistedEndingIsRefused(t *testing.T) {
	platform := &asker{fail: errors.New("down")}
	listing := platform.listing()
	runs := 0
	err := listing.Ending(context.Background(), func(ctx context.Context) error {
		runs++
		return listing.Tell(ctx, []uuid.UUID{uuid.New()})
	})
	if !errors.Is(err, ErrSessionsNotListed) || !errors.Is(err, platform.fail) || runs != 1 {
		t.Errorf("%v after %d runs", err, runs)
	}
	if err := listing.Tell(context.Background(), []uuid.UUID{uuid.New()}); !errors.Is(err, ErrSessionsNotListed) || platform.calls != 1 {
		t.Errorf("outside an ending: %v, asked %d times", err, platform.calls)
	}
}

// Once the platform was asked, a caller that hangs up stops nothing; before
// that it does.
func TestACallerThatHangsUp(t *testing.T) {
	caller, hangUp := context.WithCancel(context.Background())
	platform := &asker{during: func(ctx context.Context) {
		hangUp()
		if ctx.Err() != nil {
			t.Error("the question stopped with its caller")
		}
	}}
	listing := platform.listing()
	end := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return listing.Tell(ctx, []uuid.UUID{{1}})
	}
	if err := listing.Ending(caller, end); err != nil {
		t.Errorf("after the question: %v", err)
	}
	if err := listing.Ending(caller, end); !errors.Is(err, context.Canceled) || platform.calls != 1 {
		t.Errorf("before the question: %v, asked %d times", err, platform.calls)
	}
}
