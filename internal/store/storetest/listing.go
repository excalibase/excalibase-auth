package storetest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store"
	"github.com/google/uuid"
)

// recorder is the platform's list as the store sees it.
type recorder struct {
	mu     sync.Mutex
	calls  int
	listed []uuid.UUID
	fail   error
	during func()
}

func (r *recorder) list(_ context.Context, ids []uuid.UUID) error {
	r.mu.Lock()
	r.calls++
	r.listed = append(r.listed, ids...)
	fail, during := r.fail, r.during
	r.mu.Unlock()
	if during != nil {
		during()
	}
	return fail
}

func (r *recorder) reset(fail error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls, r.listed, r.fail, r.during = 0, nil, fail, nil
}

func (r *recorder) want(t *testing.T, families ...uuid.UUID) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	got := slices.Clone(r.listed)
	for _, ids := range [][]uuid.UUID{got, families} {
		slices.SortFunc(ids, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	}
	// Two endings of one account at the same time each list its sign-ins.
	if got = slices.Compact(got); !slices.Equal(got, families) {
		t.Errorf("listed %v, want %v", got, families)
	}
}

// signedIn is an account with two sign-ins.
type signedIn struct {
	id            int64
	email         string
	token         string
	first, second uuid.UUID
}

func twoSignIns(t *testing.T, db store.Store, id int64, email string) signedIn {
	t.Helper()
	token, first := liveSession(t, db, id)
	_, second := liveSession(t, db, id)
	return signedIn{id: id, email: email, token: token, first: first.FamilyID, second: second.FamilyID}
}

func listedUser(t *testing.T, db store.Store, name string) signedIn {
	t.Helper()
	id, email := newUser(t, db, name)
	return twoSignIns(t, db, id, email)
}

func assertLive(t *testing.T, db store.Store, want bool, families ...uuid.UUID) {
	t.Helper()
	for _, family := range families {
		if live, err := db.SessionLive(context.Background(), family); err != nil || live != want {
			t.Errorf("session live = %v %v, want %v", live, err, want)
		}
	}
}

// ending is one way sign-ins are ended: who it is done to, and doing it.
type ending struct {
	name string
	// prepare makes the account and answers the action on it.
	prepare func(t *testing.T, fx Fixture) (signedIn, func(context.Context) error)
}

var (
	errPlatformDown = errors.New("platform answered 503")
	errDied         = errors.New("the process died")
)

func runListing(t *testing.T, fx Fixture) {
	rec := &recorder{}
	fx.Store.SetSessionListing(store.SessionListing{Lifetime: time.Hour, List: rec.list})
	defer fx.Store.SetSessionListing(store.SessionListing{})

	for _, way := range endings() {
		t.Run(way.name, func(t *testing.T) {
			user, end := way.prepare(t, fx)
			rec.reset(errPlatformDown)
			if err := end(context.Background()); !errors.Is(err, store.ErrSessionsNotListed) {
				t.Fatalf("with the list unwritable: %v", err)
			}
			assertLive(t, fx.Store, true, user.first, user.second)
			// The same again: nothing was spent or changed.
			rec.reset(nil)
			if err := end(context.Background()); err != nil {
				t.Fatal(err)
			}
			assertLive(t, fx.Store, false, user.first, user.second)
			rec.want(t, user.first, user.second)
		})
	}
	t.Run("sign-out others keeps the current one", func(t *testing.T) { listOthers(t, fx, rec) })
	t.Run("a sign-out and a replay end whatever the list says", func(t *testing.T) { listBestEffort(t, fx, rec) })
	t.Run("what was signed out is listed again", func(t *testing.T) { listAgain(t, fx, rec) })
	t.Run("nothing to list is no call", func(t *testing.T) { listNothing(t, fx, rec) })
	t.Run("a refused delete lists nothing", func(t *testing.T) { listRefusedDelete(t, fx, rec) })
	t.Run("a death between the list and the commit", func(t *testing.T) { listThenDie(t, fx, rec) })
	t.Run("two resets at once", func(t *testing.T) { listTwoResets(t, fx, rec) })
	t.Run("a sign-in during the question does not wait and is ended too", func(t *testing.T) { listSignInMeanwhile(t, fx, rec) })
	t.Run("sign-ins that keep coming do not stop the ending", func(t *testing.T) { listSignInsWithoutEnd(t, fx, rec) })
	t.Run("another account's sign-in does not wait", func(t *testing.T) { listLetsOthersIn(t, fx, rec) })
}

func resetLinkFor(t *testing.T, db store.Store, userID int64) store.SingleUseToken {
	t.Helper()
	digest := hash(t)
	ctx := context.Background()
	if err := db.IssueToken(ctx, store.PasswordReset, userID, digest, time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	found, err := db.LookupToken(ctx, store.PasswordReset, digest)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// plain is an ending of an ordinary account.
func plain(name string, act func(ctx context.Context, db store.Store, user signedIn) error) ending {
	return ending{name: name, prepare: func(t *testing.T, fx Fixture) (signedIn, func(context.Context) error) {
		user := listedUser(t, fx.Store, "listed")
		return user, func(ctx context.Context) error { return act(ctx, fx.Store, user) }
	}}
}

func endings() []ending {
	return []ending{
		plain("sign-out everywhere", func(ctx context.Context, db store.Store, user signedIn) error {
			return db.RevokeUserRefreshTokens(ctx, user.id)
		}),
		{name: "password reset", prepare: func(t *testing.T, fx Fixture) (signedIn, func(context.Context) error) {
			user := listedUser(t, fx.Store, "listed-reset")
			link := resetLinkFor(t, fx.Store, user.id)
			return user, func(ctx context.Context) error {
				claimed, err := fx.Store.ResetPasswordByLink(ctx, link.RowID, user.id, "hash-new")
				if err == nil && !claimed {
					return errors.New("the link was already spent")
				}
				return err
			}
		}},
		plain("password change", func(ctx context.Context, db store.Store, user signedIn) error {
			return db.ChangePassword(ctx, user.id, "hash-new", "hash-listed")
		}),
		plain("role change", func(ctx context.Context, db store.Store, user signedIn) error {
			_, err := db.ApplyRoleChange(ctx, store.RoleChange{UserID: user.id, Role: "editor", Allowed: []string{"editor"}, Actor: "t"})
			return err
		}),
		plain("MFA reset", func(ctx context.Context, db store.Store, user signedIn) error {
			return db.ResetMFA(ctx, user.id)
		}),
		plain("account delete", func(ctx context.Context, db store.Store, user signedIn) error {
			return db.DeleteUser(ctx, user.id)
		}),
		plain("email proof", func(ctx context.Context, db store.Store, user signedIn) error {
			_, err := db.MarkVerified(ctx, user.id, false, "!reset-required")
			return err
		}),
		{name: "verification link", prepare: verificationLink},
		plain("sign-up again on an unproven address", func(ctx context.Context, db store.Store, user signedIn) error {
			_, _, err := db.ReplaceUnverified(ctx, user.email, "!reset-required", "Again")
			return err
		}),
		plain("provider takeover", func(ctx context.Context, db store.Store, user signedIn) error {
			_, _, err := db.SignInWithIdentity(ctx, claimFor("github", user.email), false)
			return err
		}),
		plain("emailed-code takeover", func(ctx context.Context, db store.Store, user signedIn) error {
			_, _, err := db.SignInWithEmail(ctx, user.email, "Mail", false)
			return err
		}),
		{name: "another account links the address", prepare: linkedByAnother},
		{name: "another account moves to the address", prepare: movedToByAnother},
	}
}

func verificationLink(t *testing.T, fx Fixture) (signedIn, func(context.Context) error) {
	user := listedUser(t, fx.Store, "listed-verify")
	digest := hash(t)
	ctx := context.Background()
	if err := fx.Store.IssueToken(ctx, store.EmailVerification, user.id, digest, time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	link, err := fx.Store.LookupToken(ctx, store.EmailVerification, digest)
	if err != nil {
		t.Fatal(err)
	}
	return user, func(ctx context.Context) error {
		_, claimed, err := fx.Store.VerifyByLink(ctx, link.RowID, user.id, false, "!reset-required")
		if err == nil && !claimed {
			return errors.New("the link was already spent")
		}
		return err
	}
}

func linkedByAnother(t *testing.T, fx Fixture) (signedIn, func(context.Context) error) {
	owner, _ := provenUser(t, fx.Store, "listed-linker")
	squatter := listedUser(t, fx.Store, "listed-squatter")
	return squatter, func(ctx context.Context) error {
		_, err := fx.Store.LinkIdentity(ctx, owner, emailClaim(squatter.email))
		return err
	}
}

func movedToByAnother(t *testing.T, fx Fixture) (signedIn, func(context.Context) error) {
	owner, _ := provenUser(t, fx.Store, "listed-mover")
	address := uniqueEmail("listed-taken")
	digest, _ := requestChange(t, fx.Store, owner, address)
	id, _, err := fx.Store.InsertUser(context.Background(), address, "hash-squat", "Squat")
	if err != nil {
		t.Fatal(err)
	}
	squatter := twoSignIns(t, fx.Store, id, address)
	return squatter, func(ctx context.Context) error {
		_, err := fx.Store.ConfirmEmailChange(ctx, owner, digest)
		return err
	}
}

func listOthers(t *testing.T, fx Fixture, rec *recorder) {
	ctx, db := context.Background(), fx.Store
	user := listedUser(t, db, "listed-others")
	rec.reset(errPlatformDown)
	if err := db.RevokeOtherSessions(ctx, user.id, user.first); !errors.Is(err, store.ErrSessionsNotListed) {
		t.Fatalf("with the list unwritable: %v", err)
	}
	assertLive(t, db, true, user.first, user.second)
	rec.reset(nil)
	if err := db.RevokeOtherSessions(ctx, user.id, user.first); err != nil {
		t.Fatal(err)
	}
	assertLive(t, db, true, user.first)
	assertLive(t, db, false, user.second)
	rec.want(t, user.second)
}

func listBestEffort(t *testing.T, fx Fixture, rec *recorder) {
	ctx, db := context.Background(), fx.Store
	for _, fail := range []error{nil, errPlatformDown} {
		user := listedUser(t, db, "listed-plain")
		rec.reset(fail)
		if err := db.RevokeRefreshToken(ctx, user.token); err != nil {
			t.Fatalf("sign-out: %v", err)
		}
		rec.want(t, user.first)
		rec.reset(fail)
		if err := db.RevokeRefreshFamily(ctx, user.second); err != nil {
			t.Fatalf("replay: %v", err)
		}
		rec.want(t, user.second)
		assertLive(t, db, false, user.first, user.second)
	}
	// A caller that hangs up does not stop the list being written.
	user := listedUser(t, db, "listed-gone")
	rec.reset(nil)
	caller, hangUp := context.WithCancel(ctx)
	var told error
	db.SetSessionListing(store.SessionListing{Lifetime: time.Hour, List: func(listing context.Context, ids []uuid.UUID) error {
		hangUp()
		told = listing.Err()
		return rec.list(listing, ids)
	}})
	defer db.SetSessionListing(store.SessionListing{Lifetime: time.Hour, List: rec.list})
	if err := db.RevokeRefreshToken(caller, user.token); err != nil || told != nil {
		t.Fatalf("sign-out %v, listing context %v", err, told)
	}
	rec.want(t, user.first)
	rec.reset(nil)
	if err := db.RevokeRefreshToken(ctx, hash(t)); err != nil {
		t.Fatal(err)
	}
	rec.want(t)
}

// listAgain: a sign-out whose list write failed is made good by the next
// ending, and a sign-in older than any access token is left off.
func listAgain(t *testing.T, fx Fixture, rec *recorder) {
	ctx, db := context.Background(), fx.Store
	user := listedUser(t, db, "listed-again")
	rec.reset(errPlatformDown)
	if err := db.RevokeRefreshToken(ctx, user.token); err != nil {
		t.Fatal(err)
	}
	rec.reset(nil)
	if err := db.RevokeUserRefreshTokens(ctx, user.id); err != nil {
		t.Fatal(err)
	}
	rec.want(t, user.first, user.second)
	fx.Backdate(t, user.id, 2*time.Hour)
	rec.reset(errPlatformDown)
	if err := db.RevokeUserRefreshTokens(ctx, user.id); err != nil {
		t.Fatal(err)
	}
	rec.want(t)
}

// listNothing: neither a refresh, a guest sweep nor an account that never
// signed in asks anything of the platform.
func listNothing(t *testing.T, fx Fixture, rec *recorder) {
	ctx, db := context.Background(), fx.Store
	never, _ := newUser(t, db, "listed-never")
	user := listedUser(t, db, "listed-rotates")
	rec.reset(errPlatformDown)
	if err := db.RevokeUserRefreshTokens(ctx, never); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser(ctx, never); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser(ctx, never); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	if _, _, err := db.RotateRefreshToken(ctx, user.token, hash(t), acceptAll); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeleteInactiveGuests(ctx, time.Now().Add(time.Hour), 100); err != nil {
		t.Fatal(err)
	}
	if rec.calls != 0 {
		t.Errorf("the platform was asked %d times", rec.calls)
	}
}

func listRefusedDelete(t *testing.T, fx Fixture, rec *recorder) {
	user := listedUser(t, fx.Store, "listed-referenced")
	fx.Reference(t, user.id)
	rec.reset(nil)
	if err := fx.Store.DeleteUser(context.Background(), user.id); !errors.Is(err, store.ErrUserReferenced) {
		t.Fatalf("delete: %v", err)
	}
	rec.want(t)
	assertLive(t, fx.Store, true, user.first, user.second)
}

// listThenDie: the process goes between the list and the commit.
func listThenDie(t *testing.T, fx Fixture, rec *recorder) {
	db := fx.Store
	user := listedUser(t, db, "listed-dies")
	link := resetLinkFor(t, db, user.id)
	rec.reset(nil)
	rec.during = func() { panic(errDied) }
	func() {
		defer func() {
			if got := recover(); got != errDied {
				t.Fatalf("recovered %v", got)
			}
		}()
		_, _ = db.ResetPasswordByLink(context.Background(), link.RowID, user.id, "hash-new")
	}()
	assertLive(t, db, true, user.first, user.second)
	rec.reset(nil)
	if claimed, err := db.ResetPasswordByLink(context.Background(), link.RowID, user.id, "hash-new"); err != nil || !claimed {
		t.Fatalf("the retry: claimed=%v err=%v", claimed, err)
	}
	rec.want(t, user.first, user.second)
}

func listTwoResets(t *testing.T, fx Fixture, rec *recorder) {
	db := fx.Store
	user := listedUser(t, db, "listed-twice")
	link := resetLinkFor(t, db, user.id)
	rec.reset(nil)
	claims := make(chan bool, 2)
	for range 2 {
		go func() {
			claimed, err := db.ResetPasswordByLink(context.Background(), link.RowID, user.id, "hash-new")
			if err != nil {
				t.Error(err)
			}
			claims <- claimed
		}()
	}
	if first, second := <-claims, <-claims; first == second {
		t.Errorf("claimed = %v and %v, want exactly one", first, second)
	}
	rec.want(t, user.first, user.second)
}

// listSignInMeanwhile: a sign-in made while the platform is asked is stored at
// once, and does not slip through the ending.
func listSignInMeanwhile(t *testing.T, fx Fixture, rec *recorder) {
	ctx, db := context.Background(), fx.Store
	user := listedUser(t, db, "listed-meanwhile")
	late := session(time.Hour)
	rec.reset(nil)
	var once sync.Once
	rec.during = func() {
		once.Do(func() {
			bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := db.InsertRefreshToken(bounded, hash(t), user.id, late); err != nil {
				t.Errorf("a sign-in while the platform is asked: %v", err)
			}
		})
	}
	if err := db.RevokeUserRefreshTokens(ctx, user.id); err != nil {
		t.Fatal(err)
	}
	assertLive(t, db, false, user.first, user.second, late.FamilyID)
	rec.want(t, user.first, user.second, late.FamilyID)
}

// listSignInsWithoutEnd: somebody signs in again during every question, as one
// who knows the password can. The last question is asked with the account held.
func listSignInsWithoutEnd(t *testing.T, fx Fixture, rec *recorder) {
	ctx, db := context.Background(), fx.Store
	user := listedUser(t, db, "listed-endless")
	link := resetLinkFor(t, db, user.id)
	ended := []uuid.UUID{user.first, user.second}
	rec.reset(nil)
	kept := false
	rec.during = func() {
		bounded, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		again := session(time.Hour)
		if err := db.InsertRefreshToken(bounded, hash(t), user.id, again); err != nil {
			kept = true
			return
		}
		ended = append(ended, again.FamilyID)
	}
	claimed, err := db.ResetPasswordByLink(ctx, link.RowID, user.id, "hash-new")
	if err != nil || !claimed || !kept {
		t.Fatalf("claimed=%v err=%v, a sign-in was kept out: %v", claimed, err, kept)
	}
	if len(ended) < 4 {
		t.Errorf("only %d sign-ins were made", len(ended))
	}
	assertLive(t, db, false, ended...)
	rec.want(t, ended...)
}

// listLetsOthersIn: while the platform is slow, nobody else waits.
func listLetsOthersIn(t *testing.T, fx Fixture, rec *recorder) {
	ctx, db := context.Background(), fx.Store
	user := listedUser(t, db, "listed-slow")
	neighbour, _ := newUser(t, db, "listed-neighbour")
	rec.reset(nil)
	rec.during = func() {
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := db.InsertRefreshToken(bounded, hash(t), neighbour, session(time.Hour)); err != nil {
			t.Errorf("another account's sign-in: %v", err)
		}
	}
	if err := db.RevokeUserRefreshTokens(ctx, user.id); err != nil {
		t.Fatal(err)
	}
}
