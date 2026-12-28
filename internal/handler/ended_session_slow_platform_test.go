package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/endedsessions"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/token"
)

// slowPlatform writes the list whether or not the caller is still there, as
// the real route does; it can answer late, not at all, or refuse one post.
type slowPlatform struct {
	mu     sync.Mutex
	wait   time.Duration
	refuse int // the number of the post answered 503, 0 none
	asked  int
	listed []string
	// silent holds every post until it is closed.
	silent chan struct{}
}

func (p *slowPlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var sent struct {
		SessionIDs []string `json:"sessionIds"`
	}
	_ = json.NewDecoder(r.Body).Decode(&sent)
	p.mu.Lock()
	p.asked++
	wait, silent, refused := p.wait, p.silent, p.asked == p.refuse
	p.mu.Unlock()
	if silent != nil {
		<-silent
	}
	time.Sleep(wait)
	if refused {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	p.mu.Lock()
	p.listed = append(p.listed, sent.SessionIDs...)
	p.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (p *slowPlatform) set(change func(*slowPlatform)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p)
}

func (p *slowPlatform) has(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.listed, id)
}

func (p *slowPlatform) posts() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// use has the project's stores tell this platform; call it before the first request.
func (p *slowPlatform) use(t *testing.T, env *sessionsEnv) {
	t.Helper()
	server := httptest.NewServer(p)
	t.Cleanup(server.Close)
	client := endedsessions.New(server.URL, token.Literal("test-pat"), time.Hour)
	env.mgr.SetSessionListing(client.Lifetime(), client.List)
	env.serviceKey = serviceKeyToken(t, env)
}

const roleChanged = http.StatusOK

func (env *sessionsEnv) changeRole(t *testing.T, id int64) (int, map[string]any) {
	return env.admin(http.MethodPut, "/role", id, map[string]string{"role": "editor"})(t)
}

// An answer that comes too late leaves the sign-in as it was, though the
// platform may hold the list: the answer says to try again, and nothing else.
func TestALateAnswerAsksForAnotherTry(t *testing.T) {
	onBothEngines(t, func(t *testing.T, env *sessionsEnv) {
		platform := &slowPlatform{wait: 3500 * time.Millisecond}
		platform.use(t, env)
		who := env.account(t, "late")
		code, out := env.changeRole(t, who.id)
		if code != http.StatusServiceUnavailable || out["error"] != "signed-in devices could not be ended; try again" {
			t.Fatalf("late answer: %d %v", code, out)
		}
		env.assertAccepted(t, who.phone.access)
		platform.set(func(p *slowPlatform) { p.wait = 0 })
		if code, out := env.changeRole(t, who.id); code != roleChanged {
			t.Fatalf("the retry: %d %v", code, out)
		}
		env.assertRefused(t, who.phone.access)
	})
}

func TestARefusedSecondBatchEndsNothingUntilTheRetry(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	env := newSessionsEnv(t, enginePostgres)
	platform := &slowPlatform{refuse: 2}
	platform.use(t, env)
	who := env.account(t, "batches")
	db := directDB(t, env.integrationFixture)
	if _, err := db.Exec(context.Background(),
		`INSERT INTO auth.refresh_tokens (token_hash, family_id, user_id, expiry_date, created_at, revoked)
		 SELECT md5(g::text) || md5('x' || g), gen_random_uuid(), $1, now() + interval '1 day', now(), false
		 FROM generate_series(1, 1200) g`, who.id); err != nil {
		t.Fatal(err)
	}
	code, out := env.changeRole(t, who.id)
	if code != http.StatusServiceUnavailable || out["error"] != errSessionsNotListed.Error() {
		t.Fatalf("second batch refused: %d %v", code, out)
	}
	env.assertAccepted(t, who.phone.access)
	if code, out := env.changeRole(t, who.id); code != roleChanged {
		t.Fatalf("the retry: %d %v", code, out)
	}
	if !platform.has(sessionIDOf(t, who.phone.access)) || !platform.has(sessionIDOf(t, who.laptop.access)) {
		t.Error("the retry did not list both devices")
	}
	env.assertRefused(t, who.phone.access)
}

// An ending that has begun goes on when its caller hangs up, so the platform
// never holds the list of an ending that was dropped for that.
func TestAnEndingGoesOnWhenTheCallerHangsUp(t *testing.T) {
	onBothEngines(t, func(t *testing.T, env *sessionsEnv) {
		platform := &slowPlatform{wait: 700 * time.Millisecond}
		platform.use(t, env)
		who := env.account(t, "hangup")
		db, err := env.mgr.GetStore(context.Background(), "test-org", "test-project")
		if err != nil {
			t.Fatal(err)
		}
		caller, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if err := db.RevokeUserRefreshTokens(caller, who.id); err != nil {
			t.Fatalf("sign-out everywhere: %v", err)
		}
		if !platform.has(sessionIDOf(t, who.phone.access)) {
			t.Error("not listed")
		}
		env.assertRefused(t, who.phone.access)
	})
}

// quickly fails the test when the call takes as long as a wait for the platform.
func quickly(t *testing.T, what string, call func()) {
	t.Helper()
	started := time.Now()
	call()
	if took := time.Since(started); took > 1500*time.Millisecond {
		t.Errorf("%s took %s", what, took)
	}
}

// A silent platform holds none of the project's 10 database connections: the
// endings wait for it, and everybody else is served, who signs in to the very
// account that is being ended included.
func TestASilentPlatformLeavesTheDatabaseToOthers(t *testing.T) {
	onBothEngines(t, func(t *testing.T, env *sessionsEnv) {
		platform := &slowPlatform{}
		platform.use(t, env)
		target, me, other := env.account(t, "role"), env.account(t, "me"), env.account(t, "bystander")
		silent := make(chan struct{})
		platform.set(func(p *slowPlatform) { p.silent = silent })
		defer close(silent)
		before := platform.posts()
		var endings, logins sync.WaitGroup
		defer endings.Wait()
		for range 12 {
			endings.Go(func() {
				if code, out := env.changeRole(t, target.id); code != http.StatusServiceUnavailable || out["error"] != errSessionsNotListed.Error() {
					t.Errorf("a role change: %d %v", code, out)
				}
			})
		}
		for range 4 {
			endings.Go(func() {
				if code := env.logout(t, "global", me.phone); code != http.StatusServiceUnavailable {
					t.Errorf("sign-out everywhere: %d", code)
				}
			})
		}
		for deadline := time.Now().Add(2 * time.Second); platform.posts() < before+16; {
			if time.Now().After(deadline) {
				t.Fatalf("%d of 16 endings are waiting for the platform", platform.posts()-before)
			}
			time.Sleep(20 * time.Millisecond)
		}
		for range 6 {
			logins.Go(func() {
				quickly(t, "a login on the account being ended", func() { env.login(t, me.email, sessionsPass) })
			})
		}
		quickly(t, "another user's GET /user", func() { env.assertAccepted(t, other.phone.access) })
		quickly(t, "another user's login", func() { env.login(t, other.email, sessionsPass) })
		// A plain sign-out of one device goes through whatever the platform does.
		if code := env.logout(t, "", other.laptop); code != http.StatusOK {
			t.Errorf("sign-out of one device: %d", code)
		}
		logins.Wait()
		endings.Wait()
		env.assertAccepted(t, me.phone.access)
		platform.set(func(p *slowPlatform) { p.silent = nil })
		if code, out := env.changeRole(t, target.id); code != roleChanged {
			t.Errorf("once the platform answers: %d %v", code, out)
		}
	})
}

// After a reset an old token signs nobody out; signing out one device twice
// stays no error.
func TestAnEndedTokenSignsNobodyOut(t *testing.T) {
	onBothEngines(t, func(t *testing.T, env *sessionsEnv) {
		who := env.account(t, "thief")
		if code, out := env.reset(t, env.resetToken(t, who.email), nextPass); code != http.StatusOK {
			t.Fatalf("reset: %d %v", code, out)
		}
		fresh := env.login(t, who.email, nextPass)
		second := env.login(t, who.email, nextPass)
		for _, scope := range []string{"global", "others"} {
			old := signIn{access: who.phone.access, refresh: fresh.refresh}
			if code := env.logout(t, scope, old); code != http.StatusUnauthorized {
				t.Errorf("scope %s with an ended token: %d", scope, code)
			}
		}
		env.assertAccepted(t, fresh.access)
		env.assertAccepted(t, second.access)
		if code := env.logout(t, "", who.phone); code != http.StatusOK {
			t.Errorf("sign-out of an ended device: %d", code)
		}
		if code := env.logout(t, "global", fresh); code != http.StatusOK {
			t.Errorf("sign-out everywhere with a live token: %d", code)
		}
		env.assertRefused(t, second.access)
	})
}

// The same for sign-ins that take an account over, each way in, and for the
// sign-ups with that address.
func TestTakeoversLeaveTheDatabaseToOthers(t *testing.T) {
	onBothEngines(t, func(t *testing.T, env *sessionsEnv) {
		platform := &slowPlatform{}
		platform.use(t, env)
		db, err := env.mgr.GetStore(context.Background(), "test-org", "test-project")
		if err != nil {
			t.Fatal(err)
		}
		identity := func(ctx context.Context, email string) (store.Account, error) {
			account, _, err := db.SignInWithIdentity(ctx, store.IdentityClaim{Provider: "github", Subject: email, Email: email}, true)
			return account, err
		}
		proven, err := identity(context.Background(), "proven-"+sessionsEmail)
		if err != nil {
			t.Fatal(err)
		}
		ways := map[string]func(ctx context.Context, email string) error{
			"provider": func(ctx context.Context, email string) error {
				_, err := identity(ctx, email)
				return err
			},
			"code": func(ctx context.Context, email string) error {
				_, _, err := db.SignInWithEmail(ctx, email, "", true)
				return err
			},
			"link": func(ctx context.Context, email string) error {
				_, err := db.LinkIdentity(ctx, proven.ID, store.IdentityClaim{Provider: store.EmailProvider, Subject: store.AddressKey(email), Email: email})
				return err
			},
		}
		other := env.account(t, "bystander")
		for name, takeOver := range ways {
			t.Run(name, func(t *testing.T) {
				target := env.account(t, "taken-by-"+name)
				silent := make(chan struct{})
				platform.set(func(p *slowPlatform) { p.silent = silent })
				var takeovers sync.WaitGroup
				var refused atomic.Int32
				for range 12 {
					takeovers.Go(func() {
						err := takeOver(context.Background(), target.email)
						if err == nil {
							t.Error("a takeover went through although nothing was listed")
						}
						if errors.Is(err, store.ErrSessionsNotListed) {
							refused.Add(1)
						}
					})
				}
				time.Sleep(time.Second)
				quickly(t, "another user's GET /user", func() { env.assertAccepted(t, other.phone.access) })
				quickly(t, "a sign-up with that address", func() {
					if _, taken, err := db.InsertUser(context.Background(), target.email, "hash", ""); err != nil {
						t.Errorf("%v %v", taken, err)
					}
				})
				quickly(t, "a sign-in that takes nothing over", func() {
					if _, err := identity(context.Background(), "proven-"+sessionsEmail); err != nil {
						t.Error(err)
					}
				})
				takeovers.Wait()
				if refused.Load() != 12 {
					t.Errorf("%d of 12 were refused because nothing could be listed", refused.Load())
				}
				close(silent)
				platform.set(func(p *slowPlatform) { p.silent = nil })
				if err := takeOver(context.Background(), target.email); err != nil {
					t.Errorf("the takeover once the platform answers: %v", err)
				}
			})
		}
	})
}
