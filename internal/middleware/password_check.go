package middleware

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/ratelimit"
)

const (
	// maxCheckWait is how long a sign-in waits while other checks of the same
	// account hold every place.
	maxCheckWait   = 5 * time.Second
	firstCheckPoll = 10 * time.Millisecond
	lastCheckPoll  = 200 * time.Millisecond
	// How many sign-ins may wait at once in this copy, so that waiting cannot
	// fill the store's pool or the memory.
	maxWaitingPerAccount = 32
	maxWaitingPerCopy    = 256

	maxWaitingBody = 16 << 10

	tooManyAtOnce           = "Too many sign-ins for this account at the same moment. Try again in a moment."
	tooManyAtOnceRetryAfter = 1
)

// waitingRoom counts the sign-ins waiting for a place.
type waitingRoom struct {
	mu      sync.Mutex
	total   int
	waiting map[string]int
}

func (room *waitingRoom) enter(key string) bool {
	room.mu.Lock()
	defer room.mu.Unlock()
	if room.total >= maxWaitingPerCopy || room.waiting[key] >= maxWaitingPerAccount {
		return false
	}
	if room.waiting == nil {
		room.waiting = map[string]int{}
	}
	room.total++
	room.waiting[key]++
	return true
}

func (room *waitingRoom) leave(key string) {
	room.mu.Lock()
	defer room.mu.Unlock()
	room.total--
	if room.waiting[key]--; room.waiting[key] <= 0 {
		delete(room.waiting, key)
	}
}

func (room *waitingRoom) count() int {
	room.mu.Lock()
	defer room.mu.Unlock()
	return room.total
}

// reserve asks for a place, and while running checks hold them all waits a
// bounded time for one.
func (rl *RateLimits) reserve(ctx context.Context, key string, mayWait bool) (ratelimit.Admission, error) {
	// A reservation that was made must be known, so the caller hanging up does
	// not abandon the store call half way.
	ask := func(ctx context.Context) (ratelimit.Admission, error) {
		return rl.loginFailures.Reserve(context.WithoutCancel(ctx), key)
	}
	admission, err := ask(ctx)
	if err != nil || !admission.Busy || !mayWait || !rl.waiting.enter(key) {
		return admission, err
	}
	defer rl.waiting.leave(key)
	deadline := time.NewTimer(rl.checkWait)
	defer deadline.Stop()
	for pause := firstCheckPoll; admission.Busy && err == nil; pause = min(2*pause, lastCheckPoll) {
		select {
		case <-ctx.Done():
			return admission, nil
		case <-deadline.C:
			return admission, nil
		case <-time.After(pause + rand.N(pause)):
			// The wait has its own bound; it must not use up the
			// request's allowance for the store.
			admission, err = ask(ratelimit.WithStoreTime(ctx))
		}
	}
	return admission, err
}

// PasswordCheck is one admitted password check. Close it in all cases.
type PasswordCheck struct {
	ctx     context.Context
	route   string
	check   ratelimit.Check
	settled bool
}

// Settle records whether the password was right. A store error is only logged:
// the answer is already decided.
func (c *PasswordCheck) Settle(matched bool) {
	outcome := c.check.Wrong
	if matched {
		outcome = c.check.Right
	}
	c.finish(outcome)
}

// Close gives the place back if nothing was settled.
func (c *PasswordCheck) Close() { c.finish(c.check.Unknown) }

// finish outlives the request: a caller that hangs up still pays for a guess.
func (c *PasswordCheck) finish(outcome func(context.Context) error) {
	if c.settled {
		return
	}
	c.settled = true
	if err := outcome(ratelimit.WithStoreTime(c.ctx)); err != nil {
		logStoreFailure(c.route, err)
	}
}

type passwordCheckKey struct{}

// PasswordChecked settles the check held for this request as soon as the
// password was compared, so that later work holds no place. A no-op without one.
func PasswordChecked(ctx context.Context, matched bool) {
	if check, ok := ctx.Value(passwordCheckKey{}).(*PasswordCheck); ok {
		check.Settle(matched)
	}
}

// PasswordCheckedUncounted settles the check held for this request without
// counting it either way: the place is given back and earlier failures stay.
func PasswordCheckedUncounted(ctx context.Context) {
	if check, ok := ctx.Value(passwordCheckKey{}).(*PasswordCheck); ok {
		check.Close()
	}
}

// BeginPasswordCheck admits one check of a project's address, under the lock
// sign-in uses. When it may not run it has written the refusal.
func (rl *RateLimits) BeginPasswordCheck(w http.ResponseWriter, r *http.Request, route, projectID, address string) (*PasswordCheck, bool) {
	// The caller keeps what it read of the request while it waits.
	small := r.ContentLength >= 0 && r.ContentLength <= maxWaitingBody
	return rl.beginCheck(w, r, route, ratelimit.IdentityKey(projectID, address), small)
}

func (rl *RateLimits) beginCheck(w http.ResponseWriter, r *http.Request, route, key string, mayWait bool) (*PasswordCheck, bool) {
	admission, err := rl.reserve(r.Context(), key, mayWait)
	switch {
	case err != nil:
		refuseUncounted(w, route, err)
	case admission.Check != nil:
		return &PasswordCheck{ctx: context.WithoutCancel(r.Context()), route: route, check: admission.Check}, true
	case admission.Busy:
		// No password was checked, so the attempt is not charged to the client.
		MarkBusy(r.Context())
		rejectAtOnce(w, route)
	default:
		reject(w, route, ratelimit.Decision{RetryAfter: admission.RetryAfter})
	}
	return nil, false
}

func rejectAtOnce(w http.ResponseWriter, route string) {
	metrics.RateLimited.WithLabelValues(route).Inc()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", strconv.Itoa(tooManyAtOnceRetryAfter))
	w.WriteHeader(http.StatusTooManyRequests)
	// The status is already sent; a client that left cannot be told more.
	_ = json.NewEncoder(w).Encode(map[string]any{errorField: tooManyAtOnce, "retryAfter": tooManyAtOnceRetryAfter})
}
