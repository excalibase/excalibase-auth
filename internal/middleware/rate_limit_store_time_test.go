package middleware

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
)

// timedBudget records whether each call came with a request's store allowance.
type timedBudget struct{ untimed *[]string }

func (b timedBudget) note(ctx context.Context, call string) {
	if ratelimit.StoreTime(ctx) == nil {
		*b.untimed = append(*b.untimed, call)
	}
}

func (b timedBudget) Allow(ctx context.Context, _ string) (ratelimit.Decision, error) {
	b.note(ctx, "allow")
	return ratelimit.Decision{Allowed: true}, nil
}

func (b timedBudget) Exhausted(ctx context.Context, _ string) (ratelimit.Decision, error) {
	b.note(ctx, "exhausted")
	return ratelimit.Decision{Allowed: true}, nil
}

func (b timedBudget) Refund(ctx context.Context, _ string, _ ratelimit.Decision) error {
	b.note(ctx, "refund")
	return nil
}

func (b timedBudget) Reserve(ctx context.Context, _ string) (ratelimit.Admission, error) {
	b.note(ctx, "reserve")
	return ratelimit.Admission{Check: timedCheck{b}}, nil
}

type timedCheck struct{ b timedBudget }

func (c timedCheck) Wrong(ctx context.Context) error   { c.b.note(ctx, "wrong"); return nil }
func (c timedCheck) Right(ctx context.Context) error   { c.b.note(ctx, "right"); return nil }
func (c timedCheck) Unknown(ctx context.Context) error { c.b.note(ctx, "unknown"); return nil }

func (b timedBudget) Reset(ctx context.Context, _ string) error {
	b.note(ctx, "reset")
	return nil
}

func TestEveryLimitedRouteGivesTheStoreOneAllowance(t *testing.T) {
	var untimed []string
	limits := NewRateLimitsFrom(testConfig(), func(string, int, time.Duration) ratelimit.Budget { return timedBudget{&untimed} })
	for name, limit := range map[string]func(http.Handler) http.Handler{
		"register": limits.Register, "guest": limits.Guest, "otp": limits.OTP, "login": limits.Login, "token": limits.Token,
		"token per ip": limits.TokenPerIP,
	} {
		untimed = nil
		post(limit(statusHandler(http.StatusUnauthorized)), testLoginPath, "203.0.113.1", passwordGrantBody)
		if len(untimed) != 0 {
			t.Errorf("%s: calls without an allowance: %v", name, untimed)
		}
	}
}

// One subscriber usually holds a whole IPv6 /64.
func TestIPv6AddressesOfOneNetworkShareABudget(t *testing.T) {
	cfg := testConfig()
	cfg.LoginFailures = 100
	r := newTestRouter(cfg, &fakeClock{now: time.Unix(1_700_000_000, 0)}, http.StatusUnauthorized)
	send := func(ip string) int { return post(r, testLoginPath, "["+ip+"]", loginBody).Code }
	for i, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"} {
		if got := send(ip); got == http.StatusTooManyRequests {
			t.Fatalf("request %d limited early", i+1)
		}
	}
	if got := send("2001:db8:1:2::4"); got != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429 for the same /64", got)
	}
	if got := send("2001:db8:1:3::1"); got == http.StatusTooManyRequests {
		t.Fatal("another /64 must not share the budget")
	}
}

const passwordGrantBody = `{"grant_type":"password","email":"alice@example.com","password":"x"}`

// busyTwice is out of places for two asks, and records each ask's allowance.
type busyTwice struct {
	timedBudget
	seen *[]any
}

func (b busyTwice) Reserve(ctx context.Context, _ string) (ratelimit.Admission, error) {
	*b.seen = append(*b.seen, ratelimit.StoreTime(ctx))
	if len(*b.seen) < 3 {
		return ratelimit.Admission{Busy: true}, nil
	}
	return ratelimit.Admission{Check: timedCheck{b.timedBudget}}, nil
}

// Waiting for a place must not use the request's allowance up, or a sign-in
// that waited would be counted per replica.
func TestEveryAskForAPlaceAfterTheFirstHasItsOwnAllowance(t *testing.T) {
	var untimed []string
	var seen []any
	limits := NewRateLimitsFrom(testConfig(), func(string, int, time.Duration) ratelimit.Budget {
		return busyTwice{timedBudget{&untimed}, &seen}
	})
	post(limits.Login(statusHandler(http.StatusOK)), testLoginPath, "203.0.113.1", loginBody)
	if len(seen) != 3 || seen[0] == nil || seen[1] == nil || seen[1] == seen[0] || seen[2] == seen[1] {
		t.Fatalf("allowances %p", seen)
	}
}
