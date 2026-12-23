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
	if !ratelimit.HasStoreTime(ctx) {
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

func (b timedBudget) Reset(ctx context.Context, _ string) error {
	b.note(ctx, "reset")
	return nil
}

func TestEveryLimitedRouteGivesTheStoreOneAllowance(t *testing.T) {
	var untimed []string
	limits := NewRateLimitsFrom(testConfig(), func(string, int, time.Duration) ratelimit.Budget { return timedBudget{&untimed} })
	for name, limit := range map[string]func(http.Handler) http.Handler{
		"register": limits.Register, "guest": limits.Guest, "otp": limits.OTP, "login": limits.Login, "token": limits.Token,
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
	r := newTestRouter(testConfig(), &fakeClock{now: time.Unix(1_700_000_000, 0)}, http.StatusOK)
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
