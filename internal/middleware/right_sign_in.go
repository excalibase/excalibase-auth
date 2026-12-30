package middleware

import (
	"context"
	"strconv"
	"time"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/ratelimit"
)

// One account may open this many sessions with its password per window from one
// address: each is a refresh token kept in the project's database. Counted per
// address so that a stranger who has the password never uses up the owner's
// sign-ins from another. The platform's Studio sign-in does the same (EXC-1419).
const (
	rightSignInsPerAccount = 30
	rightSignInWindow      = time.Minute
	scopeRightSignIn       = "auth.right_sign_in"
)

// RightSignIn counts a right password against its account at the caller's
// address. A wait over zero refuses the sign-in for that long; an error means it
// could not be counted.
func (rl *RateLimits) RightSignIn(ctx context.Context, projectID string, userID int64, address string) (time.Duration, error) {
	// The wait for a turn must not have used up the allowance for this count.
	ctx = ratelimit.WithStoreTime(ctx)
	decision, err := rl.rightSignIns.Allow(ctx, projectID+"|"+strconv.FormatInt(userID, 10)+"|"+address)
	if err != nil {
		logStoreFailure(routeLogin, err)
		return 0, err
	}
	if decision.Blocked() {
		metrics.RateLimited.WithLabelValues(routeLogin).Inc()
		return max(decision.RetryAfter, time.Second), nil
	}
	return 0, nil
}
