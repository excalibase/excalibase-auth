package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

// Logical route labels for the auth_rate_limited_total metric. They are a
// small fixed set on purpose (see the metrics package on cardinality).
const (
	routeRegister = "register"
	routeLogin    = "login"
	routeToken    = "token"
	routeOTP      = "otp"
	// routeRefund labels store failures while giving back a hit; it is a
	// log label only, never a metric route.
	routeRefund = "refund"

	grantPassword = "password"

	// errRateLimitUnavailable is the refusal when the shared store cannot
	// count: the limit is unknown, so the request is not let through.
	errRateLimitUnavailable = "rate_limit_unavailable"
	storeRetryAfterSeconds  = 5

	// maxIdentityBodyBytes bounds how much of the request body the identity
	// guard buffers. Login/register payloads are a few hundred bytes; a body
	// beyond this is truncated for the downstream handler, which then fails
	// JSON decoding with the usual 400.
	maxIdentityBodyBytes = 1 << 20
)

// RateLimitConfig is the middleware's view of the limits. Per-IP and
// per-project limiters share Window; the login failure lock uses
// FailureWindow.
type RateLimitConfig struct {
	Window             time.Duration
	RegisterPerIP      int
	LoginPerIP         int
	TokenPerIP         int
	RegisterPerProject int
	LoginFailures      int
	FailureWindow      time.Duration
	TrustedProxyCIDRs  []*net.IPNet
	OTPPerIP           int
}

// RateLimitConfigFrom adapts the env-derived config into middleware terms.
func RateLimitConfigFrom(cfg config.RateLimit) RateLimitConfig {
	return RateLimitConfig{
		Window:             time.Duration(cfg.WindowSeconds) * time.Second,
		RegisterPerIP:      cfg.RegisterPerIP,
		LoginPerIP:         cfg.LoginPerIP,
		TokenPerIP:         cfg.TokenPerIP,
		RegisterPerProject: cfg.RegisterPerProject,
		LoginFailures:      cfg.LoginFailures,
		FailureWindow:      time.Duration(cfg.LoginFailureWindowSeconds) * time.Second,
		TrustedProxyCIDRs:  cfg.TrustedProxyCIDRs,
		OTPPerIP:           cfg.OTPPerIP,
	}
}

// Scopes name each budget in a shared store as "<service>.<limiter>"; the
// stored key is sha256(scope + "|" + key). See docs/rate-limit-keys.md.
const (
	scopeRegisterIP      = "auth.register_ip"
	scopeLoginIP         = "auth.login_ip"
	scopeTokenIP         = "auth.token_ip"
	scopeRegisterProject = "auth.register_project"
	scopeLoginFailures   = "auth.login_failures"
	scopeOTPIP           = "auth.otp_ip"
	scopeRegisterRefund  = "auth.register_refund"
	scopeLoginRefund     = "auth.login_refund"
	scopeTokenRefund     = "auth.token_refund"
)

// RateLimits owns one limiter per policy and exposes a chi middleware per
// credential route. Register/Login/Token each apply the per-IP budget for
// that route; Register additionally caps registrations per project, and
// Login/Token (password grant) share the per-identity failure lock so the
// legacy and OAuth2-shaped entry points cannot be played against each other.
type RateLimits struct {
	registerIP      ratelimit.Budget
	loginIP         ratelimit.Budget
	tokenIP         ratelimit.Budget
	registerProject ratelimit.Budget
	loginFailures   ratelimit.Budget
	otpIP           ratelimit.Budget
	// Refunds of a load refusal are themselves capped per client and window:
	// the attempt still cost a pool and account lookup, so a busy gate must
	// not switch the per-IP limit off for the database.
	registerRefunds ratelimit.Budget
	loginRefunds    ratelimit.Budget
	tokenRefunds    ratelimit.Budget
	trusted         []*net.IPNet
}

// refundAllowance is half a route's per-IP budget, at least one.
func refundAllowance(limit int) int { return max(limit/2, 1) }

// NewRateLimits builds in-process limiters, counted per replica. Options
// (e.g. ratelimit.WithClock) are applied to every limiter.
func NewRateLimits(cfg RateLimitConfig, opts ...ratelimit.Option) *RateLimits {
	return NewRateLimitsFrom(cfg, ratelimit.MemoryFactory(opts...))
}

// NewRateLimitsFrom builds every budget through budget, e.g. a shared
// store's (*ratelimit.Postgres).Budget.
func NewRateLimitsFrom(cfg RateLimitConfig, budget ratelimit.Factory) *RateLimits {
	return &RateLimits{
		registerIP:      budget(scopeRegisterIP, cfg.RegisterPerIP, cfg.Window),
		loginIP:         budget(scopeLoginIP, cfg.LoginPerIP, cfg.Window),
		tokenIP:         budget(scopeTokenIP, cfg.TokenPerIP, cfg.Window),
		registerProject: budget(scopeRegisterProject, cfg.RegisterPerProject, cfg.Window),
		loginFailures:   budget(scopeLoginFailures, cfg.LoginFailures, cfg.FailureWindow),
		otpIP:           budget(scopeOTPIP, cfg.OTPPerIP, cfg.Window),
		registerRefunds: budget(scopeRegisterRefund, refundAllowance(cfg.RegisterPerIP), cfg.Window),
		loginRefunds:    budget(scopeLoginRefund, refundAllowance(cfg.LoginPerIP), cfg.Window),
		tokenRefunds:    budget(scopeTokenRefund, refundAllowance(cfg.TokenPerIP), cfg.Window),
		trusted:         cfg.TrustedProxyCIDRs,
	}
}

// Register throttles POST /register per client IP and per project.
func (rl *RateLimits) Register(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		ip := rl.clientIP(r)
		ipHit, ok := admit(w, r, routeRegister, rl.registerIP, ip)
		if !ok {
			return
		}
		project := chi.URLParam(r, "projectId")
		var projectHit ratelimit.Decision
		if project != "" {
			if projectHit, ok = admit(w, r, routeRegister, rl.registerProject, project); !ok {
				refund(ctx, rl.registerIP, ip, ipHit)
				return
			}
		}
		serveRefundingBusy(w, r, next, rl.registerRefunds, ip, func() {
			refund(ctx, rl.registerIP, ip, ipHit)
			if project != "" {
				refund(ctx, rl.registerProject, project, projectHit)
			}
		})
	})
}

// Guest throttles POST /guest per client IP only: the project-wide cap is
// counted in the project's database, so guests leave /register's budget alone.
func (rl *RateLimits) Guest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admit(w, r, routeRegister, rl.registerIP, rl.clientIP(r)); ok {
			next.ServeHTTP(w, r)
		}
	})
}

// AllowSignup spends one of the project's sign-ups, the budget POST /register
// draws on, for an account made elsewhere. A budget it cannot read refuses.
func (rl *RateLimits) AllowSignup(ctx context.Context, projectID string) bool {
	decision, err := rl.registerProject.Allow(ctx, projectID)
	if err != nil {
		logStoreFailure(routeRegister, err)
		return false
	}
	if decision.Blocked() {
		metrics.RateLimited.WithLabelValues(routeRegister).Inc()
		return false
	}
	return true
}

// OTP throttles POST /otp, which sends mail, per client IP. The per-address
// and per-project budgets live in the project's database.
func (rl *RateLimits) OTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admit(w, r, routeOTP, rl.otpIP, rl.clientIP(r)); ok {
			next.ServeHTTP(w, r)
		}
	})
}

// Login throttles POST /login per client IP and locks an identity after
// repeated failures.
func (rl *RateLimits) Login(next http.Handler) http.Handler {
	guarded := rl.identityGuard(next, routeLogin, func(c credentials) string { return c.Email })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := rl.clientIP(r)
		hit, ok := admit(w, r, routeLogin, rl.loginIP, ip)
		if !ok {
			return
		}
		serveRefundingBusy(w, r, guarded, rl.loginRefunds, ip, func() { refund(r.Context(), rl.loginIP, ip, hit) })
	})
}

// Token throttles POST /token per client IP; the password grant additionally
// shares the /login identity lock.
func (rl *RateLimits) Token(next http.Handler) http.Handler {
	guarded := rl.identityGuard(next, routeToken, func(c credentials) string {
		if c.GrantType != grantPassword {
			return ""
		}
		return c.Email
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := rl.clientIP(r)
		hit, ok := admit(w, r, routeToken, rl.tokenIP, ip)
		if !ok {
			return
		}
		serveRefundingBusy(w, r, guarded, rl.tokenRefunds, ip, func() { refund(r.Context(), rl.tokenIP, ip, hit) })
	})
}

// PasswordLockedOut is whether an address used up its failed password checks;
// a password checked on another route shares the sign-in lock. A lock it
// cannot read is an error, which callers must refuse (see RefuseUncounted).
func (rl *RateLimits) PasswordLockedOut(ctx context.Context, address string) (bool, error) {
	decision, err := rl.loginFailures.Exhausted(ctx, ratelimit.IdentityKey(address))
	if err != nil {
		return false, err
	}
	return decision.Blocked(), nil
}

// RefuseUncounted answers 503 with Retry-After for a limit the store could
// not read, for routes that check limits outside the middleware.
func RefuseUncounted(w http.ResponseWriter, route string, err error) {
	refuseUncounted(w, route, err)
}

// RecordPasswordCheck charges a failed check to the address or clears its count.
func (rl *RateLimits) RecordPasswordCheck(ctx context.Context, address string, matched bool) {
	rl.recordOutcome(ctx, routeLogin, ratelimit.IdentityKey(address), matched)
}

// recordOutcome charges a failure to the identity lock or clears it. The
// response is already decided, so a store error is only logged. The charge
// outlives the request: a client that hangs up must still pay for its guess.
func (rl *RateLimits) recordOutcome(ctx context.Context, route, key string, matched bool) {
	ctx = context.WithoutCancel(ctx)
	var err error
	if matched {
		err = rl.loginFailures.Reset(ctx, key)
	} else {
		_, err = rl.loginFailures.Allow(ctx, key)
	}
	if err != nil {
		logStoreFailure(route, err)
	}
}

type busyKey struct{}

// MarkBusy tells the rate limiter the request was refused because password
// hashing was at capacity, so nothing was checked. A no-op outside a limited
// route.
func MarkBusy(ctx context.Context) {
	if flag, ok := ctx.Value(busyKey{}).(*atomic.Bool); ok {
		flag.Store(true)
	}
}

// serveRefundingBusy runs next and calls refund when it reported a load
// refusal: no password was checked, so the attempt must not spend the caller's
// budget, or a flood could lock out the clients it crowded out. Refunds are
// capped per client by allowance, since each attempt still cost a lookup. Other
// 5xx still spend the budget, since they may have cost a vault or database
// round trip.
func serveRefundingBusy(w http.ResponseWriter, r *http.Request, next http.Handler, allowance ratelimit.Budget, client string, giveBack func()) {
	busy := &atomic.Bool{}
	next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), busyKey{}, busy)))
	if !busy.Load() {
		return
	}
	// An allowance the store cannot count keeps the charge: refunding blind
	// would let a store outage switch the limit off.
	decision, err := allowance.Allow(r.Context(), client)
	if err != nil {
		logStoreFailure(routeRefund, err)
		return
	}
	if decision.Allowed {
		giveBack()
	}
}

// admit spends one hit of budget for key. When the request may not go on it
// has written the refusal: 429 past the limit, 503 when the store cannot say.
func admit(w http.ResponseWriter, r *http.Request, route string, budget ratelimit.Budget, key string) (ratelimit.Decision, bool) {
	decision, err := budget.Allow(r.Context(), key)
	if err != nil {
		refuseUncounted(w, route, err)
		return decision, false
	}
	if decision.Blocked() {
		reject(w, route, decision)
		return decision, false
	}
	return decision, true
}

// refund gives back a hit whose work never ran; failing that, the hit stays
// spent, which errs on the side of the limit.
func refund(ctx context.Context, budget ratelimit.Budget, key string, taken ratelimit.Decision) {
	if err := budget.Refund(ctx, key, taken); err != nil {
		logStoreFailure(routeRefund, err)
	}
}

func (rl *RateLimits) clientIP(r *http.Request) string {
	return ratelimit.ClientIP(r, rl.trusted)
}

// credentials is the subset of the login/token body needed to derive the
// identity key. The raw value is hashed immediately and never logged.
type credentials struct {
	Email     string `json:"email"`
	GrantType string `json:"grant_type"`
}

// identityGuard implements "check before, charge after": a locked identity
// is rejected without touching the database; otherwise the handler runs and
// its status decides whether to record a failure (401/403) or clear the
// counter (2xx). Other statuses (400, 5xx) leave the counter untouched.
func (rl *RateLimits) identityGuard(next http.Handler, route string, identityOf func(credentials) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := ratelimit.IdentityKey(identityOf(peekCredentials(r)))
		if key == "" {
			next.ServeHTTP(w, r)
			return
		}
		decision, err := rl.loginFailures.Exhausted(r.Context(), key)
		if err != nil {
			refuseUncounted(w, route, err)
			return
		}
		if decision.Blocked() {
			reject(w, route, decision)
			return
		}
		ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		switch status := ww.Status(); {
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			rl.recordOutcome(r.Context(), route, key, false)
		case status >= 200 && status < 300:
			rl.recordOutcome(r.Context(), route, key, true)
		}
	})
}

// peekCredentials reads the body to extract the identity and puts an
// equivalent body back so the handler can decode it again. A malformed body
// yields zero credentials; validation stays the handler's responsibility.
func peekCredentials(r *http.Request) credentials {
	var creds credentials
	if r.Body == nil {
		return creds
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxIdentityBodyBytes))
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return credentials{}
	}
	_ = json.Unmarshal(body, &creds)
	return creds
}

// refuseUncounted answers 503 with Retry-After when the shared store could
// not count the request: the limit is unknown, so the request does not pass.
// The log names the route and the kind of failure, never the store's details.
func refuseUncounted(w http.ResponseWriter, route string, err error) {
	logStoreFailure(route, err)
	writeRetryLater(w, http.StatusServiceUnavailable, errRateLimitUnavailable, storeRetryAfterSeconds)
}

func logStoreFailure(route string, err error) {
	log.Printf("auth.rate_limit.store_failed route=%s cause=%s", route, ratelimit.Cause(err))
}

// reject writes the 429 contract: Retry-After header, JSON body with the
// same value, and one metric increment for the route.
func reject(w http.ResponseWriter, route string, decision ratelimit.Decision) {
	seconds := int(math.Ceil(decision.RetryAfter.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	metrics.RateLimited.WithLabelValues(route).Inc()
	writeRetryLater(w, http.StatusTooManyRequests, "rate_limited", seconds)
}

func writeRetryLater(w http.ResponseWriter, status int, code string, seconds int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":      code,
		"retryAfter": seconds,
	})
}

// AdmitLookup spends one hit of the per-IP /token budget for a request that
// needs a project lookup against provisioning, so lookups share that
// allowance instead of opening a second bucket. It has written the refusal
// when it returns false.
func (rl *RateLimits) AdmitLookup(w http.ResponseWriter, r *http.Request) bool {
	_, ok := admit(w, r, routeToken, rl.tokenIP, rl.clientIP(r))
	return ok
}
