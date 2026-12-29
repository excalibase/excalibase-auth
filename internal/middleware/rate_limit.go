package middleware

import (
	"context"
	"encoding/json"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/domain"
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

	// wrongPasswordWindow is the window of RateLimitConfig.LoginPerIP. The
	// platform's Studio sign-in has the same limit (EXC-1419).
	wrongPasswordWindow = 10 * time.Minute

	grantPassword = "password"

	// errRateLimitUnavailable is the refusal when the shared store cannot
	// count: the limit is unknown, so the request is not let through.
	errRateLimitUnavailable = "rate_limit_unavailable"
	storeRetryAfterSeconds  = 5
)

// RateLimitConfig is the middleware's view of the limits. Per-IP and
// per-project limiters share Window; the login failure lock uses
// FailureWindow. LoginPerIP is the wrong passwords one address may send in
// wrongPasswordWindow, over /login and the /token password grant together;
// right passwords are never counted.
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
	scopeWrongPasswordIP = "auth.wrong_password_ip"
	scopeTokenIP         = "auth.token_ip"
	scopeRegisterProject = "auth.register_project"
	scopeLoginFailures   = "auth.login_failures"
	scopeOTPIP           = "auth.otp_ip"
	scopeRegisterRefund  = "auth.register_refund"
	scopeTokenRefund     = "auth.token_refund"
)

// RateLimits owns one limiter per policy and exposes a chi middleware per
// credential route. Register/Login/Token each apply the per-IP budget for
// that route; Register additionally caps registrations per project, and
// Login/Token (password grant) share the per-identity failure lock so the
// legacy and OAuth2-shaped entry points cannot be played against each other.
type RateLimits struct {
	registerIP      ratelimit.Budget
	wrongPasswordIP ratelimit.Budget
	tokenIP         ratelimit.Budget
	registerProject ratelimit.Budget
	loginFailures   ratelimit.Budget
	otpIP           ratelimit.Budget
	rightSignIns    ratelimit.Budget
	// Refunds of a load refusal are themselves capped per client and window:
	// the attempt still cost a pool and account lookup, so a busy gate must
	// not switch the per-IP limit off for the database.
	registerRefunds ratelimit.Budget
	tokenRefunds    ratelimit.Budget
	trusted         []*net.IPNet
	waiting         waitingRoom
	checkWait       time.Duration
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
		wrongPasswordIP: budget(scopeWrongPasswordIP, cfg.LoginPerIP, wrongPasswordWindow),
		tokenIP:         budget(scopeTokenIP, cfg.TokenPerIP, cfg.Window),
		registerProject: budget(scopeRegisterProject, cfg.RegisterPerProject, cfg.Window),
		loginFailures:   budget(scopeLoginFailures, cfg.LoginFailures, cfg.FailureWindow),
		otpIP:           budget(scopeOTPIP, cfg.OTPPerIP, cfg.Window),
		rightSignIns:    budget(scopeRightSignIn, rightSignInsPerAccount, rightSignInWindow),
		registerRefunds: budget(scopeRegisterRefund, refundAllowance(cfg.RegisterPerIP), cfg.Window),
		tokenRefunds:    budget(scopeTokenRefund, refundAllowance(cfg.TokenPerIP), cfg.Window),
		trusted:         cfg.TrustedProxyCIDRs,
		checkWait:       maxCheckWait,
	}
}

// Register throttles POST /register per client IP and per project.
func (rl *RateLimits) Register(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = timedRequest(r)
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
		r = timedRequest(r)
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
		r = timedRequest(r)
		if _, ok := admit(w, r, routeOTP, rl.otpIP, rl.clientIP(r)); ok {
			next.ServeHTTP(w, r)
		}
	})
}

// Login locks an identity after repeated failures, and a client address after
// many wrong passwords. Nothing limits how many right ones an address sends.
func (rl *RateLimits) Login(next http.Handler) http.Handler {
	guarded := rl.wrongPasswords(routeLogin, identityGuard(rl, next, routeLogin, func(body domain.LoginRequest) signIn[domain.LoginRequest] {
		return signIn[domain.LoginRequest]{body, body.Email, body.Password, true}
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		guarded.ServeHTTP(w, timedRequest(r))
	})
}

// Token throttles POST /token: the password grant as /login does, sharing both
// limits, and every other grant by the /token per-IP budget.
func (rl *RateLimits) Token(next http.Handler) http.Handler {
	guarded := identityGuard(rl, next, routeToken, func(body domain.TokenRequest) signIn[domain.TokenRequest] {
		if body.GrantType != grantPassword {
			return signIn[domain.TokenRequest]{body: body}
		}
		// Only what a password sign-in needs is kept while it waits.
		held := domain.TokenRequest{GrantType: body.GrantType, Email: body.Email, Password: body.Password}
		return signIn[domain.TokenRequest]{held, body.Email, body.Password, true}
	})
	password, other := rl.wrongPasswords(routeToken, guarded), rl.tokenBudget(guarded)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = timedRequest(r)
		// A body that cannot be read goes the budgeted way, where the guard refuses it.
		body, err := RequestBody[domain.TokenRequest](r)
		if err != nil {
			other.ServeHTTP(w, r)
			return
		}
		r = withRequestBody(r, body)
		if body.GrantType == grantPassword {
			password.ServeHTTP(w, r)
			return
		}
		other.ServeHTTP(w, r)
	})
}

// wrongPasswords refuses an address that has used up its wrong passwords, and
// counts each answer that says the password was wrong: the 401 an unknown
// account gets too. Guesses still waiting are not counted yet.
func (rl *RateLimits) wrongPasswords(route string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := rl.clientIP(r)
		decision, err := rl.wrongPasswordIP.Exhausted(r.Context(), ip)
		if err != nil {
			refuseUncounted(w, route, err)
			return
		}
		if decision.Blocked() {
			reject(w, route, decision)
			return
		}
		answer := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(answer, r)
		if answer.Status() != http.StatusUnauthorized {
			return
		}
		// A caller that has hung up still pays for the guess.
		ctx := ratelimit.WithStoreTime(context.WithoutCancel(r.Context()))
		if _, err := rl.wrongPasswordIP.Allow(ctx, ip); err != nil {
			logStoreFailure(route, err)
		}
	})
}

// TokenPerIP draws a request from the /token per-IP budget and nothing else,
// for the routes that share it but take no sign-in body.
func (rl *RateLimits) TokenPerIP(next http.Handler) http.Handler {
	return rl.tokenBudget(next)
}

// tokenBudget spends the /token per-IP budget around guarded.
func (rl *RateLimits) tokenBudget(guarded http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = timedRequest(r)
		ip := rl.clientIP(r)
		hit, ok := admit(w, r, routeToken, rl.tokenIP, ip)
		if !ok {
			return
		}
		serveRefundingBusy(w, r, guarded, rl.tokenRefunds, ip, func() { refund(r.Context(), rl.tokenIP, ip, hit) })
	})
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
	return ratelimit.ClientKey(ratelimit.ClientIP(r, rl.trusted))
}

// timedRequest is r with one allowance of waiting for a shared store.
func timedRequest(r *http.Request) *http.Request {
	return r.WithContext(ratelimit.WithStoreTime(r.Context()))
}

// signIn is what a sign-in body asks for: the value its handler gets and,
// when it checks a password, the address and password.
type signIn[T signInBody] struct {
	body              T
	address, password string
	checksPassword    bool
}

// identityGuard holds the sign-in lock of one address in one project around
// the handler: a place is reserved before the password is checked and settled
// by PasswordChecked, or else by the handler's status. A password sign-in
// without an address or with oversized credentials is refused, as is a body
// RequestBody cannot read.
func identityGuard[T signInBody](rl *RateLimits, next http.Handler, route string, read func(T) signIn[T]) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := RequestBody[T](r)
		if err != nil {
			refuseUnreadableBody(w)
			return
		}
		asked := read(body)
		r = withRequestBody(r, asked.body)
		if !asked.checksPassword {
			next.ServeHTTP(w, r)
			return
		}
		key := ratelimit.IdentityKey(chi.URLParam(r, projectIDParam), asked.address)
		if key == "" || !withinBounds(asked.address, asked.password) {
			refuseUnreadableBody(w)
			return
		}
		check, ok := rl.beginCheck(w, r, route, key, true)
		if !ok {
			return
		}
		// Whatever ends the handler, the place is given back.
		defer check.Close()
		r = r.WithContext(context.WithValue(r.Context(), passwordCheckKey{}, check))
		ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		switch status := ww.Status(); {
		case status == http.StatusUnauthorized:
			check.Settle(false)
		case status >= 200 && status < 300:
			check.Settle(true)
		}
	})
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
