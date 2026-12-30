package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// deadStore is a shared store that can never answer: its pool is closed and
// points at a port nothing listens on.
func deadStore(t *testing.T) *ratelimit.Postgres {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://nobody:x@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	return ratelimit.NewPostgres(pool)
}

// reachedRouter mounts every limited route over a handler that records being
// reached.
func reachedRouter(limits *RateLimits, reached *bool) chi.Router {
	handler := func(w http.ResponseWriter, _ *http.Request) {
		*reached = true
		w.WriteHeader(http.StatusOK)
	}
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.With(limits.Register).Post("/register", handler)
		r.With(limits.Guest).Post("/guest", handler)
		r.With(limits.Login).Post("/login", handler)
		r.With(limits.Token).Post("/token", handler)
		r.With(limits.OTP).Post("/otp", handler)
	})
	return r
}

func assertStoreRefusal(t *testing.T, path string, rr interface {
	Result() *http.Response
}, reached bool) {
	t.Helper()
	res := rr.Result()
	defer res.Body.Close()
	if reached {
		t.Fatalf("%s: the request passed while the limiter could not count it", path)
	}
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("%s: got %d, want 503", path, res.StatusCode)
	}
	if res.Header.Get("Retry-After") == "" {
		t.Fatalf("%s: no Retry-After", path)
	}
	var body map[string]any
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != errRateLimitUnavailable {
		t.Fatalf("%s: body %v", path, body)
	}
}

func TestSharedRateLimits_EveryRouteFailsClosedWhenTheStoreIsDown(t *testing.T) {
	limits := NewRateLimitsFrom(testConfig(), deadStore(t).Budget)
	for _, path := range []string{
		testRegisterPath, "/auth/org/proj/guest", testLoginPath, testTokenPath, "/auth/org/proj/otp",
	} {
		reached := false
		rr := post(reachedRouter(limits, &reached), path, "203.0.113.1", loginBody)
		assertStoreRefusal(t, path, rr, reached)
	}
	ctx := context.Background()
	if limits.AllowSignup(ctx, "proj") {
		t.Fatal("AllowSignup allowed a sign-up it could not count")
	}
}

// failing is a budget whose store always errors.
type failing struct{}

var errStoreDown = errors.New("store down")

func (failing) Allow(context.Context, string) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, errStoreDown
}

func (failing) Exhausted(context.Context, string) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, errStoreDown
}

func (failing) Refund(context.Context, string, ratelimit.Decision) error { return errStoreDown }
func (failing) Reset(context.Context, string) error                      { return errStoreDown }
func (failing) Reserve(context.Context, string) (ratelimit.Admission, error) {
	return ratelimit.Admission{}, errStoreDown
}

// failingScope keeps every budget in memory except scope, which errors.
func failingScope(scope string, opts ...ratelimit.Option) ratelimit.Factory {
	memory := ratelimit.MemoryFactory(opts...)
	return func(name string, limit int, window time.Duration) ratelimit.Budget {
		if name == scope {
			return failing{}
		}
		return memory(name, limit, window)
	}
}

// A place on the identity lock that cannot be reserved must be refused, or a store outage would switch the brute-force lock off.
func TestSharedRateLimits_IdentityLockFailsClosed(t *testing.T) {
	limits := NewRateLimitsFrom(testConfig(), failingScope(scopeLoginFailures))
	passwordGrant := `{"grant_type":"password","email":"alice@example.com","password":"x"}`
	for path, body := range map[string]string{testLoginPath: loginBody, testTokenPath: passwordGrant} {
		reached := false
		rr := post(reachedRouter(limits, &reached), path, "203.0.113.1", body)
		assertStoreRefusal(t, path, rr, reached)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/user", nil)
	if _, ok := limits.BeginPasswordCheck(rr, req, routeLogin, "proj", "alice@example.com"); ok || rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a place that could not be reserved: admitted=%v status=%d", ok, rr.Code)
	}
}

func TestSharedRateLimits_ProjectBudgetErrorRefusesRegister(t *testing.T) {
	limits := NewRateLimitsFrom(testConfig(), failingScope(scopeRegisterProject))
	reached := false
	rr := post(reachedRouter(limits, &reached), testRegisterPath, "203.0.113.1", "{}")
	assertStoreRefusal(t, testRegisterPath, rr, reached)
	if limits.AllowSignup(context.Background(), "proj") {
		t.Fatal("AllowSignup allowed on a store error")
	}
}

type budgetSpec struct {
	limit  int
	window time.Duration
}

func TestRateLimits_ScopesFollowTheServiceDotNameConvention(t *testing.T) {
	cfg := testConfig()
	got := map[string]budgetSpec{}
	memory := ratelimit.MemoryFactory()
	NewRateLimitsFrom(cfg, func(scope string, limit int, window time.Duration) ratelimit.Budget {
		if _, dup := got[scope]; dup {
			t.Fatalf("scope %s is built twice", scope)
		}
		got[scope] = budgetSpec{limit, window}
		return memory(scope, limit, window)
	})
	want := map[string]budgetSpec{
		"auth.register_ip":       {cfg.RegisterPerIP, cfg.Window},
		"auth.wrong_password_ip": {cfg.LoginPerIP, wrongPasswordWindow},
		"auth.token_ip":          {cfg.TokenPerIP, cfg.Window},
		"auth.right_sign_in":     {rightSignInsPerAccount, rightSignInWindow},
		"auth.register_project":  {cfg.RegisterPerProject, cfg.Window},
		"auth.login_failures":    {cfg.LoginFailures, cfg.FailureWindow},
		"auth.otp_ip":            {cfg.OTPPerIP, cfg.Window},
		"auth.register_refund":   {refundAllowance(cfg.RegisterPerIP), cfg.Window},
		"auth.token_refund":      {refundAllowance(cfg.TokenPerIP), cfg.Window},
	}
	if len(got) != len(want) {
		t.Fatalf("scopes %v, want %v", got, want)
	}
	for scope, spec := range want {
		if got[scope] != spec {
			t.Errorf("%s: got %+v, want %+v", scope, got[scope], spec)
		}
	}
}

// ctxBound is a memory budget that, like a real store, fails once its
// context is done.
type ctxBound struct{ ratelimit.Budget }

func (b ctxBound) Allow(ctx context.Context, key string) (ratelimit.Decision, error) {
	if err := ctx.Err(); err != nil {
		return ratelimit.Decision{}, err
	}
	return b.Budget.Allow(ctx, key)
}

func (b ctxBound) Reserve(ctx context.Context, key string) (ratelimit.Admission, error) {
	if err := ctx.Err(); err != nil {
		return ratelimit.Admission{}, err
	}
	admission, err := b.Budget.Reserve(ctx, key)
	if admission.Check != nil {
		admission.Check = ctxBoundCheck{admission.Check}
	}
	return admission, err
}

type ctxBoundCheck struct{ ratelimit.Check }

func (c ctxBoundCheck) Wrong(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Check.Wrong(ctx)
}

// A client that hangs up before its failed login is answered must still be
// charged, or dropping the connection would switch the identity lock off.
func TestRateLimits_FailureIsChargedAfterTheClientHangsUp(t *testing.T) {
	memory := ratelimit.MemoryFactory()
	cfg := testConfig()
	cfg.LoginPerIP = 100
	limits := NewRateLimitsFrom(cfg, func(scope string, limit int, window time.Duration) ratelimit.Budget {
		return ctxBound{memory(scope, limit, window)}
	})
	r := chi.NewRouter()
	r.With(limits.Login).Post("/auth/{orgSlug}/{projectId}/login", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	for range cfg.LoginFailures {
		ctx, hangUp := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodPost, testLoginPath, strings.NewReader(loginBody)).WithContext(ctx)
		req.RemoteAddr = "203.0.113.1:1234"
		r.ServeHTTP(&cancelOnWrite{ResponseRecorder: httptest.NewRecorder(), cancel: hangUp}, req)
	}
	if rr := post(r, testLoginPath, "203.0.113.1", loginBody); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures whose clients hung up: %d, want 429", cfg.LoginFailures, rr.Code)
	}
}

// cancelOnWrite ends the request context as the status is written, as a
// client that disconnects at that moment would.
type cancelOnWrite struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (c *cancelOnWrite) WriteHeader(code int) {
	c.ResponseRecorder.WriteHeader(code)
	c.cancel()
}

// A refund allowance the store cannot count keeps the charge, or a store
// outage would give every busy refusal its hit back.
func TestSharedRateLimits_UncountableRefundKeepsCharge(t *testing.T) {
	limits := NewRateLimitsFrom(testConfig(), failingScope(scopeTokenRefund, standingClock()))
	r := chi.NewRouter()
	r.Route("/auth/{orgSlug}/{projectId}", func(r chi.Router) {
		r.With(limits.TokenPerIP).Post("/login", busyHandler().ServeHTTP)
	})
	limited := 0
	for i := 0; i < 6; i++ {
		if post(r, testLoginPath, "9.9.9.9", loginBody).Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("busy refusals were refunded although the refund allowance could not be counted")
	}
}
