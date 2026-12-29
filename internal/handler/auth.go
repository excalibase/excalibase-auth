package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/domain"
	"github.com/excalibase/auth/internal/email"
	"github.com/excalibase/auth/internal/emailotp"
	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/oauth"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/projectstate"
	"github.com/excalibase/auth/internal/ratelimit"
	"github.com/excalibase/auth/internal/requestmetrics"
	"github.com/excalibase/auth/internal/service"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/throttle"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

// Shared sentinel errors so HTTP handlers and the unified /token dispatch
// surface identical messages.
var (
	errProjectDBUnavailable = errors.New("failed to connect to project database")
	errProjectNotFound      = errors.New("project not found")
	errInvalidCredentials   = errors.New("invalid email or password")
	errAccountDisabled      = errors.New("account is disabled")
	errInvalidRefreshToken  = errors.New("invalid refresh token")
	errRefreshTokenRevoked  = errors.New("refresh token revoked")
	errRefreshTokenExpired  = errors.New("refresh token expired")
	errTokenGeneration      = errors.New("failed to generate tokens")
	errMissingAPIKey        = errors.New("api_key is required")
	errInvalidAPIKey        = errors.New("invalid or revoked api key")
	errUnsupportedGrant     = errors.New("unsupported grant_type")
	errHashingBusy          = errors.New("server busy, retry shortly")
	errEmailAndNameRequired = errors.New("email and fullName are required")
	errCannotRegister       = errors.New("cannot register with this email; sign in or reset the password")
)

// passwordHasher bounds how many argon2id hashes run at once; a saturated
// hasher answers auth.ErrHashBusy rather than risking the pod's memory.
type passwordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Check(ctx context.Context, password, encoded string) (bool, error)
}

// verificationSentMessage is the single answer /resend-verification gives for
// every address, whether or not an account exists behind it.
const verificationSentMessage = "If the account exists and is unverified, a verification email has been sent"

type AuthHandler struct {
	poolMgr    *pool.Manager
	jwtService *auth.JWTService
	refreshExp int // seconds
	// againThrottle counts second sign-ups per address, apart from resends.
	againThrottle *throttle.Throttle
	limits        *middleware.RateLimits // nil disables throttling
	// trustedProxies are the peers whose X-Forwarded-For is believed; none by default.
	trustedProxies []*net.IPNet

	emailSender    email.Sender
	siteURL        string // fallback base for email links (AUTH_SITE_URL)
	resendThrottle *throttle.Throttle
	forgotThrottle *throttle.Throttle
	// resendClientThrottle is higher than the per-address cap: an app's server
	// asks for many of its users.
	resendClientThrottle *throttle.Throttle
	hasher               passwordHasher

	// corsPlatform (Studio) and corsOrigins (the project's allowlist) answer
	// CORS on project routes; with no source no project origin is granted.
	corsPlatform []string
	corsOrigins  middleware.OriginResolver

	requestMetrics *requestmetrics.Recorder // nil when the request charts are off

	// projectIDs maps a public db- id in the path to the internal key
	// (EXC-947); nil leaves every path id as it is.
	projectIDs middleware.ProjectResolver
	// projectOrgs, when set, refuses a URL whose org is not the project's.
	projectOrgs middleware.ProjectOrgs

	// Provider sign-in (EXC-662): on for a project only when /info lists it.
	oauthProviders map[string]oauth.Provider
	oauthHTTP      *http.Client
	signInMaxAge   time.Duration

	// Sign-in by emailed link or code (EXC-662); the routes are unavailable
	// while no key can be derived (otpIssueKey is nil).
	otpLimits    store.OTPLimits
	dispatchMail func(send func())
	mail         mailInFlight

	// Account self-service (EXC-662): on for a project only when /info says so.
	emailChangeLimits store.EmailChangeLimits

	// Guest accounts (EXC-662): on for a project only when /info says so.
	guestLimits        store.GuestLimits
	captchaVerifyURL   string
	guestInactiveAfter time.Duration

	// Auth hooks (EXC-662): on for a project only when /info lists them.
	hookClient hookCaller
	// TOTP second factors (EXC-662): on for a project only when /info says so.
	mfaLimits store.MFALimits
}

func NewAuthHandler(poolMgr *pool.Manager, jwtService *auth.JWTService, refreshExp int) *AuthHandler {
	h := &AuthHandler{
		poolMgr:       poolMgr,
		jwtService:    jwtService,
		refreshExp:    refreshExp,
		againThrottle: throttle.New(signUpAgainLimit, resendVerificationWindow),
		// Default to dropping mail so a deployment without an email path still
		// registers users rather than failing closed on an unset dependency.
		emailSender:          email.NoopSender{},
		resendThrottle:       throttle.New(resendVerificationLimit, resendVerificationWindow),
		forgotThrottle:       throttle.New(forgotPasswordLimit, forgotPasswordWindow),
		resendClientThrottle: throttle.New(resendPerClientLimit, resendVerificationWindow),
		hasher:               auth.NewHasher(auth.DefaultHashSlots, auth.DefaultHashWait),
		oauthProviders:       defaultOAuthProviders(),
		oauthHTTP:            &http.Client{Timeout: providerTimeout},
		signInMaxAge:         defaultSignInMaxAge,
		otpLimits:            defaultOTPLimits,
		emailChangeLimits:    defaultEmailChangeLimits,
		guestLimits:          defaultGuestLimits,
		captchaVerifyURL:     turnstileVerifyURL,
		guestInactiveAfter:   DefaultGuestInactiveDays * 24 * time.Hour,
		mfaLimits:            defaultMFALimits,
	}
	h.dispatchMail = h.mail.send
	return h
}

// WithHasher replaces the bounded password hasher.
func (h *AuthHandler) WithHasher(hasher passwordHasher) *AuthHandler {
	h.hasher = hasher
	return h
}

// SetEmail wires the transactional mailer and the fallback site URL used to
// build links when a project carries no site URL of its own.
func (h *AuthHandler) SetEmail(sender email.Sender, siteURL string) {
	if sender != nil {
		h.emailSender = sender
	}
	h.siteURL = normalizeSiteURL(siteURL)
}

// WithCORS sets who may call project routes from a browser: the platform's
// own origins plus each project's allowlist, read through origins.
func (h *AuthHandler) WithCORS(platformOrigins []string, origins middleware.OriginResolver) *AuthHandler {
	h.corsPlatform = append([]string{}, platformOrigins...)
	h.corsOrigins = origins
	return h
}

// WithRequestMetrics counts every project route's calls for the request charts.
func (h *AuthHandler) WithRequestMetrics(recorder *requestmetrics.Recorder) *AuthHandler {
	h.requestMetrics = recorder
	return h
}

// WithRateLimits enables throttling of the credential routes. It returns the
// receiver so construction reads as a chain.
func (h *AuthHandler) WithRateLimits(limits *middleware.RateLimits) *AuthHandler {
	h.limits = limits
	return h
}

// WithProjectResolver lets project routes take a public db- id, resolved to
// the internal key before anything else sees the path.
func (h *AuthHandler) WithProjectResolver(res middleware.ProjectResolver) *AuthHandler {
	h.projectIDs = res
	return h
}

// WithProjectOrgs makes every project route check that the org in the URL is the project's own.
func (h *AuthHandler) WithProjectOrgs(orgs middleware.ProjectOrgs) *AuthHandler {
	h.projectOrgs = orgs
	return h
}

// admitLookup charges a provisioning lookup to the per-IP token budget.
func (h *AuthHandler) admitLookup(w http.ResponseWriter, r *http.Request) bool {
	return h.limits == nil || h.limits.AdmitLookup(w, r)
}

// gate answers a project that is not there, or an org that is not its own. A route that needs a token puts it
// after RequireJWT, so a caller without valid credentials gets the same 401 whatever the project.
func (h *AuthHandler) gate() func(http.Handler) http.Handler {
	return middleware.RequireProject(h.projectOrgs)
}

// writeProjectNotFound is the answer for a token that names another project: the one a missing project gets.
func writeProjectNotFound(w http.ResponseWriter) {
	middleware.WriteProjectNotFound(w)
}

func (h *AuthHandler) Routes(r chi.Router) {
	// The token-signing public keys, under the prefix the edge routes, so a
	// customer backend verifies end-user tokens offline (EXC-600).
	r.Get("/.well-known/jwks.json", h.JWKS)
	// Bodies are bounded in time and number before one is read, on every project route.
	held := middleware.LimitBodiesInProgress(signInsInProgressPerAddress, h.addressKey)
	r.Route("/{orgSlug}/{projectId}", func(r chi.Router) {
		r.Use(middleware.BodyDeadline(signInBodyTime))
		r.Use(chimw.RequestSize(middleware.MaxCredentialBody))
		if h.projectIDs != nil {
			r.Use(middleware.ResolveProject(h.projectIDs, h.admitLookup))
		}
		if h.requestMetrics != nil {
			r.Use(h.requestMetrics.Middleware)
		}
		r.Use(middleware.ProjectCORS(h.corsPlatform, h.corsOrigins))
		r.Use(middleware.TenantContext)
		r.Use(h.fromAddress)
		r.Use(held)
		r.Get("/.well-known/jwks.json", h.JWKS)
		r.Post("/validate", h.Validate)
		r.Group(func(r chi.Router) {
			r.With(h.limited(rateLimitRegister)).Post("/register", h.Register)
			// Guest accounts (EXC-662); a project without them answers 404.
			r.With(h.limited(rateLimitGuest)).Post("/guest", h.SignInAsGuest)
			r.With(h.limited(rateLimitLogin)).Post("/login", h.Login)
			// /refresh is the legacy alias of grant_type=refresh_token, so it
			// draws from the same per-IP budget as /token.
			r.With(h.limited(rateLimitToken)).Post("/refresh", h.Refresh)
			r.With(h.gate()).Post("/logout", h.Logout)
			// Email verification (EXC-11). GET serves the link in the email; POST
			// serves front ends that post the token themselves.
			r.With(h.gate()).Get("/verify-email", h.VerifyEmail)
			r.With(h.gate()).Post("/verify-email", h.VerifyEmail)
			r.With(h.gate()).Post("/resend-verification", h.ResendVerification)
			// Password reset (EXC-12).
			r.With(h.gate()).Post("/forgot-password", h.ForgotPassword)
			r.With(h.gate()).Post("/reset-password", h.ResetPassword)
			// OAuth2-shaped unified endpoint. Legacy routes above still work and
			// share the same exchange helpers — no HTTP re-dispatch.
			r.With(h.limited(rateLimitSignIn)).Post("/token", h.Token)
			// Provider sign-in (EXC-662); a project without providers answers 404.
			r.With(h.limited(rateLimitToken)).Get("/authorize", h.Authorize)
			r.With(h.limited(rateLimitToken)).Get("/callback/{provider}", h.Callback)
			// Emailed link or code (EXC-662); a project without it answers 404.
			r.With(h.limited(rateLimitOTP)).Post("/otp", h.SendOTP)
			r.With(h.limited(rateLimitToken)).Post("/verify", h.VerifyOTP)
		})

		// A signed-in end user's identities and own account (EXC-662); each
		// answers 404 while its method is off for the project.
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireJWT(h.jwtService), h.gate(), h.requireLiveSession)
			r.Route("/user/identities", h.IdentityRoutes)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireJWT(h.jwtService), h.gate(), h.requireLiveSession, h.requireUserAPI, requireEndUser)
			r.Get("/user", h.GetUser)
			r.With(h.limit(rateLimitToken)).Patch("/user", h.UpdateUser)
			r.With(h.limit(rateLimitToken)).Post("/user/email/confirm", h.ConfirmEmailChange)
		})
		h.mfaRoutes(r)

		// API key management — protected by JWT. Mounting RequireJWT here at
		// the route registration site (instead of inside apikey.go) makes the
		// auth requirement impossible to forget.
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireJWT(h.jwtService), h.gate(), h.requireLiveSession, h.requireLiveKey)
			r.Route("/api-keys", h.APIKeyRoutes)
		})

		// End-user roles (EXC-370): only the control plane's user-admin token
		// or the project's secret-key token, checked here at registration.
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireJWT(h.jwtService), h.gate(), h.requireLiveSession)
			r.Use(requireUserManager, h.requireLiveKey)
			r.Route("/users", h.UserRoutes)
		})
	})
}

// rateLimitRoute selects one of the RateLimits middlewares by method
// expression so Routes can stay declarative.
type rateLimitRoute func(*middleware.RateLimits, http.Handler) http.Handler

var (
	rateLimitRegister rateLimitRoute = (*middleware.RateLimits).Register
	rateLimitGuest    rateLimitRoute = (*middleware.RateLimits).Guest
	rateLimitLogin    rateLimitRoute = (*middleware.RateLimits).Login
	rateLimitSignIn   rateLimitRoute = (*middleware.RateLimits).Token
	rateLimitToken    rateLimitRoute = (*middleware.RateLimits).TokenPerIP
	rateLimitOTP      rateLimitRoute = (*middleware.RateLimits).OTP
)

// limit returns the chosen limiter middleware, or a pass-through when
// throttling is disabled.
func (h *AuthHandler) limit(route rateLimitRoute) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if h.limits == nil {
			return next
		}
		return route(h.limits, next)
	}
}

// limited is limit followed by gate: a request over its budget is stopped before it costs a project lookup.
func (h *AuthHandler) limited(route rateLimitRoute) func(http.Handler) http.Handler {
	limit, gate := h.limit(route), h.gate()
	return func(next http.Handler) http.Handler {
		return limit(gate(next))
	}
}

// fromAddress tells the password line which network the request came from.
func (h *AuthHandler) fromAddress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(auth.WithAddress(r.Context(), h.addressKey(r))))
	})
}

// addressKey is the network a request is counted against.
func (h *AuthHandler) addressKey(r *http.Request) string {
	return ratelimit.ClientKey(h.clientIP(r))
}

// What one address may have open: as many as its places in the password line,
// each with this long to send its body (EXC-1419).
const (
	signInsInProgressPerAddress = 200
	signInBodyTime              = 10 * time.Second
)

// WithTrustedProxies sets the proxies whose X-Forwarded-For header the handler's
// own per-IP throttles believe.
func (h *AuthHandler) WithTrustedProxies(trusted []*net.IPNet) *AuthHandler {
	h.trustedProxies = trusted
	return h
}

// projectKey returns the opaque projectId used as pool key and vault path segment.
// Globally unique (provisioning mints it), so org scoping is handled by URL path, not the key.
func projectKey(r *http.Request) string {
	return chi.URLParam(r, "projectId")
}

// registerAcceptedMessage is the one answer a verification-required sign-up
// gives, whether the address was new or already had an account.
const registerAcceptedMessage = "Check your email to confirm your address, then sign in"

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)
	tenantID, _ := middleware.TenantIDFromContext(r.Context())
	orgSlug, _ := middleware.OrgSlugFromContext(r.Context())
	req, ok := decodeRegisterRequest(w, r)
	if !ok {
		return
	}

	log.Printf("auth.register tenant=%s org=%s", safeLog(tenantID), safeLog(orgSlug))
	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		writePoolFailure(w, err)
		return
	}

	if open, err := h.signupsOpen(r.Context(), projectID); err != nil {
		httpError(w, errSettingsUnreadable, http.StatusServiceUnavailable)
		return
	} else if !open {
		httpError(w, errSignupDisabled.Error(), http.StatusForbidden)
		return
	}

	// Asked on every attempt, before the account check, so neither its answer
	// nor its latency tells whether the address has an account.
	if err := h.allowNewUser(r.Context(), projectID, newUser{Method: "password", Email: req.Email}); err != nil {
		writeSessionFailure(w, err)
		return
	}

	settings, err := h.settingsFor(r.Context(), projectID)
	if err != nil {
		httpError(w, errSettingsUnreadable, http.StatusServiceUnavailable)
		return
	}
	if settings.requireEmailVerification && settings.siteURL == "" {
		writeSiteURLRequired(w, projectID)
		return
	}

	// Hashed before the insert, so a taken address costs the same time as a new one.
	hash, err := h.hasher.Hash(r.Context(), req.Password)
	if err != nil {
		writeHashFailure(w, r, err)
		return
	}
	user, role, created, err := insertUser(r.Context(), db, req, hash)
	if err != nil {
		writeStoreOutageOr(w, err, "failed to create user")
		return
	}

	if settings.requireEmailVerification {
		if created {
			metrics.Signups.Inc()
			h.sendVerification(r.Context(), db, projectID, user.ID, req.Email, settings.siteURL, true)
		} else {
			h.signUpAgain(r.Context(), db, projectID, req, settings.siteURL)
		}
		writeRegisterAccepted(w, req)
		return
	}
	if !created {
		// Sign-up signs the user in here, so a taken address cannot be hidden
		// without a new flow; the message at least names no account.
		httpError(w, errCannotRegister.Error(), 409)
		return
	}
	metrics.Signups.Inc()

	resp, err := h.generateAuthResponse(r, projectID, user, accountRoles{role: role}, false, methodPassword)
	if err != nil {
		writeSessionFailure(w, err)
		return
	}
	w.WriteHeader(201)
	writeJSON(w, resp)
}

// decodeRegisterRequest answers 400 for a body that is malformed, incomplete,
// whose address is not a bare email address or whose password breaks the policy.
func decodeRegisterRequest(w http.ResponseWriter, r *http.Request) (domain.RegisterRequest, bool) {
	var req domain.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, "invalid request", 400)
		return req, false
	}
	if req.Email == "" || req.FullName == "" {
		httpError(w, errEmailAndNameRequired.Error(), 400)
		return req, false
	}
	if !validAddress(req.Email) {
		httpError(w, errInvalidEmail.Error(), 400)
		return req, false
	}
	if err := validatePassword(req.Password); err != nil {
		httpError(w, err.Error(), 400)
		return req, false
	}
	if !validFullName(req.FullName) {
		httpError(w, errUnstorableFullName.Error(), 400)
		return req, false
	}
	return req, true
}

// defaultAccountRole is the role every new account is created with.
const defaultAccountRole = "user"

// insertUser creates the account unless the address is taken, reporting which.
func insertUser(ctx context.Context, db store.Store, req domain.RegisterRequest, hash string) (domain.UserInfo, string, bool, error) {
	user := domain.UserInfo{Email: req.Email, FullName: req.FullName}
	id, created, err := db.InsertUser(ctx, req.Email, hash, req.FullName)
	if err != nil || !created {
		return user, "", false, err
	}
	user.ID = id
	return user, defaultAccountRole, true, nil
}

// signUpAgain handles a sign-up for an address that is not verified yet: the
// fresh link verifies the address, and the password is chosen through a reset
// mail. Past the address's count the sign-up changes nothing.
func (h *AuthHandler) signUpAgain(ctx context.Context, db store.Store, projectID string, req domain.RegisterRequest, siteURL string) {
	if !h.againThrottle.Allow(token.Hash(projectID + "|" + store.AddressKey(req.Email))) {
		return
	}
	userID, address, err := db.ReplaceUnverified(ctx, req.Email, unprovenHashMarker, req.FullName)
	if err != nil {
		return
	}
	h.sendVerification(ctx, db, projectID, userID, address, siteURL, false)
}

// writeRegisterAccepted answers a verification-required sign-up. It carries
// only what the caller sent, so a new and an existing address read the same.
func writeRegisterAccepted(w http.ResponseWriter, req domain.RegisterRequest) {
	w.WriteHeader(201)
	writeJSON(w, map[string]interface{}{
		"emailVerificationRequired": true,
		"message":                   registerAcceptedMessage,
		"user":                      map[string]string{"email": req.Email, "fullName": req.FullName},
	})
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)
	tenantID, _ := middleware.TenantIDFromContext(r.Context())
	orgSlug, _ := middleware.OrgSlugFromContext(r.Context())
	req, err := middleware.RequestBody[domain.LoginRequest](r)
	if err != nil {
		httpError(w, "invalid request", 400)
		return
	}
	log.Printf("auth.login tenant=%s org=%s", safeLog(tenantID), safeLog(orgSlug))
	resp, code, err := h.exchangePassword(r, projectID, req.Email, req.Password)
	if err != nil {
		metrics.LoginFailures.Inc()
		log.Printf("auth.login.fail tenant=%s org=%s code=%d err=%v", safeLog(tenantID), safeLog(orgSlug), code, err)
		writeError(w, r, err, code)
		return
	}
	metrics.Logins.Inc()
	writeJSON(w, resp)
}

// exchangePassword authenticates a user by email/password and returns a fresh
// AuthResponse. Returns (nil, statusCode, err) on failure.
func (h *AuthHandler) exchangePassword(r *http.Request, projectID, email, password string) (*domain.AuthResponse, int, error) {
	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		status, perr := poolFailure(err)
		return nil, status, perr
	}

	user, status, err := h.authenticate(r.Context(), db, email, password)
	if err != nil {
		return nil, status, err
	}
	// EXC-11: checked only after the password, so this never tells an
	// unauthenticated caller whether an address is registered.
	if !user.EmailVerified {
		settings, err := h.settingsFor(r.Context(), projectID)
		if err != nil {
			return nil, http.StatusServiceUnavailable, errors.New(errSettingsUnreadable)
		}
		if settings.requireEmailVerification {
			return nil, 403, errEmailNotVerified
		}
	}
	roles := accountRoles{role: user.Role, allowed: user.AllowedRoles}
	if err := roles.validate(); err != nil {
		return nil, 403, err
	}

	if status, err := h.countRightSignIn(r, projectID, user.ID); err != nil {
		return nil, status, err
	}

	_ = db.TouchLastLogin(r.Context(), user.ID)

	session := h.newRefreshSession(methodPassword)
	session.PasswordHash = user.PasswordHash
	resp, err := h.startSession(r, projectID, userInfoOf(user), roles, user.EmailVerified, session)
	if err != nil {
		status, failure := sessionFailure(err)
		return nil, status, failure
	}
	return resp, 200, nil
}

var errSignInUncounted = errors.New("sign-in is unavailable; try again shortly")

// tooManySignIns is the refusal of an account that signed in too often.
type tooManySignIns struct{ wait time.Duration }

func (tooManySignIns) Error() string { return "too many sign-ins; try again shortly" }

// countRightSignIn holds one account at one address to its sign-ins a minute.
// Only who sent the right password is ever told: without the limit they would get
// a session, with the second step still ahead where the account has it on.
func (h *AuthHandler) countRightSignIn(r *http.Request, projectID string, userID int64) (int, error) {
	if h.limits == nil {
		return 0, nil
	}
	wait, err := h.limits.RightSignIn(r.Context(), projectID, userID, h.addressKey(r))
	if err != nil {
		return http.StatusServiceUnavailable, errSignInUncounted
	}
	if wait > 0 {
		return http.StatusTooManyRequests, tooManySignIns{wait}
	}
	return 0, nil
}

// accountLookup is the one store call authenticate needs.
type accountLookup interface {
	AccountByEmail(ctx context.Context, email string) (store.Account, error)
}

// authenticate checks the password for every address, known or not, so timing
// does not reveal registration; a disabled account is reported only once the
// password was right, so it never confirms an address to a guesser.
func (h *AuthHandler) authenticate(ctx context.Context, accounts accountLookup, email, password string) (store.Account, int, error) {
	user, err := accounts.AccountByEmail(ctx, email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.Account{}, http.StatusServiceUnavailable, errProjectDBUnavailable
	}
	if err != nil {
		user = store.Account{}
	}
	matched, checkErr := h.checkPassword(ctx, password, user.PasswordHash)
	if checkErr != nil {
		return store.Account{}, 503, errHashingBusy
	}
	// Where two accounts share an address they share its count, so a right
	// password for one must not clear the wrong ones tried against the other.
	if matched && user.SharedAddress {
		middleware.PasswordCheckedUncounted(ctx)
	} else {
		middleware.PasswordChecked(ctx, err == nil && matched)
	}
	if err != nil || !matched {
		return store.Account{}, 401, errInvalidCredentials
	}
	if !user.Enabled {
		return store.Account{}, 403, errAccountDisabled
	}
	return user, 0, nil
}

func (h *AuthHandler) Validate(w http.ResponseWriter, r *http.Request) {
	var req domain.ValidateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, "invalid request", 400)
		return
	}

	claims, err := h.jwtService.Verify(req.Token)
	if err != nil {
		writeJSON(w, map[string]interface{}{"valid": false, "error": err.Error()})
		return
	}
	if !claims.IsAccess() {
		writeJSON(w, map[string]interface{}{"valid": false, "error": "not an access token"})
		return
	}

	// Bind the token to the project in the URL. A signature-valid token for
	// project A must not validate against project B's endpoint — otherwise
	// /validate becomes a cross-project oracle.
	if claims.ProjectID != projectKey(r) {
		writeJSON(w, map[string]interface{}{"valid": false, "error": "token project mismatch"})
		return
	}

	// An unreadable key table is not a revoke: the token is judged by its signature (EXC-1221).
	if revoked, err := h.keyRevoked(r, claims); err == nil && revoked {
		writeJSON(w, map[string]interface{}{"valid": false, "error": "api key revoked"})
		return
	}

	// Likewise for the sign-in: ended is refused, unreadable is not.
	if ended, err := h.sessionEnded(r, claims); err == nil && ended {
		writeJSON(w, map[string]interface{}{"valid": false, "error": "session ended"})
		return
	}

	result := map[string]interface{}{
		"valid":     true,
		"sub":       claims.Sub,
		"projectId": claims.ProjectID,
		"role":      claims.Role,
	}
	if claims.Email != "" {
		result["email"] = claims.Email
	}
	if claims.UserID != 0 {
		result["userId"] = claims.UserID
	}
	writeJSON(w, result)
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)
	var req domain.RefreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, "invalid request", 400)
		return
	}
	resp, code, err := h.exchangeRefreshToken(r, projectID, req.RefreshToken)
	if err != nil {
		httpError(w, err.Error(), code)
		return
	}
	writeJSON(w, resp)
}

// exchangeRefreshToken rotates a refresh token: the presented one is revoked
// and a successor in the same session is issued with a fresh access token.
func (h *AuthHandler) exchangeRefreshToken(r *http.Request, projectID, refreshToken string) (*domain.AuthResponse, int, error) {
	ctx := r.Context()
	db, err := h.poolMgr.GetStore(ctx, chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		status, perr := poolFailure(err)
		return nil, status, perr
	}
	hash := token.Hash(refreshToken)
	successors, err := h.successorsOf(refreshToken)
	if err != nil {
		return nil, 500, errRefreshTokenStore
	}
	successor, successorHash := successors[0], token.Hash(successors[0])

	// With a custom_access_token hook the claims are built before the rotation,
	// so no hook call holds the token's row lock and a pool connection.
	preview, err := h.refreshPreview(r, db, projectID, hash)
	if err != nil {
		return nil, refreshStatus(err), err
	}
	claims := preview.claims
	// A refusal returns before the store commits, so the token survives it.
	account, session, err := db.RotateRefreshToken(ctx, hash, successorHash, func(account store.Account) error {
		roles, err := h.refreshAllowed(ctx, projectID, account)
		if err != nil {
			return err
		}
		if preview.built {
			if !sameAccount(preview.account, account) {
				return refreshRefusal{status: http.StatusConflict, err: errAccountChanged}
			}
			return nil
		}
		claims, err = h.accessClaims(r, projectID, userInfoOf(account), roles, account.EmailVerified)
		if err != nil {
			status, refusal := sessionFailure(err)
			return refreshRefusal{status: status, err: refusal}
		}
		return nil
	})
	var refusal refreshRefusal
	switch {
	case errors.Is(err, store.ErrNotFound):
		return h.deadRefresh(r, db, projectID, hash, successors)
	case errors.Is(err, store.ErrNoAccount):
		return nil, 401, errInvalidRefreshToken
	case errors.As(err, &refusal):
		return nil, refusal.status, refusal.err
	case err != nil:
		code, failure := storeFailure(err, http.StatusInternalServerError, errRefreshTokenStore)
		return nil, code, failure
	}

	resp, err := h.signSession(r, projectID, claims, userInfoOf(account), successor, session)
	if err != nil {
		return nil, 500, errTokenGeneration
	}
	return resp, 200, nil
}

var errAccountChanged = errors.New("account changed during refresh; retry")

// refreshPreviewed is the claims built ahead of a rotation and the account they were built for.
type refreshPreviewed struct {
	built   bool
	claims  auth.Claims
	account store.Account
}

// refreshPreview builds the claims ahead of the rotation only while the
// project has a custom_access_token hook; an unknown token is left to the rotation.
func (h *AuthHandler) refreshPreview(r *http.Request, db store.Store, projectID, hash string) (refreshPreviewed, error) {
	ctx := r.Context()
	settings, err := h.hookSettings(ctx, projectID)
	if err != nil {
		return refreshPreviewed{}, h.settingsFailure(ctx, projectID, hookCustomAccessToken, 0, err)
	}
	if settings.CustomAccessToken == "" {
		return refreshPreviewed{}, nil
	}
	state, err := db.RefreshTokenState(ctx, hash)
	if err != nil || state.Revoked {
		return refreshPreviewed{}, nil
	}
	account, err := db.AccountByID(ctx, state.UserID)
	if err != nil {
		return refreshPreviewed{}, nil
	}
	roles, err := h.refreshAllowed(ctx, projectID, account)
	if err != nil {
		return refreshPreviewed{}, err
	}
	claims, err := h.accessClaims(r, projectID, userInfoOf(account), roles, account.EmailVerified)
	if err != nil {
		_, refusal := sessionFailure(err)
		return refreshPreviewed{}, refusal
	}
	return refreshPreviewed{built: true, claims: claims, account: account}, nil
}

// refreshStatus is the status of a refusal met before the rotation.
func refreshStatus(err error) int {
	var refusal refreshRefusal
	if errors.As(err, &refusal) {
		return refusal.status
	}
	status, _ := sessionFailure(err)
	return status
}

// sameAccount is whether nothing the token carries changed since the claims were built.
func sameAccount(built, locked store.Account) bool {
	return built.ID == locked.ID && built.Role == locked.Role && slices.Equal(built.AllowedRoles, locked.AllowedRoles) &&
		built.Email == locked.Email && built.EmailVerified == locked.EmailVerified && built.IsGuest == locked.IsGuest &&
		built.Enabled == locked.Enabled
}

// refreshAllowed is whether the account may go on with its session, and its roles.
func (h *AuthHandler) refreshAllowed(ctx context.Context, projectID string, account store.Account) (accountRoles, error) {
	roles := accountRoles{role: account.Role, allowed: account.AllowedRoles}
	switch {
	case !account.Enabled:
		return roles, refreshRefusal{status: 403, err: errAccountDisabled}
	case roles.validate() != nil:
		return roles, refreshRefusal{status: 403, err: roles.validate()}
	case account.IsGuest:
		// A guest has no address to verify; its session lives with the flag.
		return roles, h.guestRefreshAllowed(ctx, projectID)
	case !account.EmailVerified:
		return roles, h.verifiedOrNotRequired(ctx, projectID)
	}
	return roles, nil
}

// verifiedOrNotRequired is nil when the project does not require a verified
// address, and the refusal for an unverified account when it does.
func (h *AuthHandler) verifiedOrNotRequired(ctx context.Context, projectID string) error {
	settings, err := h.settingsFor(ctx, projectID)
	switch {
	case err != nil:
		return refreshRefusal{status: http.StatusServiceUnavailable, err: errors.New(errSettingsUnreadable)}
	case settings.requireEmailVerification:
		return refreshRefusal{status: 403, err: errEmailNotVerified}
	}
	return nil
}

// sessionFailure is the status and message for a session that could not start.
func sessionFailure(err error) (int, error) {
	switch {
	case errors.Is(err, errHookFailed):
		return http.StatusServiceUnavailable, errHookFailed
	case errors.Is(err, errSettingsUnavailable):
		return http.StatusServiceUnavailable, errSettingsUnavailable
	case errors.Is(err, errSignupDenied):
		return http.StatusForbidden, errSignupDenied
	case errors.Is(err, store.ErrPasswordChanged):
		return http.StatusUnauthorized, errInvalidCredentials
	}
	return storeFailure(err, http.StatusInternalServerError, errTokenGeneration)
}

// writeSessionFailure answers a session that could not start.
func writeSessionFailure(w http.ResponseWriter, err error) {
	status, message := sessionFailure(err)
	httpError(w, message.Error(), status)
}

// refreshRefusal is a status the account itself earns during a rotation.
type refreshRefusal struct {
	status int
	err    error
}

func (refusal refreshRefusal) Error() string { return refusal.err.Error() }

// exchangeAPIKey validates an opaque API key (esk_pub_live_… / esk_sec_live_…),
// updates last_used_at, and issues a JWT keyed to the project. The api_key flow
// does NOT issue a refresh token — the api key itself is the long-lived
// credential and clients re-exchange via grant_type=api_key when the JWT expires.
//
// Note on timing: the lookup uses the database's `=` on a VARCHAR which is not
// guaranteed constant-time. Because api keys carry ~143 bits of entropy from
// crypto/rand, brute force is infeasible regardless and the residual timing
// channel is theoretical. If this ever moves to a high-throughput hot path,
// switch to a HMAC-keyed lookup with a constant-time server-side comparison.
func (h *AuthHandler) exchangeAPIKey(r *http.Request, projectID, apiKey string) (*domain.AuthResponse, int, error) {
	if apiKey == "" {
		return nil, 400, errMissingAPIKey
	}
	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		status, perr := poolFailure(err)
		return nil, status, perr
	}

	key, err := db.APIKeyByHash(r.Context(), service.HashAPIKey(apiKey))
	if err != nil {
		code, failure := storeRefusal(err, 401, errInvalidAPIKey)
		return nil, code, failure
	}
	// A secret key owned by an end user predates operator-only key management
	// and must never yield a service token.
	if key.Type == string(service.KeyTypeSecret) && key.CreatedBy != nil {
		return nil, 401, errInvalidAPIKey
	}

	_ = db.TouchAPIKey(r.Context(), key.ID)
	keyID, keyType := key.ID, key.Type

	resp, err := h.generateAPIKeyAuthResponse(r, projectID, keyID, keyType)
	if err != nil {
		return nil, 500, errTokenGeneration
	}
	return resp, 200, nil
}

// generateAuthResponse starts a new session for a user who signed in by method.
func (h *AuthHandler) generateAuthResponse(r *http.Request, projectID string, user domain.UserInfo, roles accountRoles, emailVerified bool, method string) (*domain.AuthResponse, error) {
	return h.startSession(r, projectID, user, roles, emailVerified, h.newRefreshSession(method))
}

// startSession builds the access token's claims first, so a failed hook
// stores nothing, then stores the session's first refresh token and signs.
func (h *AuthHandler) startSession(r *http.Request, projectID string, user domain.UserInfo, roles accountRoles, emailVerified bool, session store.RefreshSession) (*domain.AuthResponse, error) {
	claims, err := h.accessClaims(r, projectID, user, roles, emailVerified)
	if err != nil {
		return nil, err
	}
	db, err := h.poolMgr.GetStore(r.Context(), chi.URLParam(r, "orgSlug"), projectID)
	if err != nil {
		return nil, err
	}
	refreshToken, err := storeRefreshToken(r.Context(), db, user.ID, session)
	if err != nil {
		return nil, err
	}
	return h.signSession(r, projectID, claims, user, refreshToken, session)
}

// projectLabels are the display names a token carries next to projectId,
// and whether tokens carry is_guest (stableSubject, EXC-662).
type projectLabels struct {
	orgSlug       string
	projectName   string
	orgName       string
	stableSubject bool
	// mfa is whether tokens carry the session's aal and amr.
	mfa bool
}

// labelsFor looks up display names from provisioning (cached per projectId).
// An unreachable provisioning serves the last copy read. With no copy at all
// the labels are the projectId/orgSlug defaults and the error is
// errSettingsUnavailable: the defaults are fine for a display name, but not
// for a token, whose subject and assurance claims come from the settings.
func (h *AuthHandler) labelsFor(r *http.Request, projectID string) (projectLabels, error) {
	labels := projectLabels{orgSlug: chi.URLParam(r, "orgSlug"), projectName: projectID}
	labels.orgName = labels.orgSlug
	info, err := h.poolMgr.GetProjectInfo(r.Context(), projectID)
	if err != nil {
		cached, ok := h.poolMgr.CachedProjectInfo(projectID)
		if !ok {
			return labels, errSettingsUnavailable
		}
		info = cached
	}
	labels.stableSubject = info.StableSubject
	labels.mfa = info.MFAEnabled
	if info.ProjectName != "" {
		labels.projectName = info.ProjectName
	}
	if info.OrgName != "" {
		labels.orgName = info.OrgName
	}
	if info.OrgSlug != "" {
		labels.orgSlug = info.OrgSlug
	}
	return labels, nil
}

// accountRoles is an account's users.role and users.allowed_roles (nil = [role]).
type accountRoles struct {
	role    string
	allowed []string
}

// validate refuses sign-in for an account whose roles cannot go in a token.
func (roles accountRoles) validate() error {
	_, err := auth.AccountAllowedRoles(roles.role, roles.allowed)
	return err
}

// endUserClaims builds an end-user access token whose default role is the
// account's users.role and whose allowed roles are users.allowed_roles.
func endUserClaims(projectID string, labels projectLabels, user domain.UserInfo, roles accountRoles, emailVerified bool) (auth.Claims, error) {
	allowed, err := auth.AccountAllowedRoles(roles.role, roles.allowed)
	if err != nil {
		return auth.Claims{}, err
	}
	var isGuest *bool
	// is_guest rides with the flag; the subject does not depend on it.
	if labels.stableSubject || user.IsGuest {
		guest := user.IsGuest
		isGuest = &guest
	}
	return auth.Claims{
		// The account id, which an address change never moves; the engine
		// reads the end user from sub.
		Sub:          strconv.FormatInt(user.ID, 10),
		Email:        user.Email,
		IsGuest:      isGuest,
		UserID:       user.ID,
		ProjectID:    projectID,
		OrgSlug:      labels.orgSlug,
		ProjectName:  labels.projectName,
		OrgName:      labels.orgName,
		Role:         roles.role,
		AllowedRoles: allowed,
		// Edge functions branch on X-Excalibase-Scope to tell signed-in users
		// from api-key traffic.
		Scope:         "authenticated",
		EmailVerified: emailVerified,
	}, nil
}

// apiKeyClaims builds an api-key token: a publishable key signs in as anon,
// a secret key as service. Neither carries a userId.
func apiKeyClaims(projectID string, labels projectLabels, keyID int64, keyType string) (auth.Claims, error) {
	var role, scope string
	switch keyType {
	case string(service.KeyTypePublishable):
		role, scope = auth.RoleAnon, "public"
	case string(service.KeyTypeSecret):
		role, scope = auth.RoleService, "service"
	default:
		return auth.Claims{}, fmt.Errorf("unknown api key type %q", keyType)
	}
	return auth.Claims{
		Sub:          fmt.Sprintf("apikey:%d", keyID),
		ProjectID:    projectID,
		OrgSlug:      labels.orgSlug,
		ProjectName:  labels.projectName,
		OrgName:      labels.orgName,
		Role:         role,
		AllowedRoles: []string{role},
		Scope:        scope,
		KeyID:        keyID,
	}, nil
}

// accessClaims are an end-user access token's claims, after the project's
// custom_access_token hook when it has one.
func (h *AuthHandler) accessClaims(r *http.Request, projectID string, user domain.UserInfo, roles accountRoles, emailVerified bool) (auth.Claims, error) {
	labels, err := h.labelsFor(r, projectID)
	if err != nil {
		return auth.Claims{}, err
	}
	claims, err := endUserClaims(projectID, labels, user, roles, emailVerified)
	if err != nil {
		return claims, err
	}
	return h.withAccessHook(r.Context(), projectID, claims)
}

// signSession signs an end-user access token and pairs it with the session's
// refresh token; the session says when and how the user signed in.
func (h *AuthHandler) signSession(r *http.Request, projectID string, claims auth.Claims, user domain.UserInfo, refreshToken string, session store.RefreshSession) (*domain.AuthResponse, error) {
	if !session.AuthTime.IsZero() {
		claims.AuthTime = session.AuthTime.Unix()
	}
	// An aal2 session exists only through MFA, so it keeps its level even
	// while the settings cannot be read.
	labels, err := h.labelsFor(r, projectID)
	if err != nil && store.LevelOf(session.AAL) != store.AAL2 {
		return nil, err
	}
	if labels.mfa || store.LevelOf(session.AAL) == store.AAL2 {
		claims.AAL, claims.AMR = assuranceClaims(session)
	}
	claims.SessionID = session.FamilyID.String()
	accessToken, err := h.jwtService.Sign(claims)
	if err != nil {
		return nil, err
	}
	return &domain.AuthResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(h.jwtService.TTL()),
		User:         &user,
	}, nil
}

// generateAPIKeyAuthResponse issues a JWT for an api-key grant. It does not
// create a refresh token: the api key itself is the long-lived credential.
func (h *AuthHandler) generateAPIKeyAuthResponse(r *http.Request, projectID string, keyID int64, keyType string) (*domain.AuthResponse, error) {
	// Display names only: an api-key token has no subject or assurance claims
	// that depend on the settings, so the defaults are enough without a copy.
	labels, _ := h.labelsFor(r, projectID)
	claims, err := apiKeyClaims(projectID, labels, keyID, keyType)
	if err != nil {
		return nil, err
	}
	accessToken, err := h.jwtService.Sign(claims)
	if err != nil {
		return nil, err
	}
	return &domain.AuthResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(h.jwtService.TTL()),
	}, nil
}

// Token is the OAuth2-shaped unified entrypoint. It dispatches on grant_type
// to the same exchange helpers used by the legacy /login, /refresh endpoints,
// plus the new api_key flow.
func (h *AuthHandler) Token(w http.ResponseWriter, r *http.Request) {
	projectID := projectKey(r)
	req, err := middleware.RequestBody[domain.TokenRequest](r)
	if err != nil {
		httpError(w, "invalid request", 400)
		return
	}

	var (
		resp *domain.AuthResponse
		code int
	)
	switch req.GrantType {
	case "password":
		resp, code, err = h.exchangePassword(r, projectID, req.Email, req.Password)
	case "api_key":
		resp, code, err = h.exchangeAPIKey(r, projectID, req.APIKey)
	case "refresh_token":
		resp, code, err = h.exchangeRefreshToken(r, projectID, req.RefreshToken)
	case "pkce":
		resp, code, err = h.exchangePKCE(r, projectID, req.AuthCode, req.CodeVerifier)
	default:
		httpError(w, errUnsupportedGrant.Error(), 400)
		return
	}
	if err != nil {
		writeError(w, r, err, code)
		return
	}
	writeJSON(w, resp)
}

// writeError is httpError that also tells a busy caller when to come back.
func writeError(w http.ResponseWriter, r *http.Request, err error, code int) {
	if errors.Is(err, errHashingBusy) {
		w.Header().Set("Retry-After", "1")
		middleware.MarkBusy(r.Context())
	}
	var often tooManySignIns
	if errors.As(err, &often) {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(often.wait.Seconds()))))
	}
	if errors.Is(err, errSignInUncounted) {
		w.Header().Set("Retry-After", "5")
	}
	httpError(w, err.Error(), code)
}

// writeHashFailure answers a hash that could not run: saturation and a
// cancelled request are capacity, anything else is ours.
func writeHashFailure(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, auth.ErrHashBusy) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		writeError(w, r, errHashingBusy, 503)
		return
	}
	httpError(w, "internal error", 500)
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	if code == http.StatusServiceUnavailable {
		setRetryAfterFor(w, msg)
	}
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"error":  msg,
		"status": code,
	})
}

// safeLog strips CR/LF/TAB from a string so user-controlled values can't inject
// fake log lines (CWE-117 log injection). Apply to any string sourced from a
// request header, path param, or body before passing to log.Printf.
var logSanitizer = strings.NewReplacer("\r", "_", "\n", "_", "\t", "_")

func safeLog(s string) string {
	return logSanitizer.Replace(s)
}

// poolFailure is the status and message for a project database that could not
// be reached. A project that does not exist, cannot exist, or was created
// without a database (EXC-426) gets one 404, so the answer does not say which
// project ids exist; every other failure is the outage it looks like.
func poolFailure(err error) (int, error) {
	var down *projectstate.Down
	if errors.As(err, &down) {
		return http.StatusServiceUnavailable, errors.New(down.Message())
	}
	if errors.Is(err, pool.ErrProjectNotFound) || errors.Is(err, pool.ErrNoDatabase) ||
		errors.Is(err, pool.ErrInvalidProjectID) {
		return http.StatusNotFound, errProjectNotFound
	}
	return http.StatusServiceUnavailable, errProjectDBUnavailable
}

func writePoolFailure(w http.ResponseWriter, err error) {
	status, message := poolFailure(err)
	httpError(w, message.Error(), status)
}

// otpIssueKey is the key new email codes are made with, derived from the
// current signing key on each use so a rotation takes effect at once; nil
// when it cannot be derived, which turns the routes off.
func (h *AuthHandler) otpIssueKey() []byte {
	keys := h.otpKeys()
	if len(keys) == 0 {
		return nil
	}
	return keys[0]
}

// otpCodeMatches checks a code against the key of every held signing key, so
// a code issued before a promote still works until its key is retired.
func (h *AuthHandler) otpCodeMatches(projectID, email, code, stored string) bool {
	for _, key := range h.otpKeys() {
		if emailotp.CodeMatches(key, projectID, email, code, stored) {
			return true
		}
	}
	return false
}

func (h *AuthHandler) otpKeys() [][]byte {
	if h.jwtService == nil {
		return nil
	}
	keys, err := h.jwtService.DerivedKeys(otpKeyPurpose)
	if err != nil {
		log.Printf("auth.otp.key_unavailable: email sign-in is off: %v", err)
		return nil
	}
	return keys
}
