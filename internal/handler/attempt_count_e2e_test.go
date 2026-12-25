package handler

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/middleware"
	"github.com/go-chi/chi/v5"
)

const (
	attemptLimit  = 3
	secondProject = "/auth/test-org/second-project"
	loginRoute    = "/login"
	tokenRoute    = "/token"
)

// How each route that writes is protected against guessing. A route missing
// here fails the test: say what it checks before adding it.
const (
	checksPassword  = "password, under the shared lock"
	countedInTenant = "short code, counted in the project database"
	longSecret      = "long random secret"
	checksNoSecret  = "no secret checked"
)

var routeProtection = map[string]string{
	"POST /{orgSlug}/{projectId}/login":                          checksPassword,
	"POST /{orgSlug}/{projectId}/token":                          checksPassword,
	"PATCH /{orgSlug}/{projectId}/user":                          checksPassword,
	"POST /{orgSlug}/{projectId}/verify":                         countedInTenant,
	"POST /{orgSlug}/{projectId}/factors/{factorId}/verify":      countedInTenant,
	"POST /{orgSlug}/{projectId}/factors/recovery":               countedInTenant,
	"POST /{orgSlug}/{projectId}/validate":                       longSecret,
	"POST /{orgSlug}/{projectId}/refresh":                        longSecret,
	"POST /{orgSlug}/{projectId}/logout":                         longSecret,
	"POST /{orgSlug}/{projectId}/verify-email":                   longSecret,
	"POST /{orgSlug}/{projectId}/reset-password":                 longSecret,
	"POST /{orgSlug}/{projectId}/user/email/confirm":             longSecret,
	"POST /{orgSlug}/{projectId}/register":                       checksNoSecret,
	"POST /{orgSlug}/{projectId}/guest":                          checksNoSecret,
	"POST /{orgSlug}/{projectId}/otp":                            checksNoSecret,
	"POST /{orgSlug}/{projectId}/resend-verification":            checksNoSecret,
	"POST /{orgSlug}/{projectId}/forgot-password":                checksNoSecret,
	"POST /{orgSlug}/{projectId}/user/identities/email":          checksNoSecret,
	"POST /{orgSlug}/{projectId}/user/identities/authorize":      checksNoSecret,
	"DELETE /{orgSlug}/{projectId}/user/identities/{identityId}": checksNoSecret,
	"POST /{orgSlug}/{projectId}/factors/":                       checksNoSecret,
	"POST /{orgSlug}/{projectId}/factors/recovery-codes":         checksNoSecret,
	"POST /{orgSlug}/{projectId}/factors/{factorId}/challenge":   checksNoSecret,
	"DELETE /{orgSlug}/{projectId}/factors/{factorId}":           checksNoSecret,
	"POST /{orgSlug}/{projectId}/api-keys/":                      checksNoSecret,
	"DELETE /{orgSlug}/{projectId}/api-keys/{id}":                checksNoSecret,
	"PUT /{orgSlug}/{projectId}/users/{userId}/role":             checksNoSecret,
	"PATCH /{orgSlug}/{projectId}/users/{userId}":                checksNoSecret,
	"DELETE /{orgSlug}/{projectId}/users/{userId}":               checksNoSecret,
	"DELETE /{orgSlug}/{projectId}/users/{userId}/factors":       checksNoSecret,
}

// The two budgets of the forgot-password route never share a key.
func TestAddressAndClientBudgetsAreSeparate(t *testing.T) {
	r := setupUnitRouterWith(t, func(h *AuthHandler) *AuthHandler {
		h.siteURL = appCallback
		return h
	})
	forgot := func(ip, address string) int {
		return postFrom(r, oauthProject+"/forgot-password", ip, `{"email":"`+address+`"}`).Code
	}
	for range forgotPasswordLimit {
		forgot("203.0.113.1", "ip|203.0.113.2")
	}
	if got := forgot("203.0.113.2", "someone@otp.test"); got != pastBudget {
		t.Fatalf("got %d, want 503 (past the budget)", got)
	}
}

func TestEveryWritingRouteSaysHowItIsProtected(t *testing.T) {
	r := chi.NewRouter()
	NewAuthHandler(nil, nil, 1).Routes(r)
	seen := map[string]bool{}
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return nil
		}
		name := method + " " + route
		seen[name] = true
		if routeProtection[name] == "" {
			t.Errorf("%q is not classified", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range routeProtection {
		if !seen[name] {
			t.Errorf("%q is classified but not mounted", name)
		}
	}
}

// countingHasher counts the passwords actually compared.
type countingHasher struct {
	real   *auth.Hasher
	checks atomic.Int64
}

func (c *countingHasher) Hash(ctx context.Context, password string) (string, error) {
	return c.real.Hash(ctx, password)
}

func (c *countingHasher) Check(ctx context.Context, password, encoded string) (bool, error) {
	c.checks.Add(1)
	return c.real.Check(ctx, password, encoded)
}

func newCountingFixture(t *testing.T) (*otpFixture, *countingHasher) {
	t.Helper()
	hashes := &countingHasher{real: auth.NewHasher(2, 5*time.Second)}
	limits := middleware.NewRateLimits(middleware.RateLimitConfig{
		Window: time.Hour, RegisterPerIP: 10000, LoginPerIP: 10000, TokenPerIP: 10000, OTPPerIP: 10000,
		RegisterPerProject: 10000, LoginFailures: attemptLimit, FailureWindow: time.Hour,
	})
	return newPostgresOTPFixture(t, func(h *AuthHandler) { h.WithHasher(hashes).WithRateLimits(limits) }), hashes
}

func (fx *otpFixture) send(t *testing.T, method, path, bearer, body string) int {
	t.Helper()
	return fx.sendTo(t, fx.srv.URL, method, path, bearer, body)
}

// sendTo is send against one server copy; safe from many goroutines.
func (fx *otpFixture) sendTo(t *testing.T, base, method, path, bearer, body string) int {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Error(err)
		return 0
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// bodyShapes rewrites one well-formed JSON object into the other things a
// client could send in its place.
func bodyShapes(valid string) []string {
	const filler = 1 << 20
	fields := strings.TrimSuffix(strings.TrimPrefix(valid, "{"), "}")
	return []string{
		valid,
		" \n\t" + valid + "\r\n ",
		valid + "x",
		valid + "{}",
		valid + valid,
		valid + "}",
		valid + "]",
		valid + ",",
		valid + "\x00",
		valid + strings.Repeat(" ", filler),
		valid + strings.Repeat(" ", filler) + "x",
		`{"pad":"` + strings.Repeat("a", filler) + `",` + fields + "}",
		"\ufeff" + valid,
		"[" + valid + "]",
		`{"email":"someone-else@otp.test",` + fields + "}",
		"{" + fields + `,"email":null}`,
		"{" + fields + `,"email":7}`,
		"{" + fields + `,"email":""}`,
		"{" + fields + `,"email":"   "}`,
		strings.Replace(valid, `"email"`, `"EMAIL"`, 1),
		strings.Replace(valid, `"email"`, `"\u0065mail"`, 1),
		"{" + fields + `,"grant_type":7}`,
		"{" + fields + `,"GRANT_TYPE":"password"}`,
		"email=someone%40otp.test&password=x",
		"null",
		"",
		"{" + fields,
	}
}

// assertGuessingStops sends one body more often than the limit allows and
// requires that no more passwords than that were compared, and that every
// later request was refused.
func assertGuessingStops(t *testing.T, hashes *countingHasher, shape int, send func() int) {
	t.Helper()
	before := hashes.checks.Load()
	var statuses []int
	for range attemptLimit + 3 {
		statuses = append(statuses, send())
	}
	if compared := hashes.checks.Load() - before; compared > attemptLimit {
		t.Errorf("shape %d: %d passwords compared, limit %d (statuses %v)", shape, compared, attemptLimit, statuses)
	}
	for _, status := range statuses[attemptLimit:] {
		if status != http.StatusTooManyRequests && status != http.StatusBadRequest {
			t.Errorf("shape %d: past the limit got %d (statuses %v)", shape, status, statuses)
			return
		}
	}
}

func TestIntegration_EveryPasswordCheckIsCounted(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, hashes := newCountingFixture(t)
	routes := map[string]func(address string) string{
		loginRoute: func(address string) string {
			return `{"email":"` + address + `","password":"not-the-password"}`
		},
		tokenRoute: func(address string) string {
			return `{"grant_type":"password","email":"` + address + `","password":"not-the-password"}`
		},
	}
	for path, body := range routes {
		t.Run(path, func(t *testing.T) {
			count := len(bodyShapes("{}"))
			for shape := range count {
				_, address := fx.passwordAccount(t, "shape"+strings.ReplaceAll(path, "/", "-")+strconv.Itoa(shape))
				payload := bodyShapes(body(address))[shape]
				assertGuessingStops(t, hashes, shape, func() int {
					return fx.send(t, http.MethodPost, oauthProject+path, "", payload)
				})
			}
		})
	}
	t.Run("/user", func(t *testing.T) {
		valid := `{"password":"brand-new-password","currentPassword":"not-the-password"}`
		for shape := range bodyShapes(valid) {
			session, _ := fx.passwordAccount(t, "shape-user-"+strconv.Itoa(shape))
			stale := fx.staleToken(t, session, time.Now().Add(-10*time.Minute))
			payload := bodyShapes(valid)[shape]
			before := hashes.checks.Load()
			for range attemptLimit + 3 {
				fx.send(t, http.MethodPatch, userPath, stale, payload)
			}
			if compared := hashes.checks.Load() - before; compared > attemptLimit {
				t.Errorf("shape %d: %d passwords compared, limit %d", shape, compared, attemptLimit)
			}
		}
	})
	// The control: a well-formed guess is compared exactly up to the limit.
	t.Run("control", func(t *testing.T) {
		_, address := fx.passwordAccount(t, "shape-control")
		before := hashes.checks.Load()
		var statuses []int
		for range attemptLimit + 1 {
			statuses = append(statuses, fx.send(t, http.MethodPost, oauthProject+loginRoute, "", routes[loginRoute](address)))
		}
		if compared := hashes.checks.Load() - before; compared != attemptLimit || !slices.Equal(statuses, []int{401, 401, 401, 429}) {
			t.Fatalf("compared %d, statuses %v", compared, statuses)
		}
	})
}

// lockProbe signs in to one fixture and reports the status.
type lockProbe struct {
	fx *otpFixture
}

func (p lockProbe) login(t *testing.T, project, address, password string) int {
	t.Helper()
	return p.fx.send(t, http.MethodPost, project+loginRoute, "", `{"email":"`+address+`","password":"`+password+`"}`)
}

func (p lockProbe) fail(t *testing.T, project, address string, times int) {
	t.Helper()
	for i := range times {
		if got := p.login(t, project, address, "not-the-password"); got != http.StatusUnauthorized {
			t.Fatalf("failure %d: got %d, want 401", i+1, got)
		}
	}
}

func (p lockProbe) expect(t *testing.T, project, address string, want int) {
	t.Helper()
	if got := p.login(t, project, address, oauthPassword); got != want {
		t.Errorf("%s: got %d, want %d", project, got, want)
	}
}

func TestIntegration_TheSignInLockBelongsToOneProjectAndOneAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, _ := newCountingFixture(t)
	probe := lockProbe{fx}
	t.Run("a lock in one project leaves the other open", func(t *testing.T) { lockStaysInItsProject(t, probe) })
	t.Run("a success in one project leaves the other count", func(t *testing.T) { successStaysInItsProject(t, probe) })
	t.Run("a success of another account leaves the count", func(t *testing.T) { successStaysWithItsAccount(t, probe) })
	t.Run("every spelling of the address is one count", func(t *testing.T) { spellingsShareTheCount(t, probe) })
	t.Run("a sign-in to one of a pair keeps the other's count", func(t *testing.T) { aPairKeepsItsCount(t, probe) })
	t.Run("a password change on one of a pair keeps the other's count", func(t *testing.T) { aPairChangeKeepsItsCount(t, probe) })
	t.Run("no other spelling of the path reaches the account", func(t *testing.T) { onePathOneLock(t, probe) })
}

func lockStaysInItsProject(t *testing.T, probe lockProbe) {
	_, address := probe.fx.passwordAccount(t, "scope-lock")
	probe.fail(t, oauthProject, address, attemptLimit)
	probe.fail(t, secondProject, address, 1)
	probe.expect(t, oauthProject, address, http.StatusTooManyRequests)
}

func successStaysInItsProject(t *testing.T, probe lockProbe) {
	_, address := probe.fx.passwordAccount(t, "scope-success")
	probe.fail(t, oauthProject, address, attemptLimit-1)
	probe.expect(t, secondProject, address, http.StatusOK)
	probe.fail(t, oauthProject, address, 1)
	probe.expect(t, oauthProject, address, http.StatusTooManyRequests)
}

func successStaysWithItsAccount(t *testing.T, probe lockProbe) {
	_, address := probe.fx.passwordAccount(t, "scope-account")
	_, other := probe.fx.passwordAccount(t, "scope-other")
	probe.fail(t, oauthProject, address, attemptLimit-1)
	probe.expect(t, oauthProject, other, http.StatusOK)
	probe.fail(t, oauthProject, address, 1)
	probe.expect(t, oauthProject, address, http.StatusTooManyRequests)
}

// Every spelling of an address is one count.
func spellingsShareTheCount(t *testing.T, probe lockProbe) {
	_, address := probe.fx.passwordAccount(t, "scope-spelling")
	probe.fail(t, oauthProject, strings.ToUpper(address), attemptLimit-1)
	probe.fail(t, oauthProject, address, 1)
	probe.expect(t, oauthProject, strings.ToUpper(address), http.StatusTooManyRequests)
	probe.expect(t, oauthProject, address, http.StatusTooManyRequests)
}

// Where two accounts already share an address, signing in to one must not clear
// the wrong passwords counted against the other.
func aPairKeepsItsCount(t *testing.T, probe lockProbe) {
	_, address := probe.fx.passwordAccount(t, "scope-pair")
	second, _ := probe.fx.passwordAccount(t, "scope-pair-second")
	twin := strings.ToUpper(address)
	probe.fx.setEmail(t, userIDOf(second), twin)
	probe.fail(t, oauthProject, address, attemptLimit-1)
	probe.expect(t, oauthProject, twin, http.StatusOK)
	probe.fail(t, oauthProject, address, 1)
	probe.expect(t, oauthProject, address, http.StatusTooManyRequests)
}

// The current password proven on the way to a new one is no different: it
// clears nothing counted against the other account of the pair.
func aPairChangeKeepsItsCount(t *testing.T, probe lockProbe) {
	_, address := probe.fx.passwordAccount(t, "scope-change")
	second, _ := probe.fx.passwordAccount(t, "scope-change-second")
	probe.fx.setEmail(t, userIDOf(second), strings.ToUpper(address))
	stale := probe.fx.staleToken(t, second, time.Now().Add(-time.Hour))
	probe.fail(t, oauthProject, address, attemptLimit-1)
	if got := probe.fx.send(t, http.MethodPatch, userPath, stale,
		`{"password":"brand-new-password","currentPassword":"`+oauthPassword+`"}`); got != http.StatusOK {
		t.Fatalf("password change: %d", got)
	}
	probe.fail(t, oauthProject, address, 1)
	probe.expect(t, oauthProject, address, http.StatusTooManyRequests)
}

func onePathOneLock(t *testing.T, probe lockProbe) {
	_, address := probe.fx.passwordAccount(t, "scope-path")
	probe.fail(t, "/auth/another-org/test-project", address, attemptLimit)
	probe.expect(t, oauthProject, address, http.StatusTooManyRequests)
	probe.expect(t, "/auth/test-project/test-project", address, http.StatusTooManyRequests)
	for _, project := range []string{"/auth/test-org/TEST-PROJECT", "/auth/test-org/%74est-project",
		"/auth/test-org/test-project%20", "/auth/test-org/test-project/."} {
		if got := probe.login(t, project, address, oauthPassword); got == http.StatusOK || got == http.StatusUnauthorized {
			t.Errorf("%s: got %d, the password was compared", project, got)
		}
	}
	if got := probe.fx.send(t, http.MethodPost, oauthProject+loginRoute+"/", "", "{}"); got != http.StatusNotFound {
		t.Errorf("trailing slash: got %d, want 404", got)
	}
}
