package handler

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
)

// fakePlatform is the list's route; it answers status, or 204 when zero.
type fakePlatform struct {
	mu     sync.Mutex
	status int
	listed []string
}

func (p *fakePlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var sent struct {
		ProjectID  string   `json:"projectId"`
		SessionIDs []string `json:"sessionIds"`
	}
	_ = json.NewDecoder(r.Body).Decode(&sent)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.status != 0 {
		w.WriteHeader(p.status)
		return
	}
	if r.URL.Path == "/ended-sessions" && sent.ProjectID == "test-project" {
		p.listed = append(p.listed, sent.SessionIDs...)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusBadRequest)
}

func (p *fakePlatform) answer(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.listed = status, nil
}

func (env *sessionsEnv) assertListed(t *testing.T, devices ...signIn) {
	t.Helper()
	env.platform.mu.Lock()
	defer env.platform.mu.Unlock()
	for _, device := range devices {
		if id := sessionIDOf(t, device.access); !slices.Contains(env.platform.listed, id) {
			t.Errorf("%s is not on the list %v", id, env.platform.listed)
		}
	}
}

// account is a signed-up user with two devices and what an admin needs.
type account struct {
	email         string
	id            int64
	phone, laptop signIn
}

func (env *sessionsEnv) account(t *testing.T, name string) account {
	t.Helper()
	email := name + "-" + sessionsEmail
	phone := env.register(t, email)
	claims, err := env.jwtSvc.Verify(phone.access)
	if err != nil {
		t.Fatal(err)
	}
	return account{email: email, id: claims.UserID, phone: phone, laptop: env.login(t, email, sessionsPass)}
}

// serviceKeyToken is what a backend holding the project's secret key sends.
func serviceKeyToken(t *testing.T, env *sessionsEnv) string {
	t.Helper()
	signed, err := env.jwtSvc.Sign(auth.Claims{Sub: "apikey:1", ProjectID: "test-project", Role: auth.RoleService,
		AllowedRoles: []string{auth.RoleService}, Scope: "service", KeyID: 1})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// endingRequest is one request that ends both devices' sign-ins.
type endingRequest struct {
	name string
	// request answers the call to make for the account, and its success status.
	request func(t *testing.T, env *sessionsEnv, who account) (func() (int, map[string]any), int)
}

func (env *sessionsEnv) admin(method, path string, id int64, body any) func(*testing.T) (int, map[string]any) {
	return func(t *testing.T) (int, map[string]any) {
		return env.call(t, method, "/users/"+strconv.FormatInt(id, 10)+path, env.serviceKey, body)
	}
}

func adminRequest(name, method, path string, body any, success int) endingRequest {
	return endingRequest{name: name, request: func(t *testing.T, env *sessionsEnv, who account) (func() (int, map[string]any), int) {
		call := env.admin(method, path, who.id, body)
		return func() (int, map[string]any) { return call(t) }, success
	}}
}

var endingRequests = []endingRequest{
	{"sign-out everywhere", func(t *testing.T, env *sessionsEnv, who account) (func() (int, map[string]any), int) {
		return func() (int, map[string]any) {
			return env.call(t, http.MethodPost, "/logout?scope=global", who.phone.access, map[string]string{})
		}, http.StatusOK
	}},
	{"password reset", func(t *testing.T, env *sessionsEnv, who account) (func() (int, map[string]any), int) {
		link := env.resetToken(t, who.email)
		return func() (int, map[string]any) { return env.reset(t, link, nextPass) }, http.StatusOK
	}},
	{"password change", func(t *testing.T, env *sessionsEnv, who account) (func() (int, map[string]any), int) {
		return func() (int, map[string]any) {
			return env.call(t, http.MethodPatch, "/user", who.phone.access, map[string]string{"password": nextPass})
		}, http.StatusOK
	}},
	adminRequest("role change", http.MethodPut, "/role", map[string]string{"role": "editor"}, http.StatusOK),
	adminRequest("account delete", http.MethodDelete, "", nil, http.StatusNoContent),
	adminRequest("MFA reset", http.MethodDelete, "/factors", nil, http.StatusNoContent),
}

func TestEveryEndingListsItsSessions(t *testing.T) {
	onBothEngines(t, func(t *testing.T, env *sessionsEnv) {
		env.serviceKey = serviceKeyToken(t, env)
		for i, ending := range endingRequests {
			t.Run(ending.name, func(t *testing.T) { endingIsListed(t, env, ending, i) })
		}
		t.Run("sign-out of one device", func(t *testing.T) { oneDeviceIsListed(t, env) })
		t.Run("sign-out others", func(t *testing.T) { othersAreListed(t, env) })
		t.Run("a replayed refresh token", func(t *testing.T) { replayIsListed(t, env) })
		t.Run("sign-up again changes nothing and says the same", func(t *testing.T) { signUpAgainUnlisted(t, env) })
	})
}

// endingIsListed: unwritable, the request answers 503 and changes nothing;
// written, the same request goes through and both sign-ins are on the list.
func endingIsListed(t *testing.T, env *sessionsEnv, ending endingRequest, i int) {
	who := env.account(t, "ending"+strconv.Itoa(i))
	call, success := ending.request(t, env, who)
	for _, status := range []int{http.StatusInternalServerError, http.StatusForbidden} {
		env.platform.answer(status)
		if code, out := call(); code != http.StatusServiceUnavailable || out["error"] != errSessionsNotListed.Error() {
			t.Fatalf("the platform answering %d: %d %v", status, code, out)
		}
		env.assertAccepted(t, who.phone.access)
		env.assertAccepted(t, who.laptop.access)
	}
	env.platform.answer(0)
	if code, out := call(); code != success {
		t.Fatalf("with the list written: %d %v", code, out)
	}
	env.assertListed(t, who.phone, who.laptop)
	env.assertRefused(t, who.phone.access)
	env.assertRefused(t, who.laptop.access)
}

// A platform that cannot take the list, or is too old to, does not keep a
// device from signing out.
func oneDeviceIsListed(t *testing.T, env *sessionsEnv) {
	for i, status := range []int{0, http.StatusNotFound, http.StatusInternalServerError} {
		who := env.account(t, "device"+strconv.Itoa(i))
		env.platform.answer(status)
		if code := env.logout(t, "", who.phone); code != http.StatusOK {
			t.Fatalf("platform %d: %d", status, code)
		}
		if status == 0 {
			env.assertListed(t, who.phone)
		}
		env.assertRefused(t, who.phone.access)
		env.assertAccepted(t, who.laptop.access)
	}
	env.platform.answer(0)
}

func othersAreListed(t *testing.T, env *sessionsEnv) {
	who := env.account(t, "keeper")
	env.platform.answer(http.StatusInternalServerError)
	if code := env.logout(t, "others", who.laptop); code != http.StatusServiceUnavailable {
		t.Fatalf("unwritable: %d", code)
	}
	env.assertAccepted(t, who.phone.access)
	env.platform.answer(0)
	if code := env.logout(t, "others", who.laptop); code != http.StatusOK {
		t.Fatalf("logout others: %d", code)
	}
	env.assertListed(t, who.phone)
	if slices.Contains(env.platform.listed, sessionIDOf(t, who.laptop.access)) {
		t.Error("the kept sign-in was listed")
	}
}

func replayIsListed(t *testing.T, env *sessionsEnv) {
	for i, status := range []int{0, http.StatusInternalServerError} {
		who := env.account(t, "replay"+strconv.Itoa(i))
		body := map[string]string{"refreshToken": who.phone.refresh}
		next := env.session(t, "/refresh", body)
		// Using the successor first puts the old token past its repeat window.
		env.session(t, "/refresh", map[string]string{"refreshToken": next.refresh})
		env.platform.answer(status)
		if code, out := env.call(t, http.MethodPost, "/refresh", "", body); code != http.StatusUnauthorized {
			t.Fatalf("replay with the platform answering %d: %d %v", status, code, out)
		}
		if status == 0 {
			env.assertListed(t, who.phone)
		}
		env.assertRefused(t, next.access)
	}
	env.platform.answer(0)
}

// Sign-up again on an unproven address answers as it always does, whether or
// not the list could be written; unwritable, the account stays as it was.
func signUpAgainUnlisted(t *testing.T, env *sessionsEnv) {
	env.requireVerification.Store(true)
	defer env.requireVerification.Store(false)
	who := env.account(t, "again")
	// Past the cached copy of the project's settings.
	env.mgr.SetClock(func() time.Time { return time.Now().Add(10 * time.Minute) })
	defer env.mgr.SetClock(time.Now)
	body := map[string]string{"email": who.email, "password": nextPass, "fullName": "E"}
	env.platform.answer(http.StatusInternalServerError)
	if code, out := env.call(t, http.MethodPost, "/register", "", body); code != http.StatusCreated {
		t.Fatalf("register again: %d %v", code, out)
	}
	env.platform.answer(0)
	env.assertAccepted(t, who.phone.access)
}
