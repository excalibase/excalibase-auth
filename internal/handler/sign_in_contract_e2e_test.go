package handler

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/oauth"
	"github.com/excalibase/auth/internal/throttle"
)

// The documented sign-in routes are the contract the docs and Studio rely on
// (EXC-1109): each answers 404 method_not_enabled while its project switch is
// off, and something other than that 404 while it is on.
func TestIntegration_EveryDocumentedSignInRouteAnswersMethodNotEnabledWhileOff(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx := newPostgresOTPFixture(t, withGuests(fakeTurnstile(t, new(bool))))
	session, _ := fx.passwordAccount(t, "contract")
	bearer := accessTokenOf(session)

	// Well-formed bodies, so the answer comes from the switch, not from body checks.
	otpBody := map[string]any{"email": mailbox("contract-otp"), "type": "email", "code_challenge": oauth.S256(newVerifier(t)), "code_challenge_method": "S256"}
	verifyBody := map[string]any{"type": "email", "email": mailbox("contract-otp"), "token": "123456", "code_verifier": newVerifier(t)}

	routes := []struct {
		name string
		call func() int
	}{
		{"POST /guest", func() int { r, _ := fx.call(http.MethodPost, guestPath, "", nil); return r.StatusCode }},
		{"POST /otp", func() int { r, _ := fx.call(http.MethodPost, oauthProject+"/otp", "", otpBody); return r.StatusCode }},
		{"POST /verify", func() int {
			r, _ := fx.call(http.MethodPost, oauthProject+"/verify", "", verifyBody)
			return r.StatusCode
		}},
		{"GET /authorize", func() int {
			resp := get(t, fx.srv.URL+oauthProject+"/authorize?provider=github")
			resp.Body.Close()
			return resp.StatusCode
		}},
		{"GET /factors", func() int { r, _ := fx.call(http.MethodGet, factorsPath, bearer, nil); return r.StatusCode }},
	}

	off, on := false, true
	fx.settings.set(func(s *signInSettings) {
		s.guests, s.emailOTP, s.providers, s.mfa = &off, false, nil, false
	})
	for _, rt := range routes {
		if got := rt.call(); got != http.StatusNotFound {
			t.Errorf("%s with its switch off: %d, want 404", rt.name, got)
		}
	}
	// The body names the code, not only the status.
	if _, body := fx.call(http.MethodPost, guestPath, "", nil); body["error"] != "method_not_enabled" {
		t.Errorf("POST /guest off: %v, want method_not_enabled", body["error"])
	}

	fx.settings.set(func(s *signInSettings) {
		s.guests, s.emailOTP, s.providers, s.mfa = &on, true, []string{"github"}, true
	})
	for _, rt := range routes {
		if got := rt.call(); got == http.StatusNotFound || got >= http.StatusInternalServerError {
			t.Errorf("%s with its switch on: %d, want a reachable answer", rt.name, got)
		}
	}
}

// A value that is not an address makes no account, and a good address still
// signs up (the paired control, same route, same body shape).
func TestIntegration_RegisterWithABadAddressMakesNoAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx := newPostgresOTPFixture(t)
	// The first request creates the tenant schema; sign up one good address now.
	if resp, body := fx.call(http.MethodPost, oauthProject+"/register", "",
		map[string]string{"email": "first@b.co", "password": oauthPassword, "fullName": "A"}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("control first@b.co: %d %v, want 201", resp.StatusCode, body)
	}
	before := fx.count(t, "users")
	for _, bad := range []string{"nope", "a@", "@b.c", "Name <a@b.c>"} {
		resp, body := fx.call(http.MethodPost, oauthProject+"/register", "",
			map[string]string{"email": bad, "password": oauthPassword, "fullName": "A"})
		if resp.StatusCode != http.StatusBadRequest || body["error"] != errInvalidEmail.Error() {
			t.Errorf("%q: %d %v, want 400 %s", bad, resp.StatusCode, body, errInvalidEmail)
		}
	}
	if got := fx.count(t, "users"); got != before {
		t.Errorf("users after refused sign-ups: %d, want %d", got, before)
	}
	if resp, body := fx.call(http.MethodPost, oauthProject+"/register", "",
		map[string]string{"email": "a@b.co", "password": oauthPassword, "fullName": "A"}); resp.StatusCode != http.StatusCreated {
		t.Errorf("control a@b.co: %d %v, want 201", resp.StatusCode, body)
	}
}

// Capital letters in an address do not make it another address, at sign-up or
// at sign-in, and mail always goes to the stored spelling.
func TestIntegration_AddressCaseOnPostgres(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	runAddressCaseFlows(t, newPostgresOTPFixture(t, manyResets))
}

func TestIntegration_AddressCaseOnMySQL(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	runAddressCaseFlows(t, newMySQLOTPFixture(t, manyResets))
}

// manyResets lifts the hourly cap, which these flows would otherwise meet.
func manyResets(h *AuthHandler) { h.forgotThrottle = throttle.New(1000, time.Hour) }

func runAddressCaseFlows(t *testing.T, fx *otpFixture) {
	t.Run("OneAccountForEverySpelling", func(t *testing.T) { caseOneAccount(t, fx) })
	t.Run("SignUpsAtTheSameMomentMakeOneAccount", func(t *testing.T) { caseSignUpRace(t, fx) })
	t.Run("MoreThanCaseIsAnotherAddress", func(t *testing.T) { caseBeyondASCII(t, fx) })
	t.Run("APairThatAlreadyExistsKeepsWorking", func(t *testing.T) { caseExistingPair(t, fx) })
}

func (fx *otpFixture) signUp(address string) (*http.Response, map[string]any) {
	return fx.call(http.MethodPost, oauthProject+"/register", "",
		map[string]string{"email": address, "password": oauthPassword, "fullName": "Case"})
}

func (fx *otpFixture) passwordSignIn(address string) (*http.Response, map[string]any) {
	return fx.call(http.MethodPost, oauthProject+"/login", "",
		map[string]string{"email": address, "password": oauthPassword})
}

func (fx *otpFixture) forgot(t *testing.T, address string) string {
	t.Helper()
	resp, body := fx.call(http.MethodPost, oauthProject+"/forgot-password", "", map[string]string{"email": address})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot-password %q: %d %v", address, resp.StatusCode, body)
	}
	return body["message"].(string)
}

func signedInAs(body map[string]any) (float64, string) {
	user, _ := body["user"].(map[string]any)
	id, _ := user["id"].(float64)
	address, _ := user["email"].(string)
	return id, address
}

func caseOneAccount(t *testing.T, fx *otpFixture) {
	stored := "Mixed." + mailbox("case")
	resp, created := fx.signUp(stored)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("sign up: %d %v", resp.StatusCode, created)
	}
	id, _ := signedInAs(created)
	users := fx.count(t, "users")
	for _, spelled := range []string{strings.ToLower(stored), strings.ToUpper(stored)} {
		if resp, body := fx.signUp(spelled); resp.StatusCode != http.StatusConflict {
			t.Errorf("sign up %q again: %d %v, want 409", spelled, resp.StatusCode, body)
		}
		resp, body := fx.passwordSignIn(spelled)
		if got, address := signedInAs(body); resp.StatusCode != http.StatusOK || got != id || address != stored {
			t.Errorf("sign in as %q: %d %v, want account %v as %q", spelled, resp.StatusCode, body, id, stored)
		}
		fx.sender.reset()
		fx.forgot(t, spelled)
		if mail := fx.sender.last(t); mail.To != stored || mail.Data["userEmail"] != stored {
			t.Errorf("reset for %q went to %q, want the stored %q", spelled, mail.To, stored)
		}
	}
	// The sign-up never proved the address, so the first proven sign-in replaces
	// the account, as it does for the same spelling. Still one account.
	verifier := fx.sendCode(t, strings.ToUpper(stored))
	if mail := fx.sender.last(t); mail.To != stored {
		t.Errorf("code went to %q, want the stored %q", mail.To, stored)
	}
	resp, body := fx.verifyCode(strings.ToLower(stored), fx.lastCode(t), verifier)
	if _, address := signedInAs(body); resp.StatusCode != http.StatusOK || !strings.EqualFold(address, stored) {
		t.Errorf("code sign-in: %d %v, want the account of %q", resp.StatusCode, body, stored)
	}
	if got := fx.count(t, "users"); got != users {
		t.Errorf("accounts: %d, want %d", got, users)
	}
}

func caseSignUpRace(t *testing.T, fx *otpFixture) {
	for round := range 3 {
		address := mailbox("race" + strconv.Itoa(round))
		spellings := []string{address, strings.ToUpper(address), "R" + address[1:], address[:1] + "A" + address[2:]}
		users := fx.count(t, "users")
		var wg sync.WaitGroup
		statuses := make(chan int, len(spellings))
		for _, spelled := range spellings {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp := postJSON(fx.srv, oauthProject+"/register",
					map[string]string{"email": spelled, "password": oauthPassword, "fullName": "Race"})
				_ = resp.Body.Close()
				statuses <- resp.StatusCode
			}()
		}
		wg.Wait()
		close(statuses)
		seen := map[int]int{}
		for status := range statuses {
			seen[status]++
		}
		if got := fx.count(t, "users") - users; got != 1 || seen[http.StatusCreated] != 1 {
			t.Fatalf("round %d: %d accounts, answers %v, want one", round, got, seen)
		}
	}
}

// Dotless i, dotted I, the Kelvin sign and accents fold onto ASCII or onto each
// other in Unicode or in a database collation; none of them is this address.
func caseBeyondASCII(t *testing.T, fx *otpFixture) {
	pairs := [][2]string{
		{"kelvin", "\u212aelvin"}, {"kk", "\u212ak"}, {"ilk", "\u0131lk"}, {"idot", "\u0130dot"},
		{"resume", "r\u00e9sum\u00e9"}, {"\u00e9cole", "\u00c9cole"}, {"strasse", "stra\u00dfe"},
	}
	for _, pair := range pairs {
		domain := "@" + mailbox("fold")
		first, second := pair[0]+strings.ReplaceAll(domain, "@", ".")+"@a.test", pair[1]+strings.ReplaceAll(domain, "@", ".")+"@a.test"
		_, one := fx.signUp(first)
		resp, two := fx.signUp(second)
		firstID, _ := signedInAs(one)
		secondID, _ := signedInAs(two)
		if resp.StatusCode != http.StatusCreated || firstID == 0 || secondID == 0 || firstID == secondID {
			t.Errorf("%q then %q: %d %v, want two accounts", first, second, resp.StatusCode, two)
			continue
		}
		for address, want := range map[string]float64{first: firstID, second: secondID} {
			_, body := fx.passwordSignIn(address)
			if got, _ := signedInAs(body); got != want {
				t.Errorf("sign in as %q reached account %v, want %v", address, got, want)
			}
			fx.sender.reset()
			fx.forgot(t, address)
			if mail := fx.sender.last(t); mail.To != address {
				t.Errorf("reset for %q went to %q", address, mail.To)
			}
		}
	}
}

// Two accounts made before the rule: each is reached by its own spelling, and a
// third spelling gets the answer an unknown address gets.
func caseExistingPair(t *testing.T, fx *otpFixture) {
	lower := mailbox("pair")
	upper := strings.ToUpper(lower)
	_, one := fx.signUp(lower)
	_, two := fx.signUp("other." + lower)
	lowerID, _ := signedInAs(one)
	upperID, _ := signedInAs(two)
	fx.setEmail(t, upperID, upper)
	third := "P" + lower[1:]

	for address, want := range map[string]float64{lower: lowerID, upper: upperID} {
		_, body := fx.passwordSignIn(address)
		if got, _ := signedInAs(body); got != want {
			t.Errorf("sign in as %q reached account %v, want %v", address, got, want)
		}
		fx.sender.reset()
		fx.forgot(t, address)
		if mail := fx.sender.last(t); mail.To != address {
			t.Errorf("reset for %q went to %q", address, mail.To)
		}
	}
	_, unknown := fx.passwordSignIn("nobody." + lower)
	resp, body := fx.passwordSignIn(third)
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != unknown["error"] {
		t.Errorf("third spelling: %d %v, want what an unknown address gets", resp.StatusCode, body)
	}
	fx.sender.reset()
	fx.forgot(t, third)
	if sent := fx.sender.all(); len(sent) != 0 {
		t.Errorf("a third spelling must mail nobody, got %d", len(sent))
	}
}
