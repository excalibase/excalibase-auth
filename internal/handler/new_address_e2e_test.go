package handler

import (
	"net/http"
	"testing"

	"github.com/excalibase/auth/internal/oauth"
	"github.com/excalibase/auth/internal/testutil/idpfake"
)

func TestIntegration_NewAddressesOnPostgres(t *testing.T) {
	fx, _ := guestFixtures(t, false)
	runNewAddressFlows(t, fx)
}

func TestIntegration_NewAddressesOnMySQL(t *testing.T) {
	fx, _ := guestFixtures(t, true)
	runNewAddressFlows(t, fx)
}

func runNewAddressFlows(t *testing.T, fx *otpFixture) {
	fx.passwordAccount(t, "first")
	t.Run("SignUp", func(t *testing.T) { signUpTakesOnlyPlainAddresses(t, fx) })
	t.Run("EmailedCode", func(t *testing.T) { emailedCodeTakesOnlyPlainAddresses(t, fx) })
	t.Run("Provider", func(t *testing.T) { providerTakesOnlyPlainAddresses(t, fx) })
	t.Run("AddressChange", func(t *testing.T) { addressChangeTakesOnlyPlainAddresses(t, fx) })
	t.Run("Linking", func(t *testing.T) { linkingTakesOnlyPlainAddresses(t, fx) })
	t.Run("Guest", func(t *testing.T) { guestTakesOnlyPlainAddresses(t, fx) })
	t.Run("RealAddresses", func(t *testing.T) { realAddressesStillSignUp(t, fx) })
	t.Run("OldAccounts", func(t *testing.T) { oldAccountsStillSignIn(t, fx) })
}

func notPlain(door string) string { return "{" + door + "@corp.test}" }

func badAddress(t *testing.T, resp *http.Response, body map[string]any) {
	t.Helper()
	if resp.StatusCode != http.StatusBadRequest || body["error"] != codeInvalidEmail {
		t.Errorf("answer = %d %v, want 400 %s", resp.StatusCode, body["error"], codeInvalidEmail)
	}
}

func (fx *otpFixture) nobodyNew(t *testing.T, act func()) {
	t.Helper()
	before := fx.count(t, "users")
	act()
	if after := fx.count(t, "users"); after != before {
		t.Errorf("accounts went from %d to %d", before, after)
	}
}

func signUpTakesOnlyPlainAddresses(t *testing.T, fx *otpFixture) {
	fx.nobodyNew(t, func() {
		for _, address := range []string{"{x@corp.test}", "x@corp.test}", "x@corp.test\u3000", "x@corp.test\uff5d"} {
			resp, body := fx.signUp(address)
			badAddress(t, resp, body)
		}
	})
}

func emailedCodeTakesOnlyPlainAddresses(t *testing.T, fx *otpFixture) {
	fx.nobodyNew(t, func() {
		verifier := fx.sendCode(t, notPlain("code"))
		resp, body := fx.verifyCode(notPlain("code"), fx.lastCode(t), verifier)
		badAddress(t, resp, body)
	})
}

func providerTakesOnlyPlainAddresses(t *testing.T, fx *otpFixture) {
	fx.nobodyNew(t, func() {
		user := person("not-plain")
		user.Email = notPlain("provider")
		landed, _ := fx.browserSignIn(t, "google", user)
		if got := landed.Query().Get("error"); got != codeInvalidEmail {
			t.Errorf("landed with error %q", got)
		}
	})
}

func addressChangeTakesOnlyPlainAddresses(t *testing.T, fx *otpFixture) {
	owner := accessTokenOf(fx.signIn(t, "google", person("change-plain")))
	resp, body := fx.call(http.MethodPatch, userPath, owner, map[string]string{"email": notPlain("change")})
	badAddress(t, resp, body)
}

func linkingTakesOnlyPlainAddresses(t *testing.T, fx *otpFixture) {
	owner := accessTokenOf(fx.signIn(t, "google", person("link-plain")))
	resp, body := fx.call(http.MethodPost, identitiesPath+"/email", owner, map[string]string{"email": notPlain("link"), "type": "email",
		"code_challenge": oauth.S256(newVerifier(t)), "code_challenge_method": "S256"})
	badAddress(t, resp, body)
	resp, body = fx.linkNotPlain(t, owner, "github")
	badAddress(t, resp, body)
}

func (fx *otpFixture) linkNotPlain(t *testing.T, bearer, door string) (*http.Response, map[string]any) {
	t.Helper()
	user := person("link-not-plain")
	return fx.link(t, bearer, "github", idpfake.User{Subject: user.Subject, Email: notPlain(door), EmailVerified: true, Name: "N"})
}

func guestTakesOnlyPlainAddresses(t *testing.T, fx *otpFixture) {
	guest := fx.signInAsGuest(t)
	resp, body := fx.call(http.MethodPatch, userPath, accessTokenOf(guest), map[string]string{"email": notPlain("guest")})
	badAddress(t, resp, body)
	resp, body = fx.linkNotPlain(t, accessTokenOf(guest), "upgrade")
	badAddress(t, resp, body)
	if got := fx.getUser(t, accessTokenOf(guest)); got["isGuest"] != true || got["email"] != "" {
		t.Errorf("the guest became %v", got)
	}
}

func realAddressesStillSignUp(t *testing.T, fx *otpFixture) {
	for _, address := range []string{"first.last+tag@corp.test", "o'brien@corp.test", "x@a-b.photography", "BOSS@Corp.TEST",
		"иван@почта.рф", "用户@例子.公司", "x@نامه\u200cای.ایران", "{team}@corp.test", "x@localhost"} {
		if resp, body := fx.signUp(address); resp.StatusCode != http.StatusCreated {
			t.Errorf("%s: %d %v", address, resp.StatusCode, body["error"])
		}
	}
}

func oldAccountsStillSignIn(t *testing.T, fx *otpFixture) {
	session, _ := fx.passwordAccount(t, "old-password")
	fx.setEmail(t, userIDOf(session), "{old@corp.test}")
	if resp, body := fx.passwordSignIn("{old@corp.test}"); resp.StatusCode != http.StatusOK {
		t.Errorf("by password: %d %v", resp.StatusCode, body["error"])
	}
	if resp, body := fx.refreshWith(refreshTokenOf(session)); resp.StatusCode != http.StatusOK {
		t.Errorf("by refresh: %d %v", resp.StatusCode, body["error"])
	}
	user := person("old-provider")
	first := fx.signIn(t, "google", user)
	fx.setEmail(t, userIDOf(first), "{older@corp.test}")
	if again := fx.signIn(t, "google", user); userIDOf(again) != userIDOf(first) {
		t.Error("the provider led to another account")
	}
	user.Email = "{older@corp.test}"
	if again := fx.signIn(t, "google", user); userIDOf(again) != userIDOf(first) {
		t.Error("the provider with the same address led to another account")
	}
	if again := fx.signInWithCode(t, "{older@corp.test}"); userIDOf(again) != userIDOf(first) {
		t.Error("the emailed code led to another account")
	}
}
