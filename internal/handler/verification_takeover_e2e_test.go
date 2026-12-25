package handler

import (
	"context"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/store/pgstore"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/email"
	"github.com/google/uuid"
)

const squatterPassword = "squatter-password-1"

func (f *verifyFixture) registerWith(t *testing.T, password, fullName string) *http.Response {
	t.Helper()
	return postJSON(f.srv, testOrgProject+"/register", map[string]string{
		"email": aliceEmail, "password": password, "fullName": fullName,
	})
}

func (f *verifyFixture) verify(t *testing.T, link string) (int, map[string]interface{}) {
	t.Helper()
	resp := postJSON(f.srv, testOrgProject+"/verify-email", map[string]string{"token": link})
	var body map[string]interface{}
	decodeJSON(resp, &body)
	return resp.StatusCode, body
}

func (f *verifyFixture) refresh(t *testing.T, refreshToken string) int {
	t.Helper()
	resp := postJSON(f.srv, testOrgProject+"/token", map[string]string{
		"grant_type": "refresh_token", "refresh_token": refreshToken,
	})
	resp.Body.Close()
	return resp.StatusCode
}

func (f *verifyFixture) aliceID(t *testing.T) int64 {
	t.Helper()
	var id int64
	if err := f.db.QueryRow(context.Background(), "SELECT id FROM auth.users WHERE email = $1", aliceEmail).Scan(&id); err != nil {
		t.Fatalf("read user id: %v", err)
	}
	return id
}

func (f *verifyFixture) mintRefreshToken(t *testing.T) string {
	t.Helper()
	plaintext, err := storeRefreshToken(context.Background(), pgstore.New(f.db), f.aliceID(t),
		store.RefreshSession{FamilyID: uuid.New(), Expiry: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatalf("mint refresh token: %v", err)
	}
	return plaintext
}

func loginStatus(t *testing.T, f *verifyFixture, password string) int {
	t.Helper()
	resp := f.login(t, password)
	resp.Body.Close()
	return resp.StatusCode
}

// A second sign-up for an unverified address gets the answer a new address gets
// and a fresh link; the password is then chosen through the mail.
func TestIntegration_SecondSignUpChoosesThePasswordByMail(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()

	first := fx.registerWith(t, alicePassword, "Alice")
	firstBody := readBody(t, first)
	firstLink := verificationLinkToken(t, fx.sender.last(t))
	fx.sender.reset()

	second := fx.registerWith(t, squatterPassword, "Alice")
	if second.StatusCode != first.StatusCode || readBody(t, second) != firstBody {
		t.Fatalf("a second sign-up must answer like a new one: got %d", second.StatusCode)
	}
	secondLink := verificationLinkToken(t, fx.sender.last(t))

	if code, _ := fx.verify(t, firstLink); code != 400 {
		t.Errorf("the first link must be dead after a second sign-up: got %d", code)
	}
	code, body := fx.verify(t, secondLink)
	if code != 200 || body["passwordResetRequired"] != true {
		t.Fatalf("second sign-up's link: got %d %v, want passwordResetRequired", code, body)
	}
	for _, password := range []string{alicePassword, squatterPassword} {
		if got := loginStatus(t, fx, password); got != 401 {
			t.Errorf("login with a signed-up password: got %d, want 401", got)
		}
	}
	postJSON(fx.srv, testOrgProject+"/reset-password", map[string]string{
		"token": resetLinkToken(t, fx.sender.last(t)), "newPassword": newPassword,
	}).Body.Close()
	if got := loginStatus(t, fx, newPassword); got != 200 {
		t.Errorf("login with the chosen password: got %d, want 200", got)
	}
}

// Second sign-ups have a budget per address; past it a sign-up changes nothing,
// and the latest link still asks for a password.
func TestIntegration_SecondSignUpIsThrottledAsANoOp(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()

	fx.registerWith(t, alicePassword, "Alice").Body.Close()
	for i := 0; i < signUpAgainLimit; i++ {
		fx.registerWith(t, alicePassword, "Alice").Body.Close()
	}
	link := verificationLinkToken(t, fx.sender.last(t))
	fx.sender.reset()

	// Capital letters are no second budget for the same mailbox.
	for _, spelling := range []string{aliceEmail, strings.ToUpper(aliceEmail)} {
		over := postJSON(fx.srv, testOrgProject+"/register", map[string]string{
			"email": spelling, "password": squatterPassword, "fullName": "Mallory",
		})
		if over.StatusCode != 201 {
			t.Errorf("throttled sign-up must still answer like a new one: got %d", over.StatusCode)
		}
		over.Body.Close()
	}
	if len(fx.sender.all()) != 0 {
		t.Error("a throttled sign-up must send nothing")
	}
	if code, body := fx.verify(t, link); code != 200 || body["passwordResetRequired"] != true {
		t.Fatalf("the latest link after a throttled sign-up: got %d %v", code, body)
	}
}

// Second sign-ups are counted apart from resends.
func TestIntegration_SecondSignUpIsCountedApartFromResends(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()

	for i := 0; i < resendVerificationLimit; i++ {
		postJSON(fx.srv, testOrgProject+"/resend-verification", map[string]string{"email": aliceEmail}).Body.Close()
	}
	fx.registerWith(t, squatterPassword, "Alice").Body.Close()
	firstLink := verificationLinkToken(t, fx.sender.last(t))
	fx.sender.reset()
	fx.registerWith(t, alicePassword, "Alice").Body.Close()

	if len(fx.sender.all()) != 1 {
		t.Fatalf("the second sign-up got %d mails, want 1", len(fx.sender.all()))
	}
	if code, _ := fx.verify(t, firstLink); code != 400 {
		t.Errorf("the first link after a second sign-up: got %d", code)
	}
}

// A resend link proves the address, not the stored password: redeeming it
// disables that password, ends every session, and mails a reset link.
func TestIntegration_ResendLinkRequiresANewPassword(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, false)
	defer cleanup()

	signup := fx.registerWith(t, squatterPassword, "Mallory")
	var session map[string]interface{}
	decodeJSON(signup, &session)
	squatterRefresh := session["refreshToken"].(string)

	postJSON(fx.srv, testOrgProject+"/resend-verification", map[string]string{"email": aliceEmail}).Body.Close()
	code, body := fx.verify(t, verificationLinkToken(t, fx.sender.last(t)))
	if code != 200 || body["verified"] != true || body["passwordResetRequired"] != true {
		t.Fatalf("resend link: got %d %v, want verified with passwordResetRequired", code, body)
	}
	if got := fx.refresh(t, squatterRefresh); got != 401 {
		t.Errorf("a session from before verification must be revoked: got %d", got)
	}
	if got := loginStatus(t, fx, squatterPassword); got != 401 {
		t.Errorf("the unproven password must stop working: got %d", got)
	}

	reset := fx.sender.last(t)
	if reset.Template != email.TemplatePasswordReset || reset.To != aliceEmail {
		t.Fatalf("expected a reset mail to the owner, got %q to %q", reset.Template, reset.To)
	}
	postJSON(fx.srv, testOrgProject+"/reset-password", map[string]string{
		"token": resetLinkToken(t, reset), "newPassword": newPassword,
	}).Body.Close()
	if got := loginStatus(t, fx, newPassword); got != 200 {
		t.Errorf("login with the owner's new password: got %d, want 200", got)
	}
	if !fx.emailVerified(t, aliceEmail) {
		t.Error("the account should be verified")
	}
}

// The first verification ends every session, even through a sign-up link.
func TestIntegration_FirstVerificationRevokesSessions(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()

	fx.register(t, aliceEmail).Body.Close()
	link := verificationLinkToken(t, fx.sender.last(t))
	earlier := fx.mintRefreshToken(t)

	if code, _ := fx.verify(t, link); code != 200 {
		t.Fatalf("verify: got %d", code)
	}
	if got := fx.refresh(t, earlier); got != 401 {
		t.Errorf("refresh with a pre-verification session: got %d, want 401", got)
	}
}

// On a project that requires verification an unverified account gets no
// session by password and cannot keep one alive by refresh.
func TestIntegration_UnverifiedAccountCannotSignInOrRefresh(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	fx, cleanup := setupVerifyFixture(t, true)
	defer cleanup()

	fx.register(t, aliceEmail).Body.Close()
	if got := loginStatus(t, fx, alicePassword); got != 403 {
		t.Errorf("password login while unverified: got %d, want 403", got)
	}
	if got := fx.refresh(t, fx.mintRefreshToken(t)); got != 403 {
		t.Errorf("refresh while unverified: got %d, want 403", got)
	}
}
