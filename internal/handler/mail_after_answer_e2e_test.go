package handler

import (
	"testing"
)

// The reset and verification mails are sent after the answer.
func TestIntegration_ResetAndResendMailAfterTheAnswer(t *testing.T) {
	f, cleanup := setupVerifyFixture(t, true)
	defer cleanup()
	f.register(t, "alice@example.com").Body.Close()

	for _, path := range []string{"/forgot-password", "/resend-verification"} {
		var queued []func()
		f.handler.dispatchMail = func(send func()) { queued = append(queued, send) }
		f.sender.reset()

		resp := postJSONFrom(f, testOrgProject+path, "203.0.113.9", map[string]string{"email": "alice@example.com"})
		resp.Body.Close()
		if resp.StatusCode != 200 || len(f.sender.all()) != 0 || len(queued) != 1 {
			t.Fatalf("%s: status %d, %d mails before the answer, %d queued", path, resp.StatusCode, len(f.sender.all()), len(queued))
		}
		// The request is over by now; the send must not depend on it.
		queued[0]()
		if len(f.sender.all()) != 1 {
			t.Fatalf("%s: %d mails after the answer, want 1", path, len(f.sender.all()))
		}
	}
}
