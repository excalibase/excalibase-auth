package auth

import "testing"

func TestSessionIDIsSignedAndReadBack(t *testing.T) {
	svc, err := NewJWTService(testKeyPEM(t), "excalibase", 900)
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"with a session": "6b1f3f1e-6a57-4b5e-9a44-0a9f1b1b0c11", "without": ""} {
		signed, err := svc.Sign(Claims{ProjectID: "p", SessionID: id})
		if err != nil {
			t.Fatal(err)
		}
		claims, err := svc.Verify(signed)
		if err != nil {
			t.Fatal(err)
		}
		if claims.SessionID != id {
			t.Errorf("%s: session id %q, want %q", name, claims.SessionID, id)
		}
	}
}

// A hook's custom claims never name the session, also on a token that has none.
func TestHookCannotSetSessionID(t *testing.T) {
	svc, err := NewJWTService(testKeyPEM(t), "excalibase", 900)
	if err != nil {
		t.Fatal(err)
	}
	for name, own := range map[string]string{"with a session": "mine", "without": ""} {
		signed, err := svc.Sign(Claims{ProjectID: "p", SessionID: own, Custom: map[string]any{"session_id": "forged"}})
		if err != nil {
			t.Fatal(err)
		}
		claims, err := svc.Verify(signed)
		if err != nil {
			t.Fatal(err)
		}
		if claims.SessionID != own {
			t.Errorf("%s: session id %q, want %q", name, claims.SessionID, own)
		}
	}
}
