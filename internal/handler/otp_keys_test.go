package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/emailotp"
)

func otpTestKey(t *testing.T) auth.KeyMaterial {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(priv)
	return auth.KeyMaterial{PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))}
}

// A code issued under one signing key must verify across a rotation, and stop
// verifying once its key is retired.
func TestEmailCodesSurviveAPromoteAndStopAtTheRetire(t *testing.T) {
	oldKey, newKey := otpTestKey(t), otpTestKey(t)
	svc, err := auth.NewJWTService(oldKey.PrivatePEM, "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	h := NewAuthHandler(nil, svc, 604800)
	stored := emailotp.CodeMAC(h.otpIssueKey(), "p", "a@b.test", "12345678")

	if err := svc.SetKeys(auth.KeySet{Current: newKey, Previous: &oldKey}); err != nil {
		t.Fatal(err)
	}
	if !h.otpCodeMatches("p", "a@b.test", "12345678", stored) {
		t.Fatal("a code issued before the promote must still verify")
	}
	fresh := emailotp.CodeMAC(h.otpIssueKey(), "p", "a@b.test", "12345678")
	if fresh == stored {
		t.Fatal("new codes must be made with the new key")
	}

	if err := svc.SetKeys(auth.KeySet{Current: newKey}); err != nil {
		t.Fatal(err)
	}
	if h.otpCodeMatches("p", "a@b.test", "12345678", stored) {
		t.Fatal("a code from a retired key must stop verifying")
	}
	if !h.otpCodeMatches("p", "a@b.test", "12345678", fresh) {
		t.Fatal("a code under the current key must verify")
	}
}

func TestEmailCodesAreOffWithoutASigningService(t *testing.T) {
	h := NewAuthHandler(nil, nil, 604800)
	if h.otpIssueKey() != nil || h.otpCodeMatches("p", "a@b.test", "1", "x") {
		t.Fatal("no signing service must mean no email codes")
	}
}
