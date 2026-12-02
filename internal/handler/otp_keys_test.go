package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/excalibase/auth/internal/oauth"
	"github.com/excalibase/auth/internal/store"
	"testing"
	"time"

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

// redeemStore hands redeemOTP the stored challenge and applies its check, as the database does.
type redeemStore struct {
	store.Store
	stored store.EmailOTP
}

func (s redeemStore) RedeemEmailOTP(_ context.Context, _ store.OTPLookup, _ store.OTPAttempts, check func(store.EmailOTP) bool) (store.EmailOTP, error) {
	if !check(s.stored) {
		return store.EmailOTP{}, errors.New("refused")
	}
	return s.stored, nil
}

// The real redeem path, not the helper: a code mailed before a promote still redeems after it, and stops
// redeeming once its key is retired.
func TestRedeemOTPAcceptsACodeIssuedBeforeAPromoteUntilTheRetire(t *testing.T) {
	oldKey, newKey := otpTestKey(t), otpTestKey(t)
	svc, err := auth.NewJWTService(oldKey.PrivatePEM, "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	h := NewAuthHandler(nil, svc, 604800)
	const verifier = "verifier-verifier-verifier-verifier-1234567"
	db := redeemStore{stored: store.EmailOTP{
		Email:         "a@b.test",
		CodeHMAC:      emailotp.CodeMAC(h.otpIssueKey(), "p", "a@b.test", "12345678"),
		CodeChallenge: oauth.S256(verifier),
	}}
	req := verifyOTPRequest{Type: store.OTPEmailCode, Email: "a@b.test", Token: "12345678", CodeVerifier: verifier}

	if _, err := h.redeemOTP(context.Background(), db, "p", req); err != nil {
		t.Fatalf("before the promote: %v", err)
	}
	if err := svc.SetKeys(auth.KeySet{Current: newKey, Previous: &oldKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.redeemOTP(context.Background(), db, "p", req); err != nil {
		t.Fatalf("a code mailed before the promote must still redeem: %v", err)
	}
	if err := svc.SetKeys(auth.KeySet{Current: newKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.redeemOTP(context.Background(), db, "p", req); err == nil {
		t.Fatal("a code from a retired key must not redeem")
	}
}

// Keys that go stale between the availability check and the issue must not mail a code made with no key.
func TestNewEmailOTPFailsWhenTheKeysAreStaleInsteadOfMailingAnUnredeemableCode(t *testing.T) {
	svc, err := auth.NewJWTService(otpTestKey(t).PrivatePEM, "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMaxKeyAge(time.Nanosecond)
	time.Sleep(5 * time.Millisecond)
	h := NewAuthHandler(nil, svc, 604800)

	_, _, err = h.newEmailOTP("p", otpRequest{Email: "a@b.test", Type: store.OTPEmailCode}, "", false)
	if !errors.Is(err, errOTPKey) {
		t.Fatalf("err = %v, want errOTPKey", err)
	}
}
