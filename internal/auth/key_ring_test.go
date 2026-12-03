package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type testKey struct {
	priv       *ecdsa.PrivateKey
	privatePEM string
	publicPEM  string
	kid        string
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, _ := x509.MarshalECPrivateKey(priv)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	point, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(point[1:33]), base64.RawURLEncoding.EncodeToString(point[33:65]))
	sum := sha256.Sum256([]byte(canonical))
	return testKey{
		priv:       priv,
		privatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})),
		publicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		kid:        base64.RawURLEncoding.EncodeToString(sum[:]),
	}
}

func (k testKey) material() KeyMaterial {
	return KeyMaterial{PrivatePEM: k.privatePEM, PublicPEM: k.publicPEM}
}

func ringService(t *testing.T, set KeySet) *JWTService {
	t.Helper()
	svc, err := NewJWTService(set.Current.PrivatePEM, "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SetKeys(set); err != nil {
		t.Fatal(err)
	}
	return svc
}

func headerOf(t *testing.T, raw string) map[string]any {
	t.Helper()
	token, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	return token.Header
}

func signClaims() Claims { return Claims{Sub: "u", UserID: 1, ProjectID: "p", Role: "user"} }

func TestSignStampsTheThumbprintKid(t *testing.T) {
	key := newTestKey(t)
	svc := ringService(t, KeySet{Current: key.material()})
	raw, err := svc.Sign(signClaims())
	if err != nil {
		t.Fatal(err)
	}
	if got := headerOf(t, raw)["kid"]; got != key.kid {
		t.Fatalf("kid = %v want %v", got, key.kid)
	}
	if kid := svc.PublicKeyJWKS().Keys[0].Kid; kid != key.kid {
		t.Fatalf("jwks kid = %v", kid)
	}
}

func TestATokenSignedBeforeAPromoteStillVerifiesUntilTheKeyIsRetired(t *testing.T) {
	oldKey, newKey := newTestKey(t), newTestKey(t)
	before := ringService(t, KeySet{Current: oldKey.material()})
	raw, _ := before.Sign(signClaims())

	svc := ringService(t, KeySet{Current: oldKey.material()})
	if err := svc.SetKeys(KeySet{Current: newKey.material(), Previous: ptr(oldKey.material())}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(raw); err != nil {
		t.Fatalf("a token the previous key signed must verify: %v", err)
	}
	fresh, _ := svc.Sign(signClaims())
	if headerOf(t, fresh)["kid"] != newKey.kid {
		t.Fatal("after a promote the new key signs")
	}

	if err := svc.SetKeys(KeySet{Current: newKey.material()}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(raw); err == nil {
		t.Fatal("a retired key must stop verifying")
	}
}

func TestAStagedKeyIsPublishedButDoesNotSign(t *testing.T) {
	current, staged := newTestKey(t), newTestKey(t)
	svc := ringService(t, KeySet{Current: current.material(), Staged: ptr(staged.material())})
	raw, _ := svc.Sign(signClaims())
	if headerOf(t, raw)["kid"] != current.kid {
		t.Fatal("a staged key must not sign")
	}
	kids := map[string]bool{}
	for _, jwk := range svc.PublicKeyJWKS().Keys {
		kids[jwk.Kid] = true
	}
	if len(kids) != 2 || !kids[current.kid] || !kids[staged.kid] {
		t.Fatalf("jwks kids = %v", kids)
	}
}

func TestATokenWithNoKidVerifiesAgainstEveryPublishedKey(t *testing.T) {
	oldKey, newKey := newTestKey(t), newTestKey(t)
	svc := ringService(t, KeySet{Current: newKey.material(), Previous: ptr(oldKey.material())})
	legacy, err := jwt.NewWithClaims(jwt.SigningMethodES256, svc.claimsMap(signClaims())).SignedString(oldKey.priv)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := svc.Verify(legacy)
	if err == nil && claims == nil {
		t.Fatal("no claims")
	}
	if err != nil {
		t.Fatalf("a token minted before kids existed must verify: %v", err)
	}
}

func TestATokenNamingAKidNoPublishedKeyHasIsRefused(t *testing.T) {
	current := newTestKey(t)
	svc := ringService(t, KeySet{Current: current.material()})
	token := jwt.NewWithClaims(jwt.SigningMethodES256, svc.claimsMap(signClaims()))
	token.Header["kid"] = "not-a-published-key"
	raw, _ := token.SignedString(current.priv)
	if _, err := svc.Verify(raw); err == nil {
		t.Fatal("an unknown kid must be refused, not tried against the other keys")
	}
}

func TestAKeySetWithoutACurrentKeyIsRefusedAndTheOldSetKept(t *testing.T) {
	current := newTestKey(t)
	svc := ringService(t, KeySet{Current: current.material()})
	if err := svc.SetKeys(KeySet{}); err == nil {
		t.Fatal("an empty set must be refused")
	}
	raw, err := svc.Sign(signClaims())
	if err != nil || headerOf(t, raw)["kid"] != current.kid {
		t.Fatalf("the held set must stay: %v", err)
	}
}

func TestDerivedKeysCoverEveryKeyWithPrivateMaterialCurrentFirst(t *testing.T) {
	oldKey, newKey := newTestKey(t), newTestKey(t)
	svc := ringService(t, KeySet{Current: newKey.material(), Previous: ptr(oldKey.material())})
	keys, err := svc.DerivedKeys("email-otp v1")
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys=%d err=%v", len(keys), err)
	}
	onlyNew, _ := ringService(t, KeySet{Current: newKey.material()}).DerivedKeys("email-otp v1")
	onlyOld, _ := ringService(t, KeySet{Current: oldKey.material()}).DerivedKeys("email-otp v1")
	if !bytes.Equal(keys[0], onlyNew[0]) || !bytes.Equal(keys[1], onlyOld[0]) {
		t.Fatal("derived keys must be the current key's first, then the others'")
	}
}

func TestAKeyWithOnlyAPublicHalfVerifiesButDerivesNothing(t *testing.T) {
	current, staged := newTestKey(t), newTestKey(t)
	svc := ringService(t, KeySet{Current: current.material(), Staged: &KeyMaterial{PublicPEM: staged.publicPEM}})
	keys, err := svc.DerivedKeys("p")
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys=%d err=%v", len(keys), err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestACurrentKeyWithoutItsPrivateHalfIsRefused(t *testing.T) {
	current := newTestKey(t)
	svc := ringService(t, KeySet{Current: current.material()})
	if err := svc.SetKeys(KeySet{Current: KeyMaterial{PublicPEM: current.publicPEM}}); err == nil {
		t.Fatal("a key that cannot sign must not become the signing key")
	}
	if _, err := svc.Sign(signClaims()); err != nil {
		t.Fatalf("the held key must still sign: %v", err)
	}
}

type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

// Keys that are not reloaded for longer than the bound are not trusted: after an emergency, an auth pod
// that cannot reach the control plane must stop verifying (and signing) rather than honour a retired key.
func TestKeysOlderThanTheBoundAreRefusedUntilReloaded(t *testing.T) {
	key := newTestKey(t)
	svc := ringService(t, KeySet{Current: key.material()})
	clock := &testClock{now: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
	svc.now = clock.Now
	svc.SetMaxKeyAge(5 * time.Minute)
	if err := svc.SetKeys(KeySet{Current: key.material()}); err != nil {
		t.Fatal(err)
	}
	raw, err := svc.Sign(signClaims())
	if err != nil {
		t.Fatal(err)
	}

	clock.now = clock.now.Add(5*time.Minute - time.Second)
	if _, err := svc.Verify(raw); err != nil {
		t.Fatalf("inside the bound: %v", err)
	}
	clock.now = clock.now.Add(2 * time.Second)
	if _, err := svc.Verify(raw); !errors.Is(err, ErrKeysStale) {
		t.Fatalf("verify past the bound = %v, want ErrKeysStale", err)
	}
	if _, err := svc.Sign(signClaims()); !errors.Is(err, ErrKeysStale) {
		t.Fatalf("sign past the bound = %v, want ErrKeysStale", err)
	}
	if _, err := svc.DerivedKeys("email-otp"); !errors.Is(err, ErrKeysStale) {
		t.Fatalf("derived keys past the bound = %v", err)
	}
	if svc.KeysFresh() {
		t.Fatal("KeysFresh must be false past the bound")
	}
	if err := svc.SetKeys(KeySet{Current: key.material()}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(raw); err != nil {
		t.Fatalf("a reload must restore service: %v", err)
	}
}

func TestAServiceWithNoBoundNeverGoesStale(t *testing.T) {
	svc := ringService(t, KeySet{Current: newTestKey(t).material()})
	clock := &testClock{now: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
	svc.now = clock.Now
	clock.now = clock.now.Add(1000 * time.Hour)
	if !svc.KeysFresh() {
		t.Fatal("no bound set: keys stay fresh")
	}
}

func TestATokenWithANonStringKidIsRefused(t *testing.T) {
	current := newTestKey(t)
	svc := ringService(t, KeySet{Current: current.material()})
	token := jwt.NewWithClaims(jwt.SigningMethodES256, svc.claimsMap(signClaims()))
	token.Header["kid"] = 123
	raw, _ := token.SignedString(current.priv)
	if _, err := svc.Verify(raw); err == nil {
		t.Fatal("a kid that is not a string must be refused, not read as no kid")
	}
}

func TestPublishedKeysComeInTheSameOrderEveryTime(t *testing.T) {
	current, staged, previous := newTestKey(t), newTestKey(t), newTestKey(t)
	set := KeySet{Current: current.material(), Staged: ptr(staged.material()), Previous: ptr(previous.material())}
	want := []string{current.kid, staged.kid, previous.kid}
	for range 50 {
		ring, err := buildKeyRing(set)
		if err != nil {
			t.Fatal(err)
		}
		for i, key := range ring.all {
			if key.kid != want[i] {
				t.Fatalf("key %d = %s, want %s", i, key.kid, want[i])
			}
		}
	}
}
