package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// KeyMaterial is one signing key as the vault holds it. The private half may
// be absent: a verify-only key needs only the public one.
type KeyMaterial struct {
	PrivatePEM string
	PublicPEM  string
}

// KeySet is every key the service holds: the one that signs, the one
// published ahead of use, and the one kept only to verify older tokens.
type KeySet struct {
	Current  KeyMaterial
	Staged   *KeyMaterial
	Previous *KeyMaterial
}

type ringKey struct {
	kid     string
	x, y    string // base64url coordinates, as a JWK carries them
	public  *ecdsa.PublicKey
	private *ecdsa.PrivateKey // nil for a public-only key
}

// keyRing is an immutable snapshot, swapped whole so a request never sees half a rotation.
type keyRing struct {
	signer ringKey
	all    []ringKey // current first
}

func (r *keyRing) byKID(kid string) (ringKey, bool) {
	for _, key := range r.all {
		if key.kid == kid {
			return key, true
		}
	}
	return ringKey{}, false
}

// thumbprint is the RFC 7638 thumbprint of an EC P-256 public key: the same
// kid on every replica and in the control plane's key set.
func thumbprint(x, y string) string {
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// describeKey fills a ring key's kid and JWK coordinates from its public half.
func describeKey(pub *ecdsa.PublicKey, private *ecdsa.PrivateKey) (ringKey, error) {
	point, err := pub.Bytes() // 0x04, then X and Y as 32 bytes each
	if err != nil {
		return ringKey{}, fmt.Errorf("encode public key: %w", err)
	}
	x := base64.RawURLEncoding.EncodeToString(point[1:33])
	y := base64.RawURLEncoding.EncodeToString(point[33:65])
	return ringKey{kid: thumbprint(x, y), x: x, y: y, public: pub, private: private}, nil
}

func parseRingKey(material KeyMaterial) (ringKey, error) {
	if material.PrivatePEM != "" {
		block, _ := pem.Decode([]byte(material.PrivatePEM))
		if block == nil {
			return ringKey{}, errors.New("signing key is not PEM")
		}
		priv, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return ringKey{}, fmt.Errorf("parse private key: %w", err)
		}
		if priv.Curve != elliptic.P256() {
			return ringKey{}, errors.New("signing key is not P-256")
		}
		return describeKey(&priv.PublicKey, priv)
	}
	block, _ := pem.Decode([]byte(material.PublicPEM))
	if block == nil {
		return ringKey{}, errors.New("public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return ringKey{}, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return ringKey{}, errors.New("public key is not EC P-256")
	}
	return describeKey(pub, nil)
}

func buildKeyRing(set KeySet) (*keyRing, error) {
	if set.Current.PrivatePEM == "" {
		return nil, errors.New("a key set needs a current key with its private half")
	}
	current, err := parseRingKey(set.Current)
	if err != nil {
		return nil, fmt.Errorf("current key: %w", err)
	}
	ring := &keyRing{signer: current, all: []ringKey{current}}
	// A slice, not a map, so the key order (and so the JWKS and the error text) is the same on every run.
	for _, extra := range []struct {
		name     string
		material *KeyMaterial
	}{{"staged", set.Staged}, {"previous", set.Previous}} {
		name, material := extra.name, extra.material
		if material == nil {
			continue
		}
		key, err := parseRingKey(*material)
		if err != nil {
			return nil, fmt.Errorf("%s key: %w", name, err)
		}
		if _, dup := ring.byKID(key.kid); !dup {
			ring.all = append(ring.all, key)
		}
	}
	return ring, nil
}

// SetKeys swaps in a new key set. A set that cannot be parsed, or has no
// signing key, is refused and the held set stays.
func (s *JWTService) SetKeys(set KeySet) error {
	ring, err := buildKeyRing(set)
	if err != nil {
		return err
	}
	s.ring.Store(ring)
	s.markLoaded()
	return nil
}

func (s *JWTService) markLoaded() {
	loaded := s.clock()
	s.loadedAt.Store(&loaded)
}

// ErrKeysStale: the held keys were not confirmed against the control plane within the bound, so they may
// include a key that has since been retired.
var ErrKeysStale = errors.New("signing keys could not be refreshed in time; refusing to use them")

// SetMaxKeyAge, called once at setup before the service is shared, bounds how long held keys are trusted without a successful reload. Zero lifts the bound.
func (s *JWTService) SetMaxKeyAge(age time.Duration) { s.maxKeyAge = age }

// KeysFresh reports whether the held keys are inside the bound.
func (s *JWTService) KeysFresh() bool {
	if s.maxKeyAge <= 0 {
		return true
	}
	loaded := s.loadedAt.Load()
	return loaded != nil && s.clock().Sub(*loaded) < s.maxKeyAge
}

func (s *JWTService) clock() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

func (s *JWTService) freshRing() (*keyRing, error) {
	if !s.KeysFresh() {
		return nil, ErrKeysStale
	}
	return s.ring.Load(), nil
}

// keyfunc picks the verification key by the token's kid. A token with no kid
// (minted before kids existed) is tried against every published key; a kid no
// published key has is refused, never tried against the others.
func (r *keyRing) keyfunc(token *jwt.Token) (any, error) {
	if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
		return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
	}
	rawKid, hasKid := token.Header["kid"]
	kid, isString := rawKid.(string)
	if hasKid && !isString {
		return nil, errors.New("the kid header is not a string")
	}
	if kid == "" {
		set := jwt.VerificationKeySet{Keys: make([]jwt.VerificationKey, 0, len(r.all))}
		for _, key := range r.all {
			set.Keys = append(set.Keys, key.public)
		}
		return set, nil
	}
	key, ok := r.byKID(kid)
	if !ok {
		return nil, errors.New("no published signing key has that kid")
	}
	return key.public, nil
}
