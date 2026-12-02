package auth

import (
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

const derivedKeyLength = 32

// DerivedKey is a secret for one purpose, drawn from the signing key with
// HKDF so it never has to be stored. Whoever holds the signing key can already
// mint any session, so nothing new is exposed to them.
func (s *JWTService) DerivedKey(purpose string) ([]byte, error) {
	ring, err := s.freshRing()
	if err != nil {
		return nil, err
	}
	return deriveFrom(ring.signer.private, purpose)
}

// DerivedKeys is the secret for purpose from every held key that has a
// private half, the current key's first. A secret issued under one key must
// still verify after a rotation moves it down the list.
func (s *JWTService) DerivedKeys(purpose string) ([][]byte, error) {
	ring, err := s.freshRing()
	if err != nil {
		return nil, err
	}
	var keys [][]byte
	for _, key := range ring.all {
		if key.private == nil {
			continue
		}
		derived, err := deriveFrom(key.private, purpose)
		if err != nil {
			return nil, err
		}
		keys = append(keys, derived)
	}
	return keys, nil
}

func deriveFrom(key *ecdsa.PrivateKey, purpose string) ([]byte, error) {
	secret, err := key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encode signing key: %w", err)
	}
	return hkdf.Key(sha256.New, secret, nil, "excalibase-auth "+purpose, derivedKeyLength)
}
