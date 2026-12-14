package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"sync"
	"time"
)

const (
	jwksTTL = time.Hour
	// jwksRefreshGap bounds how often a token with an unknown kid can make
	// the relying party fetch the key set again.
	jwksRefreshGap = time.Minute
	minRSABits     = 2048
)

// jwk is one public key of the provider's key set (RFC 7517). Private
// members, if a careless provider published them, are never read.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type verifyKey struct {
	kid string
	alg string // the only algorithm this key verifies
	pub crypto.PublicKey
}

type jwksEntry struct {
	keys    []verifyKey
	fetched time.Time
}

type jwksCache struct {
	mu sync.Mutex
	m  map[string]jwksEntry
}

// keys returns the verification keys published at uri. refresh asks for a
// new fetch (a token named a kid the cached set lacks); it is honoured at
// most once per jwksRefreshGap.
func (s *rpState) keys(ctx context.Context, uri string, refresh bool) ([]verifyKey, error) {
	now := s.now()
	s.jwks.mu.Lock()
	e, ok := s.jwks.m[uri]
	s.jwks.mu.Unlock()
	if ok && now.Before(e.fetched.Add(jwksTTL)) && (!refresh || now.Before(e.fetched.Add(jwksRefreshGap))) {
		return e.keys, nil
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := s.getJSON(ctx, uri, &set); err != nil {
		if ok && now.Before(e.fetched.Add(jwksTTL)) {
			return e.keys, nil
		}
		return nil, ErrJWKS
	}
	var keys []verifyKey
	for _, k := range set.Keys {
		if vk, ok := parseJWK(k); ok {
			keys = append(keys, vk)
		}
	}
	if len(keys) == 0 {
		return nil, ErrJWKS
	}
	s.jwks.mu.Lock()
	s.jwks.m[uri] = jwksEntry{keys: keys, fetched: now}
	s.jwks.mu.Unlock()
	return keys, nil
}

// parseJWK accepts an RSA key of at least 2048 bits for RS256 and a P-256
// key for ES256. A key marked for another use or another algorithm, or of
// any other type, is skipped: it can never verify a token.
func parseJWK(k jwk) (verifyKey, bool) {
	if k.Use != "" && k.Use != "sig" {
		return verifyKey{}, false
	}
	switch k.Kty {
	case "RSA":
		if k.Alg != "" && k.Alg != algRS256 {
			return verifyKey{}, false
		}
		n, err1 := b64d(k.N)
		e, err2 := b64d(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return verifyKey{}, false
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < minRSABits || pub.E < 3 || pub.E%2 == 0 {
			return verifyKey{}, false
		}
		return verifyKey{kid: k.Kid, alg: algRS256, pub: pub}, true
	case "EC":
		if (k.Alg != "" && k.Alg != algES256) || k.Crv != "P-256" {
			return verifyKey{}, false
		}
		x, err1 := b64d(k.X)
		y, err2 := b64d(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return verifyKey{}, false
		}
		// ParseUncompressedPublicKey rejects a point off the curve.
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return verifyKey{}, false
		}
		return verifyKey{kid: k.Kid, alg: algES256, pub: pub}, true
	}
	return verifyKey{}, false
}

var b64url = base64.RawURLEncoding.Strict()

func b64d(s string) ([]byte, error) { return b64url.DecodeString(s) }
