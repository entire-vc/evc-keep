package oidc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
)

// An even public exponent is not an RSA key anyone can sign for; the parser
// must skip it like any other key that can never verify a token.
func TestParseJWKRefusesEvenRSAExponent(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, minRSABits)
	if err != nil {
		t.Fatal("generate RSA key")
	}
	key := func(e int64) jwk {
		return jwk{Kty: "RSA", Kid: "k", Use: "sig", Alg: algRS256,
			N: b64url.EncodeToString(priv.N.Bytes()), E: b64url.EncodeToString(big.NewInt(e).Bytes())}
	}
	if _, ok := parseJWK(key(65537)); !ok {
		t.Fatal("positive control: a 2048-bit key with exponent 65537 must parse")
	}
	for _, e := range []int64{65536, 4, 1} {
		if _, ok := parseJWK(key(e)); ok {
			t.Fatalf("exponent %d accepted", e)
		}
	}
}

// The browser's binding handle must not be a key of the pending store: only
// its SHA-256 is, so a dump of the map cannot complete a login.
func TestPendingStoreKeysByBindingHash(t *testing.T) {
	s := pendingStore{m: map[[32]byte]pending{}, perOrg: map[uuid.UUID]int{}}
	binding := "binding-handle-0123456789abcdefghijklmnopqrstuvwxyz"
	now := time.Now()
	if err := s.put(binding, pending{org: uuid.New(), expires: now.Add(time.Minute)}, now); err != nil {
		t.Fatal("put refused")
	}
	if len(s.m) != 1 {
		t.Fatal("the store holds no single entry")
	}
	if _, ok := s.m[sha256.Sum256([]byte(binding))]; !ok {
		t.Fatal("the store is not keyed by SHA-256 of the binding")
	}
	for k := range s.m {
		if bytes.Contains(k[:], []byte(binding[:16])) {
			t.Fatal("a store key carries the binding handle itself")
		}
	}
	if _, ok := s.take(binding, now); !ok {
		t.Fatal("positive control: the binding no longer finds its login")
	}
}
