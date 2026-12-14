package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"math"
	"math/big"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	algRS256 = "RS256"
	algES256 = "ES256"
	// clockSkew is the allowance for exp, iat and nbf between Keep's clock
	// and the provider's.
	clockSkew = time.Minute
	// maxTokenAge refuses an id_token minted long before this login: the
	// provider issues it at the token request that just happened.
	maxTokenAge   = pendingTTL
	maxTokenBytes = 16 << 10
	maxSubject    = 255
)

type header struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Typ  string          `json:"typ"`
	Crit json.RawMessage `json:"crit"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type claims struct {
	Iss   string      `json:"iss"`
	Sub   string      `json:"sub"`
	Aud   audience    `json:"aud"`
	Azp   string      `json:"azp"`
	Exp   json.Number `json:"exp"`
	Iat   json.Number `json:"iat"`
	Nbf   json.Number `json:"nbf"`
	Nonce string      `json:"nonce"`
}

// verifyIDToken checks the id_token of one login (OpenID Connect Core 1.0,
// section 3.1.3.7): the signature against the provider's published keys with
// RS256 or ES256 only, then iss, aud (and azp), exp, iat, nbf, nonce and sub.
// It returns the subject.
func (s *rpState) verifyIDToken(ctx context.Context, md metadata, p Provider, nonce, raw string) (string, error) {
	c, err := s.verifySignature(ctx, md, raw)
	if err != nil {
		return "", err
	}
	now := s.now()
	if c.Iss != p.Issuer {
		return "", ErrIssuer
	}
	if !slices.Contains(c.Aud, p.ClientID) {
		return "", ErrAudience
	}
	// A token for several audiences must name Keep as the party it was
	// issued to; a token for Keep alone may only name Keep.
	if (len(c.Aud) > 1 || c.Azp != "") && c.Azp != p.ClientID {
		return "", ErrAudience
	}
	exp, ok := numericDate(c.Exp)
	if !ok || !now.Before(exp.Add(clockSkew)) {
		return "", ErrExpired
	}
	iat, ok := numericDate(c.Iat)
	if !ok || iat.After(now.Add(clockSkew)) || iat.Before(now.Add(-maxTokenAge-clockSkew)) {
		return "", ErrIssuedAt
	}
	if c.Nbf != "" {
		nbf, ok := numericDate(c.Nbf)
		if !ok || nbf.After(now.Add(clockSkew)) {
			return "", ErrIssuedAt
		}
	}
	if c.Nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return "", ErrNonce
	}
	if !validSubject(c.Sub) {
		return "", ErrSubject
	}
	return c.Sub, nil
}

// verifySignature parses the compact JWS and checks its signature; only a
// verified payload is decoded into claims.
func (s *rpState) verifySignature(ctx context.Context, md metadata, raw string) (claims, error) {
	if len(raw) > maxTokenBytes {
		return claims{}, ErrMalformed
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return claims{}, ErrMalformed
	}
	hb, err := b64d(parts[0])
	if err != nil {
		return claims{}, ErrMalformed
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil {
		return claims{}, ErrMalformed
	}
	// Only the two asymmetric algorithms. "none" and every HS* are refused
	// here, before any key is looked at, so a public key can never be used
	// as an HMAC secret.
	if h.Alg != algRS256 && h.Alg != algES256 {
		return claims{}, ErrAlgorithm
	}
	if len(h.Crit) > 0 {
		return claims{}, ErrMalformed
	}
	sig, err := b64d(parts[2])
	if err != nil {
		return claims{}, ErrMalformed
	}
	key, err := s.signingKey(ctx, md.JWKSURI, h)
	if err != nil {
		return claims{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !verify(key, digest[:], sig) {
		return claims{}, ErrSignature
	}
	pb, err := b64d(parts[1])
	if err != nil {
		return claims{}, ErrMalformed
	}
	var c claims
	dec := json.NewDecoder(bytes.NewReader(pb))
	dec.UseNumber()
	if err := dec.Decode(&c); err != nil {
		return claims{}, ErrMalformed
	}
	return c, nil
}

// signingKey finds the key the header names: by kid when it has one, else
// the only key for the algorithm. An unknown kid refetches the key set once,
// for a provider that has just rotated.
func (s *rpState) signingKey(ctx context.Context, uri string, h header) (verifyKey, error) {
	for _, refresh := range []bool{false, true} {
		keys, err := s.keys(ctx, uri, refresh)
		if err != nil {
			return verifyKey{}, err
		}
		var match []verifyKey
		for _, k := range keys {
			if k.alg == h.Alg && (h.Kid == "" || k.kid == h.Kid) {
				match = append(match, k)
			}
		}
		if len(match) == 1 {
			return match[0], nil
		}
		if len(match) > 1 {
			return verifyKey{}, ErrUnknownKey
		}
	}
	return verifyKey{}, ErrUnknownKey
}

func verify(k verifyKey, digest, sig []byte) bool {
	switch pub := k.pub.(type) {
	case *rsa.PublicKey:
		return k.alg == algRS256 && rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) == nil
	case *ecdsa.PublicKey:
		if k.alg != algES256 || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, digest, r, s)
	}
	return false
}

func numericDate(n json.Number) (time.Time, bool) {
	if n == "" {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

func validSubject(s string) bool {
	if s == "" || len(s) > maxSubject || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
