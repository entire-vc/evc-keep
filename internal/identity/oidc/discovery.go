package oidc

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	discoveryTTL = time.Hour
	maxBody      = 1 << 20
)

// metadata is the part of the provider's discovery document the relying
// party uses (OpenID Connect Discovery 1.0, section 3).
type metadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
	// IssParameter: the provider names itself in every authorization
	// response (RFC 9207); a callback without iss is then refused.
	IssParameter bool `json:"authorization_response_iss_parameter_supported"`
}

type discoveryEntry struct {
	md      metadata
	expires time.Time
}

type discoveryCache struct {
	mu sync.Mutex
	m  map[string]discoveryEntry
}

// requireHTTPS accepts only an absolute https URL with a host and without
// user info or a fragment. There is no plain-http exception: the test IdP is
// an httptest TLS server.
func requireHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return ErrInsecure
	}
	return nil
}

// discover returns the provider metadata of issuer, from the cache while it
// is fresh. A failed fetch is not cached.
func (s *rpState) discover(ctx context.Context, issuer string) (metadata, error) {
	if err := requireHTTPS(issuer); err != nil {
		return metadata{}, err
	}
	now := s.now()
	s.disc.mu.Lock()
	e, ok := s.disc.m[issuer]
	s.disc.mu.Unlock()
	if ok && now.Before(e.expires) {
		return e.md, nil
	}
	var md metadata
	if err := s.getJSON(ctx, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &md); err != nil {
		return metadata{}, ErrDiscovery
	}
	// The document must name the issuer it was fetched for (Discovery 1.0,
	// section 4.3): otherwise one provider could speak for another.
	if md.Issuer != issuer {
		return metadata{}, ErrDiscovery
	}
	for _, u := range []string{md.AuthorizationEndpoint, md.TokenEndpoint, md.JWKSURI} {
		if err := requireHTTPS(u); err != nil {
			return metadata{}, err
		}
	}
	if len(md.CodeChallengeMethods) > 0 && !slices.Contains(md.CodeChallengeMethods, "S256") {
		return metadata{}, ErrDiscovery
	}
	if len(md.SigningAlgs) > 0 && !slices.ContainsFunc(md.SigningAlgs, func(a string) bool { return a == algRS256 || a == algES256 }) {
		return metadata{}, ErrDiscovery
	}
	s.disc.mu.Lock()
	s.disc.m[issuer] = discoveryEntry{md: md, expires: now.Add(discoveryTTL)}
	s.disc.mu.Unlock()
	return md, nil
}

// getJSON fetches a JSON document over https. The caller maps any failure to
// its own fixed error: nothing from the response reaches an error text.
func (s *rpState) getJSON(ctx context.Context, raw string, v any) error {
	if err := requireHTTPS(raw); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	return s.doJSON(req, v)
}

func (s *rpState) doJSON(req *http.Request, v any) error {
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		return ErrDiscovery
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(v)
}
