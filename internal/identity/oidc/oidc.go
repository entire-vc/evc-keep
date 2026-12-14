// Package oidc is the console's OpenID Connect relying party: a public
// client (no client secret) that signs a person in with the authorization
// code flow and PKCE S256, and maps the verified subject to a Keep user by
// users.external_ref within the organization.
//
// Nothing a login carries — the code, the id_token, state, nonce, the PKCE
// verifier, the binding cookie — leaves this package in an error, a log
// record or a printed value. Errors are the fixed values in errors.go.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

// Provider is an organization's IdP setting: not a secret.
type Provider struct {
	Issuer        string
	ClientID      string
	SubjectScheme string
}

func (p Provider) valid() error {
	if err := requireHTTPS(p.Issuer); err != nil {
		return err
	}
	if strings.ContainsAny(p.Issuer, "?#") {
		return ErrConfig
	}
	if p.SubjectScheme != "" && p.SubjectScheme != identity.SubjectSchemeOIDC && p.SubjectScheme != identity.SubjectSchemeMesh {
		return ErrConfig
	}
	if p.ClientID == "" || len(p.ClientID) > 255 || strings.ContainsAny(p.ClientID, "\x00\r\n") {
		return ErrConfig
	}
	return nil
}

// Providers is where the relying party reads an organization's IdP. It is
// asked when a login starts and again on its callback, so the provider is
// always the organization's own and a change of setting ends logins begun
// under the old one. An organization without OIDC answers ErrNotConfigured.
type Providers interface {
	OrgProvider(ctx context.Context, org uuid.UUID) (Provider, error)
}

// Options configure an RP.
type Options struct {
	// Providers gives each organization's IdP.
	Providers Providers
	// CallbackURL is Keep's own callback endpoint, without a query: https,
	// or http on a loopback host. The redirect URI of a login is this URL
	// with ?org=<organization>, so each organization's IdP sends the browser
	// back to an address only that organization's logins accept.
	CallbackURL string
	// HTTPClient carries the transport (a test passes its TLS server's
	// client). Its redirect policy is replaced: a provider cannot bounce a
	// request to plain http.
	HTTPClient *http.Client
	Now        func() time.Time
}

// RP is the relying party. One value serves every organization; it keeps
// started logins in memory and caches discovery and key sets per provider.
// It holds only a pointer, so printing an RP shows an address, never a
// started login.
type RP struct{ s *rpState }

type rpState struct {
	providers Providers
	callback  string
	http      *http.Client
	now       func() time.Time
	pending   pendingStore
	disc      discoveryCache
	jwks      jwksCache
}

const rpRedacted = "oidc.RP{[REDACTED]}"

func (*RP) String() string               { return rpRedacted }
func (*RP) GoString() string             { return rpRedacted }
func (*RP) LogValue() slog.Value         { return slog.StringValue(rpRedacted) }
func (*RP) MarshalJSON() ([]byte, error) { return []byte(`"` + rpRedacted + `"`), nil }

// New builds an RP.
func New(o Options) *RP {
	var c *http.Client
	if o.HTTPClient != nil {
		cp := *o.HTTPClient
		c = &cp
		if c.Timeout == 0 {
			c.Timeout = 10 * time.Second
		}
	} else {
		c = defaultHTTPClient()
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &RP{s: &rpState{
		providers: o.Providers,
		callback:  o.CallbackURL,
		http:      c,
		now:       now,
		pending:   pendingStore{m: map[[32]byte]pending{}, perOrg: map[uuid.UUID]int{}},
		disc:      discoveryCache{m: map[string]discoveryEntry{}},
		jwks:      jwksCache{m: map[string]jwksEntry{}},
	}}
}

// Start is a begun login: the URL to send the browser to and the binding
// the browser must present on the callback (an HttpOnly cookie). Both are
// login material; every printed form of Start is redacted.
type Start struct {
	AuthURL string
	Binding string
}

const redacted = "oidc.Start{[REDACTED]}"

func (Start) String() string               { return redacted }
func (Start) GoString() string             { return redacted }
func (Start) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
func (Start) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Start) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Start) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// RedirectURI returns the exact callback URI used for an organization's logins.
func (rp *RP) RedirectURI(org uuid.UUID) (string, error) {
	return rp.s.redirectFor(org)
}

// CheckIssuer validates a console setting. Enabling the provider verifies
// discovery through the same HTTPS transport and dial guard used by login.
func (rp *RP) CheckIssuer(ctx context.Context, issuer string, enabled bool) error {
	if err := requireHTTPS(issuer); err != nil {
		return err
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" || strings.ContainsAny(issuer, "?#") {
		return ErrConfig
	}
	host := u.Hostname()
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return ErrInsecure
	}
	if _, err := netip.ParseAddr(host); err == nil && !publicDialAddress(net.JoinHostPort(host, "443")) {
		return ErrInsecure
	}
	if enabled {
		_, err = rp.s.discover(ctx, issuer)
	}
	return err
}

// redirectFor is the redirect URI of org's logins.
func (s *rpState) redirectFor(org uuid.UUID) (string, error) {
	u, err := url.Parse(s.callback)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", ErrConfig
	}
	// RFC 9700, section 4.1: https, except a loopback address.
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return "", ErrConfig
	}
	u.RawQuery = url.Values{"org": {org.String()}}.Encode()
	return u.String(), nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Begin starts a login into org with the IdP the organization has set.
func (rp *RP) Begin(ctx context.Context, org uuid.UUID) (Start, error) {
	s := rp.s
	redirect, err := s.redirectFor(org)
	if err != nil {
		return Start{}, err
	}
	p, err := s.provider(ctx, org)
	if err != nil {
		return Start{}, err
	}
	md, err := s.discover(ctx, p.Issuer)
	if err != nil {
		return Start{}, err
	}
	var vals [4]string
	for i := range vals {
		if vals[i], err = random(); err != nil {
			return Start{}, ErrBusy
		}
	}
	binding, state, nonce, verifier := bindingPrefix+vals[0], vals[1], vals[2], vals[3]
	sum := sha256.Sum256([]byte(verifier))
	au, err := url.Parse(md.AuthorizationEndpoint)
	if err != nil {
		return Start{}, ErrDiscovery
	}
	q := au.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", "openid")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	au.RawQuery = q.Encode()
	now := s.now()
	if err := s.pending.put(binding, pending{
		org: org, provider: p, redirect: redirect,
		state: state, nonce: nonce, verifier: verifier, expires: now.Add(pendingTTL),
	}, now); err != nil {
		return Start{}, err
	}
	return Start{AuthURL: au.String(), Binding: binding}, nil
}

const bindingPrefix = "ko_"

// provider reads org's IdP and checks it is usable.
func (s *rpState) provider(ctx context.Context, org uuid.UUID) (Provider, error) {
	if s.providers == nil {
		return Provider{}, ErrNotConfigured
	}
	p, err := s.providers.OrgProvider(ctx, org)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return Provider{}, e
		}
		return Provider{}, ErrLookup
	}
	if p.SubjectScheme == "" {
		p.SubjectScheme = identity.SubjectSchemeOIDC
	}
	if err := p.valid(); err != nil {
		return Provider{}, err
	}
	return p, nil
}

// Identity is a verified login: the organization it was started for and
// the provider's subject. Not yet a Keep user; see [RP.Login].
type Identity struct {
	OrgID         uuid.UUID
	Issuer        string
	ClientID      string
	Subject       string
	SubjectScheme string
}

// Complete finishes a login on the callback: binding from the cookie, the
// rest from the callback's query (state, code, org, iss, error). The started
// login is consumed first, whatever the outcome. Before the code is sent
// anywhere, the callback must be the one this login's redirect URI names
// (org), the IdP must be the one it was started with (iss, when sent; RFC
// 9207) and still the organization's own. Then the code is exchanged and the
// id_token verified.
func (rp *RP) Complete(ctx context.Context, binding string, query url.Values) (Identity, error) {
	s := rp.s
	p, ok := s.pending.take(binding, s.now())
	for _, key := range []string{"org", "code", "state", "iss", "error"} {
		if len(query[key]) > 1 {
			if key == "iss" {
				return Identity{}, ErrMixUp
			}
			return Identity{}, ErrMalformed
		}
	}
	if !ok || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(p.state)) != 1 {
		return Identity{}, ErrState
	}
	// Mix-up defence (RFC 9700, section 4.4): a browser sent through another
	// organization's IdP comes back with that organization's redirect URI.
	if query.Get("org") != p.org.String() {
		return Identity{}, ErrMixUp
	}
	md, err := s.discover(ctx, p.provider.Issuer)
	if err != nil {
		return Identity{}, err
	}
	if iss := query["iss"]; len(iss) > 0 || md.IssParameter {
		if len(iss) != 1 || iss[0] != p.provider.Issuer {
			return Identity{}, ErrMixUp
		}
	}
	current, err := s.provider(ctx, p.org)
	if err != nil {
		return Identity{}, err
	}
	if current != p.provider {
		return Identity{}, ErrProviderChanged
	}
	if query.Has("error") {
		return Identity{}, ErrDenied
	}
	code := query.Get("code")
	if code == "" || len(code) > 2048 {
		return Identity{}, ErrExchange
	}
	raw, err := s.exchange(ctx, md, p, code)
	if err != nil {
		return Identity{}, err
	}
	sub, err := s.verifyIDToken(ctx, md, p.provider, p.nonce, raw)
	if err != nil {
		return Identity{}, err
	}
	return Identity{OrgID: p.org, Issuer: p.provider.Issuer, ClientID: p.provider.ClientID, Subject: sub, SubjectScheme: p.provider.SubjectScheme}, nil
}

// exchange trades the code for tokens as a public client: client_id and the
// PKCE verifier, no secret. Only the id_token is kept; the access token is
// dropped unread. A refusal's body is discarded, never quoted.
func (s *rpState) exchange(ctx context.Context, md metadata, p pending, code string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.redirect},
		"client_id":     {p.provider.ClientID},
		"code_verifier": {p.verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, md.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", ErrExchange
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var resp struct {
		IDToken string `json:"id_token"`
	}
	if err := s.doJSON(req, &resp); err != nil || resp.IDToken == "" {
		return "", ErrExchange
	}
	return resp.IDToken, nil
}

// random returns 32 bytes from crypto/rand, base64url: 43 characters, the
// PKCE verifier alphabet (RFC 7636, section 4.1).
func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

var errBlockedAddress = errors.New("oidc: destination address is not public")

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func dialIP(address string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func publicDialAddress(address string) bool {
	ip, ok := dialIP(address)
	if !ok || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func defaultHTTPClient() *http.Client {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			if !publicDialAddress(address) {
				return errBlockedAddress
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         d.DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
}
