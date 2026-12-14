package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Keys are generated once per test binary: RSA generation dominates the
// run time otherwise, and no test depends on a key being fresh.
var (
	keysOnce sync.Once
	keyRSA   *rsa.PrivateKey   // the IdP's RS256 key, kid rsa1
	keyEC    *ecdsa.PrivateKey // the IdP's ES256 key, kid ec1
	keyAlien *rsa.PrivateKey   // well-formed, never published for signing
	keyEC2   *ecdsa.PrivateKey // a P-256 key published only as ES384
	keyWeak  *rsa.PrivateKey   // 1024 bits
)

func testKeys(t *testing.T) {
	t.Helper()
	keysOnce.Do(func() {
		rsaKey := func(bits int) *rsa.PrivateKey {
			k, err := rsa.GenerateKey(rand.Reader, bits)
			if err != nil {
				return nil
			}
			return k
		}
		ecKey := func() *ecdsa.PrivateKey {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil
			}
			return k
		}
		keyRSA, keyAlien, keyWeak = rsaKey(2048), rsaKey(2048), rsaKey(1024)
		keyEC, keyEC2 = ecKey(), ecKey()
	})
	if keyRSA == nil || keyEC == nil || keyEC2 == nil || keyWeak == nil || keyAlien == nil {
		t.Fatal("test keys not generated")
	}
}

// testIdP is the external boundary of the flow: an OpenID provider served
// over TLS by httptest. It plays the browser's authorize step too: Authorize
// takes the URL the relying party redirected to and returns the callback
// query the IdP would send the browser back with.
type testIdP struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	codes      map[string]grant
	discovery  map[string]any // overrides of the discovery document
	onlyMain   bool           // publish only rsa1 and ec1
	sendIss    bool           // add iss to the callback (RFC 9207)
	tokenCalls int
	verifiers  []string // every PKCE verifier the token endpoint received
	jwksCalls  int
	discCalls  int
	// mint builds the id_token for a granted code; nil means the default
	// valid RS256 token.
	mint func(g grant) string
}

type grant struct {
	clientID, redirectURI, challenge, nonce string
}

const (
	testClientID = "keep-console-test"
	testCallback = "https://keep.example.test/console/login/oidc/callback"
)

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	testKeys(t)
	p := &testIdP{t: t, codes: map[string]grant{}, discovery: map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.serveDiscovery)
	mux.HandleFunc("/jwks", p.serveJWKS)
	mux.HandleFunc("/token", p.serveToken)
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *testIdP) issuer() string     { return p.srv.URL }
func (p *testIdP) provider() Provider { return Provider{Issuer: p.issuer(), ClientID: testClientID} }

func (p *testIdP) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	p.discCalls++
	doc := map[string]any{
		"issuer":                                p.issuer(),
		"authorization_endpoint":                p.issuer() + "/authorize",
		"token_endpoint":                        p.issuer() + "/token",
		"jwks_uri":                              p.issuer() + "/jwks",
		"response_types_supported":              []string{"code"},
		"code_challenge_methods_supported":      []string{"S256"},
		"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	}
	for k, v := range p.discovery {
		doc[k] = v
	}
	p.mu.Unlock()
	writeJSON(w, doc)
}

func rsaJWK(kid string, k *rsa.PublicKey, extra map[string]any) map[string]any {
	m := map[string]any{"kty": "RSA", "kid": kid, "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
	for a, v := range extra {
		m[a] = v
	}
	return m
}

func ecJWK(kid string, k *ecdsa.PublicKey, extra map[string]any) map[string]any {
	m := map[string]any{"kty": "EC", "kid": kid, "crv": "P-256", "x": b64(pad32(k.X.Bytes())), "y": b64(pad32(k.Y.Bytes()))}
	for a, v := range extra {
		m[a] = v
	}
	return m
}

// serveJWKS publishes the IdP's two signing keys and, unless onlyMain, keys
// the relying party must never verify with: too short, for encryption, for
// another algorithm, and a kid published twice.
func (p *testIdP) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	p.jwksCalls++
	only := p.onlyMain
	p.mu.Unlock()
	keys := []map[string]any{
		rsaJWK("rsa1", &keyRSA.PublicKey, map[string]any{"use": "sig", "alg": "RS256"}),
		ecJWK("ec1", &keyEC.PublicKey, map[string]any{"use": "sig", "alg": "ES256"}),
	}
	if !only {
		keys = append(keys,
			rsaJWK("weak", &keyWeak.PublicKey, map[string]any{"use": "sig", "alg": "RS256"}),
			rsaJWK("enc", &keyAlien.PublicKey, map[string]any{"use": "enc"}),
			rsaJWK("ps256", &keyAlien.PublicKey, map[string]any{"alg": "PS256"}),
			ecJWK("es384", &keyEC2.PublicKey, map[string]any{"alg": "ES384"}),
			rsaJWK("dup", &keyRSA.PublicKey, nil),
			rsaJWK("dup", &keyAlien.PublicKey, nil),
		)
	}
	writeJSON(w, map[string]any{"keys": keys})
}

// serveToken is a public-client token endpoint: no client secret, the PKCE
// verifier proves the caller is the one that started the login.
func (p *testIdP) serveToken(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.tokenCalls++
	p.mu.Unlock()
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if _, _, ok := r.BasicAuth(); ok || r.PostForm.Get("client_secret") != "" {
		http.Error(w, `{"error":"invalid_client"}`, http.StatusBadRequest)
		return
	}
	code := r.PostForm.Get("code")
	verifier := r.PostForm.Get("code_verifier")
	p.mu.Lock()
	p.verifiers = append(p.verifiers, verifier)
	g, ok := p.codes[code]
	delete(p.codes, code)
	mint := p.mint
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(verifier))
	switch {
	case !ok,
		r.PostForm.Get("grant_type") != "authorization_code",
		r.PostForm.Get("client_id") != g.clientID,
		r.PostForm.Get("redirect_uri") != g.redirectURI,
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge:
		// A real IdP may echo what it was sent in its error text; the
		// relying party must not pass that on.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "bad code " + code + " verifier " + verifier})
		return
	}
	idt := ""
	if mint != nil {
		idt = mint(g)
	} else {
		idt = p.validToken(g.nonce)
	}
	writeJSON(w, map[string]any{"access_token": "at-" + code, "token_type": "Bearer", "expires_in": 300, "id_token": idt})
}

// Authorize plays the user's browser at the IdP: it checks the request the
// relying party built and returns the query of the callback the IdP sends
// the browser to (the redirect URI's own query, state, code and, with
// sendIss, iss). codeValue lets a test plant a canary as the code.
func (p *testIdP) Authorize(authURL, codeValue string) url.Values {
	p.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		p.t.Fatalf("auth url: %v", err)
	}
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != p.issuer()+"/authorize" {
		p.t.Fatalf("auth url endpoint = %s", u.Scheme+"://"+u.Host+u.Path)
	}
	for k, want := range map[string]string{"response_type": "code", "client_id": testClientID, "code_challenge_method": "S256", "scope": "openid"} {
		if q.Get(k) != want {
			p.t.Fatalf("auth url %s = %q, want %q", k, q.Get(k), want)
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge", "redirect_uri"} {
		if q.Get(k) == "" {
			p.t.Fatalf("auth url has no %s", k)
		}
	}
	if q.Has("code_verifier") {
		p.t.Fatalf("auth url carries the PKCE verifier")
	}
	if codeValue == "" {
		codeValue = "code-" + randHex(p.t)
	}
	p.mu.Lock()
	p.codes[codeValue] = grant{clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"), nonce: q.Get("nonce")}
	iss := p.sendIss
	p.mu.Unlock()
	ru, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		p.t.Fatalf("redirect uri: %v", err)
	}
	cb := ru.Query()
	cb.Set("state", q.Get("state"))
	cb.Set("code", codeValue)
	if iss {
		cb.Set("iss", p.issuer())
	}
	return cb
}

func (p *testIdP) claims(nonce string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": p.issuer(), "aud": testClientID, "sub": "user-42", "nonce": nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
}

func (p *testIdP) validToken(nonce string) string {
	return p.signRS256(map[string]any{"alg": "RS256", "kid": "rsa1", "typ": "JWT"}, p.claims(nonce), keyRSA)
}

func (p *testIdP) signRS256(header, claims map[string]any, key *rsa.PrivateKey) string {
	p.t.Helper()
	in := encodeParts(p.t, header, claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		p.t.Fatalf("sign rs256: %v", err)
	}
	return in + "." + b64(sig)
}

func (p *testIdP) signES256(header, claims map[string]any, key *ecdsa.PrivateKey) string {
	p.t.Helper()
	in := encodeParts(p.t, header, claims)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		p.t.Fatalf("sign es256: %v", err)
	}
	return in + "." + b64(append(pad32(r.Bytes()), pad32(s.Bytes())...))
}

// signHS256WithPublicKey is the algorithm-confusion attack: an HMAC keyed by
// the IdP's public RSA key, which anyone can fetch from the JWKS.
func (p *testIdP) signHS256WithPublicKey(claims map[string]any) string {
	p.t.Helper()
	in := encodeParts(p.t, map[string]any{"alg": "HS256", "kid": "rsa1", "typ": "JWT"}, claims)
	der, err := x509.MarshalPKIXPublicKey(&keyRSA.PublicKey)
	if err != nil {
		p.t.Fatalf("marshal public key: %v", err)
	}
	m := hmac.New(sha256.New, der)
	m.Write([]byte(in))
	return in + "." + b64(m.Sum(nil))
}

// seen returns what the IdP's endpoints recorded, under its lock.
func (p *testIdP) seen() (disc, jwks, tokens int, verifiers []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.discCalls, p.jwksCalls, p.tokenCalls, append([]string(nil), p.verifiers...)
}

func (p *testIdP) set(f func(p *testIdP)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

// providers is the organizations' IdP settings for a test.
type providers struct {
	mu sync.Mutex
	m  map[uuid.UUID]Provider
}

func (s *providers) OrgProvider(_ context.Context, org uuid.UUID) (Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[org]
	if !ok {
		return Provider{}, ErrNotConfigured
	}
	return p, nil
}

func (s *providers) setOrg(org uuid.UUID, p Provider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[org] = p
}

// newTestRP is an RP with one organization whose IdP is idp.
func newTestRP(t *testing.T, idp *testIdP) (*RP, uuid.UUID, *providers) {
	t.Helper()
	org := uuid.New()
	ps := &providers{m: map[uuid.UUID]Provider{org: idp.provider()}}
	return New(Options{Providers: ps, CallbackURL: testCallback, HTTPClient: idp.srv.Client(), Now: time.Now}), org, ps
}

func encodeParts(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("claims: %v", err)
	}
	return b64(h) + "." + b64(c)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func randHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func queryParam(t *testing.T, raw, key string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	return u.Query().Get(key)
}
