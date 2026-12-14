package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/identity/oidc"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/google/uuid"
)

// consoleIdP is the true external boundary: real discovery, authorization,
// PKCE exchange, RSA-signed ID tokens and JWKS over an httptest TLS server.
// All Keep state (configuration, user mapping, sessions and recovery) is real.
type consoleIdP struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	mu       sync.Mutex
	codes    map[string]url.Values
	sub      string
	edit     func(map[string]any)
	alg      string
	material []string
	// keepHost is the host the redirect_uri must name; a browser run sets the
	// started Keep server's host:port.
	keepHost string
	// consent makes /authorize answer with a page of its own (the IdP's
	// consent screen) instead of redirecting at once: a browser must visibly
	// reach the IdP origin. Its links pick the mapped subject, a stranger or
	// the approver ("approver-" + sub, mapped by the test that needs one).
	consent bool
	tickets map[string]url.Values
	visits  int
	// issuer, when set, is the address the IdP names itself by instead of
	// the listener's: the same listener under another host name (localhost
	// rather than 127.0.0.1), so that a browser sees the IdP on another site.
	issuer string
}

// url is the IdP's issuer and the base of its endpoints.
func (p *consoleIdP) url() string {
	if p.issuer != "" {
		return p.issuer
	}
	return p.srv.URL
}

func newConsoleIdP(t *testing.T) *consoleIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("generate fixture key")
	}
	p := &consoleIdP{key: key, codes: map[string]url.Values{}, tickets: map[string]url.Values{}, sub: uuid.NewString(), alg: "RS256", keepHost: "keep.example.test"}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *consoleIdP) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": p.url(), "authorization_endpoint": p.url() + "/authorize", "token_endpoint": p.url() + "/token", "jwks_uri": p.url() + "/jwks",
			"code_challenge_methods_supported": []string{"S256"}, "id_token_signing_alg_values_supported": []string{"RS256"}, "authorization_response_iss_parameter_supported": true})
	case "/jwks":
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "fixture", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes())}}})
	case "/authorize":
		q := r.URL.Query()
		if q.Get("client_id") != "console" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		redirect, err := url.Parse(q.Get("redirect_uri"))
		if err != nil || redirect.Scheme != "https" || redirect.Host != p.keepHost || redirect.Path != consoleOIDCCallback || redirect.Query().Get("org") == "" {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		p.visits++
		if p.consent {
			ticket := uuid.NewString()
			p.tickets[ticket] = q
			p.material = append(p.material, ticket, q.Get("state"), q.Get("nonce"))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>Identity provider</title><h1>Allow Keep to sign you in?</h1>` +
				`<p><a id="allow" href="/approve?ticket=` + ticket + `">Sign in</a></p><p><a id="stranger" href="/approve?as=stranger&amp;ticket=` + ticket + `">Sign in as another account</a></p>` +
				`<p><a id="approver" href="/approve?as=approver&amp;ticket=` + ticket + `">Sign in as the approver</a></p>`))
			return
		}
		p.redirectWithCode(w, q, redirect, p.sub)
	case "/approve":
		q, ok := p.tickets[r.URL.Query().Get("ticket")]
		delete(p.tickets, r.URL.Query().Get("ticket"))
		if !ok {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		redirect, _ := url.Parse(q.Get("redirect_uri"))
		sub := p.sub
		if r.URL.Query().Get("as") == "stranger" {
			sub = "stranger-" + p.sub
		} else if r.URL.Query().Get("as") == "approver" {
			sub = "approver-" + p.sub
		}
		p.redirectWithCode(w, q, redirect, sub)
	case "/token":
		p.token(w, r)
	default:
		http.NotFound(w, r)
	}
}

// redirectWithCode issues a code for sub and sends the browser to redirect.
// The caller holds p.mu.
func (p *consoleIdP) redirectWithCode(w http.ResponseWriter, q url.Values, redirect *url.URL, sub string) {
	code := uuid.NewString()
	q.Set("fixture_sub", sub)
	p.codes[code] = q
	p.material = append(p.material, code, q.Get("state"), q.Get("nonce"))
	callback := redirect.Query()
	callback.Set("code", code)
	callback.Set("state", q.Get("state"))
	callback.Set("iss", p.url())
	redirect.RawQuery = callback.Encode()
	w.Header().Set("Location", redirect.String())
	w.WriteHeader(http.StatusFound)
}

// token is the token endpoint. The caller holds p.mu.
func (p *consoleIdP) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "refused", http.StatusBadRequest)
		return
	}
	q, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	challenge := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("client_secret") != "" || r.Header.Get("Authorization") != "" ||
		r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != "console" || r.PostForm.Get("redirect_uri") != q.Get("redirect_uri") ||
		base64.RawURLEncoding.EncodeToString(challenge[:]) != q.Get("code_challenge") {
		http.Error(w, "refused", http.StatusBadRequest)
		return
	}
	claims := map[string]any{"iss": p.url(), "sub": q.Get("fixture_sub"), "aud": "console", "nonce": q.Get("nonce"), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	if p.edit != nil {
		p.edit(claims)
	}
	header, _ := json.Marshal(map[string]any{"alg": p.alg, "kid": "fixture"})
	payload, _ := json.Marshal(claims)
	body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	if err != nil {
		http.Error(w, "fixture failure", http.StatusInternalServerError)
		return
	}
	token := body + "." + base64.RawURLEncoding.EncodeToString(sig)
	p.material = append(p.material, token, r.PostForm.Get("code_verifier"))
	_ = json.NewEncoder(w).Encode(map[string]any{"id_token": token, "token_type": "Bearer"})
}

type oidcConsoleFixture struct {
	*routeFixture
	idp  *consoleIdP
	user uuid.UUID
	cfg  identity.ConsoleOIDC
	rp   *oidc.RP
}

func newOIDCConsoleFixture(t *testing.T, scheme string) *oidcConsoleFixture {
	t.Helper()
	f := newRouteFixture(t) // Skips before creating IdP when no test DB exists.
	p := newConsoleIdP(t)
	u := f.mustUser("oidc-user")
	cfg := identity.ConsoleOIDC{Issuer: p.srv.URL, ClientID: "console", SubjectScheme: scheme, Enabled: true, TokenLogin: false}
	if scheme == identity.SubjectSchemeMesh {
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO mesh_installations(workspace_id,org_id,mesh_url,installed_by) VALUES($1,$2,$3,$4)`, uuid.New(), f.org.ID, p.srv.URL, uuid.New()); err != nil {
			t.Fatal("seed installation")
		}
	}
	ref, err := identity.SubjectRef(scheme, p.srv.URL, p.sub)
	if err != nil {
		t.Fatal("compute subject ref")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE users SET external_ref=$2 WHERE id=$1 AND org_id=$3`, u.ID, ref, f.org.ID); err != nil {
		t.Fatal("bind user")
	}
	if err := f.ir.SetConsoleOIDC(f.ctx, f.org.ID, cfg, "console-oidc"); err != nil {
		t.Fatal("configure OIDC")
	}
	rp := oidc.New(oidc.Options{Providers: oidc.ConfiguredProviders{Repo: f.ir}, CallbackURL: "https://keep.example.test" + consoleOIDCCallback, HTTPClient: p.srv.Client()})
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{Identity: f.ir, PublicURL: "https://keep.example.test", ConsoleOIDC: rp})
	return &oidcConsoleFixture{routeFixture: f, idp: p, user: u.ID, cfg: cfg, rp: rp}
}

func (f *oidcConsoleFixture) request(method, path string, ck *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	f.t.Helper()
	var body string
	if form != nil {
		body = form.Encode()
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "keep.example.test"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://keep.example.test")
	}
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	return w
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, ck := range w.Result().Cookies() {
		if ck.Name == name {
			return ck
		}
	}
	return nil
}

func (f *oidcConsoleFixture) authorize() (*http.Cookie, *url.URL) {
	f.t.Helper()
	start := f.request(http.MethodGet, "/console/login/oidc?org="+f.org.ID.String(), nil, nil)
	ck := cookieNamed(start, consoleOIDCBinding)
	if start.Code != http.StatusSeeOther || ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Path != consoleOIDCCallback || ck.MaxAge != 600 || start.Body.Len() != 0 {
		f.t.Fatal("OIDC start did not set a bounded secure binding cookie and redirect without a body")
	}
	client := f.idp.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(start.Header().Get("Location"))
	if err != nil {
		f.t.Fatal("authorize fixture login")
	}
	_ = resp.Body.Close()
	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound || callback.Path != consoleOIDCCallback {
		f.t.Fatal("IdP did not return a callback")
	}
	return ck, callback
}
