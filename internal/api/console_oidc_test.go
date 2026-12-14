package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func TestConsoleOIDCOpensAAL1AndUsesExistingSecondFactor(t *testing.T) {
	for _, scheme := range []string{identity.SubjectSchemeOIDC, identity.SubjectSchemeMesh} {
		t.Run(scheme, func(t *testing.T) {
			f := newOIDCConsoleFixture(t, scheme)
			ck, callback := f.authorize()
			rec := f.request(http.MethodGet, callback.RequestURI(), ck, nil)
			session := cookieNamed(rec, consoleCookie)
			if bounceTarget(t, rec) != "/console/approvals" || session == nil || !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode {
				t.Fatal("OIDC did not issue a secure console session")
			}
			if cleared := cookieNamed(rec, consoleOIDCBinding); cleared == nil || cleared.MaxAge != -1 {
				t.Fatal("callback did not clear the binding cookie")
			}
			s, err := f.ir.LookupSession(f.ctx, session.Value)
			if err != nil || s.AAL != identity.AAL1 || s.Method != identity.MethodOIDC || s.Principal.ID != f.user || s.Principal.OrgID != f.org.ID {
				t.Fatal("wrong OIDC principal or assurance")
			}
			if replay := f.request(http.MethodGet, callback.RequestURI(), ck, nil); replay.Code != http.StatusUnauthorized || cookieNamed(replay, consoleCookie) != nil {
				t.Fatal("callback replay opened a session")
			}
			if err := f.ir.SetRequire2FA(f.ctx, f.org.ID, true, "console-2fa"); err != nil {
				t.Fatal("require second factor")
			}
			ck, callback = f.authorize()
			rec = f.request(http.MethodGet, callback.RequestURI(), ck, nil)
			session = cookieNamed(rec, consoleCookie)
			if bounceTarget(t, rec) != "/console/login/2fa" || session == nil {
				t.Fatal("OIDC skipped the required second step")
			}
			// Recovery codes are read the way their owner sees them: through the
			// console's single display sink, never by revealing them in a test.
			shown := httptest.NewRecorder()
			(&consoleRoutes{ir: f.ir}).showRecoveryCodes(shown, httptest.NewRequest(http.MethodPost, "/console/2fa/recovery-codes", nil).WithContext(f.ctx),
				identity.Session{Principal: identity.Principal{ID: f.user, OrgID: f.org.ID}}, "")
			codes := recoveryCodesOn(shown.Body.String())
			if shown.Code != http.StatusOK || len(codes) == 0 {
				t.Fatal("issue recovery codes")
			}
			s, err = f.ir.LookupSession(f.ctx, session.Value)
			if err != nil {
				t.Fatal("lookup first factor")
			}
			wrong := f.request(http.MethodPost, "/console/login/2fa", session, url.Values{"csrf": {s.CSRF}, "recovery": {"aaaa-bbbb-cccc-dddd"}})
			if wrong.Code != http.StatusForbidden {
				t.Fatal("wrong recovery code passed")
			}
			if got, err := f.ir.LookupSession(f.ctx, session.Value); err != nil || got.AAL != identity.AAL1 {
				t.Fatal("failed factor changed the AAL1 session")
			}
			post := f.request(http.MethodPost, "/console/login/2fa", session, url.Values{"csrf": {s.CSRF}, "recovery": {codes[0]}})
			raised := cookieNamed(post, consoleCookie)
			if post.Code != http.StatusSeeOther || raised == nil || raised.Value == session.Value {
				t.Fatal("second factor did not rotate the cookie")
			}
			if _, err := f.ir.LookupSession(f.ctx, session.Value); !errors.Is(err, identity.ErrNoSession) {
				t.Fatal("old cookie survived second factor")
			}
			if got, err := f.ir.LookupSession(f.ctx, raised.Value); err != nil || got.AAL != identity.AAL2 || got.Method != identity.MethodOIDC {
				t.Fatal("second factor lost OIDC binding")
			}
		})
	}
}

func TestConsoleOIDCTokenFormOffAndProviderOff(t *testing.T) {
	f := newOIDCConsoleFixture(t, identity.SubjectSchemeOIDC)
	page := f.request(http.MethodGet, "/console/login?org="+f.org.ID.String(), nil, nil)
	if page.Code != http.StatusOK || strings.Contains(page.Body.String(), `name="token"`) || !strings.Contains(page.Body.String(), "Sign in with your identity provider") {
		t.Fatal("token-login off is not reflected on the login page")
	}
	token := f.mustToken(identity.KindUser, f.user, "org:"+f.org.ID.String())
	post := f.request(http.MethodPost, "/console/login", nil, url.Values{"token": {token}, "org": {f.org.ID.String()}})
	if post.Code != http.StatusUnauthorized || cookieNamed(post, consoleCookie) != nil || strings.Contains(post.Body.String(), `name="token"`) {
		t.Fatal("disabled token form opened a session or reappeared")
	}
	ck, callback := f.authorize()
	cfg := f.cfg
	cfg.Enabled = false
	cfg.TokenLogin = true
	if err := f.ir.SetConsoleOIDC(f.ctx, f.org.ID, cfg, "console-oidc"); err != nil {
		t.Fatal("disable OIDC")
	}
	if rec := f.request(http.MethodGet, callback.RequestURI(), ck, nil); rec.Code != http.StatusUnauthorized || cookieNamed(rec, consoleCookie) != nil {
		t.Fatal("callback survived disabled provider")
	}
	if rec := f.request(http.MethodGet, "/console/login/oidc?org="+f.org.ID.String(), nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatal("disabled provider started a login")
	}
}

func TestConsoleOIDCRefusalsDoNotLeakLoginMaterial(t *testing.T) {
	for _, tc := range []struct {
		name     string
		claims   func(map[string]any)
		query    func(url.Values)
		alg      string
		noCookie bool
	}{
		{name: "positive_control"},
		{name: "unknown_binding", noCookie: true},
		{name: "wrong_state", query: func(q url.Values) { q.Set("state", uuid.NewString()) }},
		{name: "wrong_org", query: func(q url.Values) { q.Set("org", uuid.NewString()) }},
		{name: "wrong_response_issuer", query: func(q url.Values) { q.Set("iss", "https://other.example.test") }},
		{name: "duplicate_state", query: func(q url.Values) { q.Add("state", uuid.NewString()) }},
		{name: "authorization_error", query: func(q url.Values) { q.Set("error", "access_denied") }},
		{name: "wrong_nonce", claims: func(c map[string]any) { c["nonce"] = uuid.NewString() }},
		{name: "wrong_audience", claims: func(c map[string]any) { c["aud"] = "other" }},
		{name: "wrong_token_issuer", claims: func(c map[string]any) { c["iss"] = "https://other.example.test" }},
		{name: "expired", claims: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		{name: "old_iat", claims: func(c map[string]any) { c["iat"] = time.Now().Add(-time.Hour).Unix() }},
		{name: "unknown_subject", claims: func(c map[string]any) { c["sub"] = uuid.NewString() }},
		{name: "none", alg: "none"},
		{name: "hs256", alg: "HS256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOIDCConsoleFixture(t, identity.SubjectSchemeOIDC)
			f.idp.mu.Lock()
			f.idp.edit = tc.claims
			if tc.alg != "" {
				f.idp.alg = tc.alg
			}
			f.idp.mu.Unlock()
			ck, callback := f.authorize()
			q := callback.Query()
			marker := canary.New()
			q.Set("error_description", marker.Value(1))
			if tc.query != nil {
				tc.query(q)
			}
			callback.RawQuery = q.Encode()
			binding := ck.Value
			if tc.noCookie {
				ck = nil
			}
			rec := f.request(http.MethodGet, callback.RequestURI(), ck, nil)
			if tc.name == "positive_control" {
				if bounceTarget(t, rec) != "/console/approvals" || cookieNamed(rec, consoleCookie) == nil {
					t.Fatal("valid control did not sign in")
				}
			} else if rec.Code != http.StatusUnauthorized || cookieNamed(rec, consoleCookie) != nil {
				t.Fatal("invalid login opened a console session")
			}
			var journal string
			if err := f.pool.QueryRow(f.ctx, `SELECT COALESCE(string_agg(row_to_json(a)::text,E'\n'),'') FROM audit_records a WHERE org_id=$1`, f.org.ID.String()).Scan(&journal); err != nil {
				t.Fatal("capture journal")
			}
			if !strings.Contains(journal, "org.console_oidc.changed") || !strings.Contains(f.logbuf.String(), "http_request") {
				t.Fatal("empty journal or log capture")
			}
			surfaces := everything(rec) + "\n" + journal + "\n" + f.logbuf.String()
			f.idp.mu.Lock()
			probes := append([]string{binding, q.Get("state"), marker.Value(1)}, f.idp.material...)
			f.idp.mu.Unlock()
			for _, probe := range probes {
				if probe == "" {
					t.Fatal("empty leak probe")
				}
				guard := canary.Of(probe)
				if !guard.In(surfaces + "\n" + url.QueryEscape(probe)) {
					t.Fatal("leak detector is blind")
				}
				if guard.In(surfaces) {
					t.Fatal("login material escaped to response, log or journal")
				}
			}
		})
	}
}

func TestConsoleOIDCRejectsMalformedCallbacksWithoutDatabase(t *testing.T) {
	c := newConsoleRoutes(nil, nil, nil, "https://keep.example.test")
	code, state := canary.New(), canary.New()
	query := url.Values{"code": {code.Value(1)}, "state": {state.Value(1)}}
	for _, path := range []string{consoleOIDCCallback, consoleOIDCCallback + "?" + query.Encode()} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		c.oidcCallback(w, r, consoleVisit{})
		if w.Code != http.StatusUnauthorized {
			t.Fatal("unconfigured callback did not refuse")
		}
		surfaces := everything(w)
		for _, guard := range []canary.Canary{code, state} {
			if !guard.In(surfaces + "\n" + query.Encode()) {
				t.Fatal("leak detector is blind")
			}
			if guard.In(surfaces) {
				t.Fatal("unconfigured callback echoed login material")
			}
		}
	}
}
