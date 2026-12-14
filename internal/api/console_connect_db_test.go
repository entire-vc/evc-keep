package api

import (
	"crypto/sha256"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

// Uses the real router, session repository, DeviceConnectService and issuer.
// No UI double: PostgreSQL is supplied by the MR pipeline.
type bbConsoleFixture struct {
	*bbDeviceFixture
	cookies map[string]*http.Cookie
}

func newBBConsoleFixture(t *testing.T) *bbConsoleFixture {
	return &bbConsoleFixture{newBBDeviceFixture(t), map[string]*http.Cookie{}}
}

// Expiration is immutable. Seed an already-expired request rather than alter
// a live snapshot or disable the database trigger.
func bbConsoleExpired(t *testing.T, f *bbDeviceFixture) (device, code string, id uuid.UUID) {
	t.Helper()
	c := canary.New()
	device, code, id = c.Value(1), c.Value(2), uuid.New()
	dh, uh := sha256.Sum256([]byte(device)), sha256.Sum256([]byte(code))
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO device_requests (id,principal_id,device_hash,user_hash,client,label,profile,expires_at) VALUES ($1,$2,$3,$4,'bb-plugin','Expired browser request','bb-plugin',clock_timestamp()-interval '1 second')`, id, uuid.New(), dh[:], uh[:]); err != nil {
		t.Fatal("seed expired console request")
	}
	return
}

func (f *bbConsoleFixture) request(method, path string, form url.Values) *httptest.ResponseRecorder {
	f.t.Helper()
	var body strings.Reader
	if form != nil {
		body = *strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, consoleOrigin+path, &body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", consoleOrigin)
	}
	for _, cookie := range f.cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	for _, cookie := range w.Result().Cookies() {
		if cookie.MaxAge < 0 {
			delete(f.cookies, cookie.Name)
		} else {
			f.cookies[cookie.Name] = cookie
		}
	}
	return w
}

func (f *bbConsoleFixture) session() identity.Session {
	f.t.Helper()
	ck := f.cookies[consoleCookie]
	if ck == nil {
		f.t.Fatal("console session cookie absent")
	}
	s, err := f.ir.LookupSession(f.ctx, ck.Value)
	if err != nil {
		f.t.Fatal("console session lookup failed")
	}
	return s
}

func (f *bbConsoleFixture) signInAndReauth(code string) {
	f.t.Helper()
	path := "/console/connect?code=" + url.QueryEscape(code)
	w := f.request(http.MethodGet, path, nil)
	connectSecurityHeaders(f.t, w)
	if w.Code != 303 || w.Header().Get("Location") != "/console/login" {
		f.t.Fatal("anonymous connect did not lead to sign in")
	}
	token := f.mustToken(identity.KindUser, f.human.Principal.ID, "org:"+f.org.ID.String())
	w = f.request(http.MethodPost, "/console/login", url.Values{"token": {token}})
	if w.Code != 303 || w.Header().Get("Location") != path {
		f.t.Fatal("first factor lost connect return")
	}
	s := f.session()
	if s.AAL != identity.AAL1 {
		f.t.Fatal("new session did not start at AAL1")
	}
	w = f.request(http.MethodGet, path, nil)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "Verify identity") {
		f.t.Fatal("AAL1 bypassed mandatory connect reauth")
	}
	// Recovery authentication uses the existing response sink and real DB,
	// without revealing identity-owned values from the API fixture.
	shown := httptest.NewRecorder()
	(&consoleRoutes{ir: f.ir}).showRecoveryCodes(shown, httptest.NewRequest(http.MethodPost, "/console/2fa/recovery-codes", nil).WithContext(f.ctx), s, "")
	codes := recoveryCodesOn(shown.Body.String())
	if shown.Code != http.StatusOK || len(codes) != 10 {
		f.t.Fatal("prepare disposable recovery factor")
	}
	w = f.request(http.MethodPost, "/console/login/2fa", url.Values{"csrf": {s.CSRF}, "recovery": {codes[0]}})
	if w.Code != 303 || w.Header().Get("Location") != path || f.session().AAL != identity.AAL2 {
		f.t.Fatal("real reauth did not raise and return the session")
	}
	bbConsoleRecoverySession(f.t, f.bbDeviceFixture, f.session())
	bbNoCanary(f.t, token, w.Body.String(), headers(w), f.logbuf.String())
}

func bbConsoleRecoverySession(t *testing.T, f *bbDeviceFixture, s identity.Session) {
	t.Helper()
	// Method describes the primary sign-in; the second factor is journaled.
	if s.AAL != identity.AAL2 || s.Method != "token" || s.Principal.Kind != identity.KindUser || s.Principal.ID != f.human.Principal.ID || s.Principal.OrgID != f.org.ID {
		t.Fatal("recovery did not preserve the real user's token session at AAL2")
	}
	var raised int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_records WHERE org_id=$1 AND actor_id=$2 AND action=$3 AND intent_reason='method=recovery aal=2' AND result_status='ok'`, f.org.ID.String(), f.human.Principal.ID.String(), string(audit.ActionSessionAALRaised)).Scan(&raised); err != nil || raised != 1 {
		t.Fatal("recovery did not journal exactly one successful AAL2 raise")
	}
}

var connectHiddenInput = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

func connectForm(t *testing.T, page *httptest.ResponseRecorder) url.Values {
	t.Helper()
	// Use the organization choice so membership removal exercises its live
	// role guard. Never mix fields from separate choice forms.
	return connectFormForScope(t, page, "org:")
}

func connectFormForScope(t *testing.T, page *httptest.ResponseRecorder, scopePrefix string) url.Values {
	t.Helper()
	for _, block := range strings.Split(page.Body.String(), "<form ") {
		form := url.Values{}
		for _, match := range connectHiddenInput.FindAllStringSubmatch(block, -1) {
			form.Set(match[1], html.UnescapeString(match[2]))
		}
		if page.Code == 200 && (len(form) == 6 || len(form) == 7 && form.Get("supersedes_connection_id") != "") && strings.HasPrefix(form.Get("scope"), scopePrefix) {
			form.Set("decision", "approve")
			return form
		}
	}
	t.Fatal("connect page did not expose a complete form for the requested scope")
	return nil
}

func TestBBConsoleConnectSessionAndLifecycle(t *testing.T) {
	f := newBBConsoleFixture(t)
	device, code := f.start()
	f.signInAndReauth(code)
	path := "/console/connect?code=" + url.QueryEscape(code)
	page := f.request(http.MethodGet, path, nil)
	connectSecurityHeaders(t, page)
	form := connectForm(t, page)
	if form.Get("csrf") != f.session().CSRF || !strings.Contains(page.Body.String(), f.session().Principal.ID.String()) {
		t.Fatal("looked-up Session did not reach the page")
	}
	for _, key := range []string{"request_id", "org_id", "scope", "confirmation_hash", "code"} {
		original := form.Get(key)
		form.Set(key, "tampered")
		if w := f.request(http.MethodPost, "/console/connect", form); w.Code < 400 {
			t.Fatal("real service accepted a tampered snapshot field")
		}
		form.Set(key, original)
	}
	approved := f.request(http.MethodPost, "/console/connect", form)
	connectSecurityHeaders(t, approved)
	if approved.Code != 200 || !strings.Contains(approved.Body.String(), "Connection approved") {
		t.Fatal("AAL2 console did not approve")
	}
	if w := f.request(http.MethodPost, "/console/connect", form); w.Code < 400 {
		t.Fatal("console repeated a decision")
	}
	poll := f.poll(device, "approved")
	var result struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(poll.Body.Bytes(), &result) != nil || result.Token == "" {
		t.Fatal("approved console path did not issue once")
	}
	p, err := f.ir.Authenticate(f.ctx, identity.NewToken(result.Token))
	if err != nil || p.IntegrationProfile != identity.ProfileBBPlugin || p.Scope != form.Get("scope") {
		t.Fatal("poll credential differs from console snapshot")
	}
	f.poll(device, "expired_token")
	for _, value := range []string{device, result.Token} {
		c := canary.Of(value)
		if c.In(page.Body.String() + approved.Body.String() + headers(page) + headers(approved) + f.logbuf.String()) {
			t.Fatal("credential leaked through console surfaces")
		}
	}
	// A denied request and an expired request never issue through poll.
	device, code = f.start()
	form = connectForm(t, f.request(http.MethodGet, "/console/connect?code="+url.QueryEscape(code), nil))
	form.Set("decision", "deny")
	if w := f.request(http.MethodPost, "/console/connect", form); w.Code != 200 || !strings.Contains(w.Body.String(), "Connection denied") {
		t.Fatal("AAL2 denial failed")
	}
	f.poll(device, "access_denied")
	device, code, expiredID := bbConsoleExpired(t, f.bbDeviceFixture)
	form.Set("code", code)
	form.Set("request_id", expiredID.String())
	if w := f.request(http.MethodPost, "/console/connect", form); w.Code < 400 {
		t.Fatal("expired console request approved")
	}
	f.poll(device, "expired_token")
	// Live membership removal after display invalidates the choice.
	_, code = f.start()
	form = connectForm(t, f.request(http.MethodGet, "/console/connect?code="+url.QueryEscape(code), nil))
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM memberships WHERE org_id=$1 AND user_id=$2`, f.org.ID, f.human.Principal.ID); err != nil {
		t.Fatal("remove disposable membership")
	}
	if w := f.request(http.MethodPost, "/console/connect", form); w.Code < 400 {
		t.Fatal("stale role approved a console request")
	}
}
