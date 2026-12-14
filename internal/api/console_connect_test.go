package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

// UI double explicitly permitted by the console task: it records the shared
// service contract at the HTML boundary. It is not evidence for role checking,
// snapshot binding, issuance or session lookup; those use the real DB/service
// in TestBBConsoleConnectSessionAndLifecycle and the shared browser scenario.
type connectUIDouble struct {
	view                   identity.DeviceConnectView
	describeErr, decideErr error
	described, decided     int
	session                identity.Session
	decision               identity.DeviceConnectDecision
}

func (d *connectUIDouble) DescribeConnect(_ context.Context, s identity.Session, code string) (identity.DeviceConnectView, error) {
	d.described++
	d.session = s
	if code != "BCDF-GHJK" {
		return identity.DeviceConnectView{}, identity.ErrDeviceUnavailable
	}
	return d.view, d.describeErr
}

func (d *connectUIDouble) DecideConnect(_ context.Context, s identity.Session, choice identity.DeviceConnectDecision) error {
	d.decided++
	d.session, d.decision = s, choice
	return d.decideErr
}

type connectUIFixture struct {
	c    *consoleConnectRoutes
	d    *connectUIDouble
	s    identity.Session
	form url.Values
}

func newConnectUIFixture() *connectUIFixture {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	s := identity.Session{Principal: identity.Principal{ID: uuid.New(), OrgID: uuid.New(), Kind: identity.KindUser}, AAL: identity.AAL2, CSRF: "synthetic-csrf", Method: identity.MethodTOTP}
	d := &connectUIDouble{view: identity.DeviceConnectView{RequestID: uuid.New(), Client: "bb-plugin", Profile: "bb-plugin", Label: "<b>Untrusted installation</b>", State: "pending", ExpiresAt: now.Add(time.Minute), Choices: []identity.DeviceConnectChoice{{OrgID: s.Principal.OrgID, Scope: "user:" + s.Principal.ID.String(), ConfirmationHash: strings.Repeat("a", 64)}}}}
	c := &consoleConnectRoutes{consoleRoutes: newConsoleRoutes(nil, nil, nil, "https://keep.example.test"), service: d}
	c.now = func() time.Time { return now }
	return &connectUIFixture{c: c, d: d, s: s, form: url.Values{"csrf": {s.CSRF}, "code": {"BCDF-GHJK"}, "request_id": {d.view.RequestID.String()}, "org_id": {s.Principal.OrgID.String()}, "scope": {d.view.Choices[0].Scope}, "confirmation_hash": {d.view.Choices[0].ConfirmationHash}, "decision": {"approve"}}}
}

func (f *connectUIFixture) request(method string) *http.Request {
	path := "https://keep.example.test/console/connect"
	if method == http.MethodGet {
		return httptest.NewRequest(method, path+"?code=BCDF-GHJK", nil)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(f.form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://keep.example.test")
	return r
}

func (f *connectUIFixture) run(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.c.handle(w, r, consoleVisit{Session: f.s})
	return w
}

func connectSecurityHeaders(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || w.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("connect response lost a cache, framing or referrer guard")
	}
}

func assertConnectRefused(t *testing.T, f *connectUIFixture, w *httptest.ResponseRecorder) {
	t.Helper()
	connectSecurityHeaders(t, w)
	if w.Code < 400 || f.d.decided != 0 {
		t.Fatal("refused connect input reached a decision or successful response")
	}
}

func TestBBDeviceConnectAllowed(t *testing.T) {
	for _, decision := range []string{"approve", "deny"} {
		t.Run(decision, func(t *testing.T) {
			f := newConnectUIFixture()
			page := f.run(f.request(http.MethodGet))
			connectSecurityHeaders(t, page)
			if page.Code != 200 || f.d.described != 1 || f.d.session != f.s || !strings.Contains(page.Body.String(), "&lt;b&gt;Untrusted installation&lt;/b&gt;") || !strings.Contains(page.Body.String(), f.s.Principal.ID.String()) {
				t.Fatal("AAL2 describe did not use the human Session and safe snapshot")
			}
			f.form.Set("decision", decision)
			w := f.run(f.request(http.MethodPost))
			connectSecurityHeaders(t, w)
			want := identity.DeviceConnectDecision{RequestID: f.d.view.RequestID, UserCode: "BCDF-GHJK", Decision: decision, OrgID: f.s.Principal.OrgID, Scope: f.d.view.Choices[0].Scope, ConfirmationHash: f.d.view.Choices[0].ConfirmationHash}
			state := "approved"
			if decision == "deny" {
				state = "denied"
			}
			if w.Code != 200 || f.d.described != 2 || f.d.decided != 1 || f.d.session != f.s || f.d.decision != want || !strings.Contains(w.Body.String(), "Connection "+state) {
				t.Fatal("AAL2 decision did not pass the exact shared contract")
			}
		})
	}
}

func TestBBDeviceConnectHuman(t *testing.T) {
	for _, kind := range []identity.Kind{identity.KindAgent, identity.KindService, "runner", ""} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			f := newConnectUIFixture()
			f.s.Principal.Kind = kind
			assertConnectRefused(t, f, f.run(f.request(method)))
			if f.d.described != 0 {
				t.Fatal("nonhuman session reached describe")
			}
		}
	}
	for _, missing := range []string{"user", "org"} {
		f := newConnectUIFixture()
		if missing == "user" {
			f.s.Principal.ID = uuid.Nil
		} else {
			f.s.Principal.OrgID = uuid.Nil
		}
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
}

func TestBBDeviceConnectAAL2(t *testing.T) {
	for _, aal := range []int{0, identity.AAL1, identity.AAL2 + 1} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			f := newConnectUIFixture() // No TOTP/config repo: the strict guard must run first.
			f.s.AAL = aal
			w := f.run(f.request(method))
			assertConnectRefused(t, f, w)
			if f.d.described != 0 {
				t.Fatal("non-AAL2 session reached describe")
			}
			if aal == identity.AAL1 && method == http.MethodGet {
				if !strings.Contains(w.Body.String(), "Verify identity") || len(w.Result().Cookies()) != 1 || returnPath(w.Result().Cookies()[0].Value) != "/console/connect?code=BCDF-GHJK" {
					t.Fatal("AAL1 lost mandatory reauth or connect return")
				}
			}
		}
	}
}

func TestBBDeviceConnectOrigin(t *testing.T) {
	for _, origin := range []string{"", "null", "https://other.example.test", "http://keep.example.test", "ftp://keep.example.test", "https://user@keep.example.test", "https://keep.example.test/path", "https://keep.example.test?x=y", "https://keep.example.test#x"} {
		f := newConnectUIFixture()
		r := f.request(http.MethodPost)
		r.Header.Set("Origin", origin)
		assertConnectRefused(t, f, f.run(r))
	}
	f := newConnectUIFixture()
	r := f.request(http.MethodPost)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	assertConnectRefused(t, f, f.run(r))
	for _, header := range []string{"Origin", "Sec-Fetch-Site"} {
		f := newConnectUIFixture()
		r := f.request(http.MethodPost)
		r.Header.Add(header, "same-origin")
		r.Header.Add(header, "same-origin")
		assertConnectRefused(t, f, f.run(r))
	}
	for _, origin := range []string{"", "null", "https://keep.example.test"} {
		f := newConnectUIFixture()
		r := f.request(http.MethodPost)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if w := f.run(r); w.Code != 200 || f.d.decided != 1 {
			t.Fatal("same-origin positive control refused")
		}
	}
}

func TestBBDeviceConnectCSRF(t *testing.T) {
	for _, value := range []string{"", "wrong-csrf"} {
		f := newConnectUIFixture()
		f.form.Set("csrf", value)
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
}

func TestBBDeviceConnectForm(t *testing.T) {
	for _, field := range []string{"principal", "principal_id", "profile", "sponsor", "sponsor_id", "device_code", "token", "credential", "unknown"} {
		f := newConnectUIFixture()
		f.form.Set(field, "synthetic-extra")
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
	for _, field := range []string{"decision", "code"} {
		f := newConnectUIFixture()
		f.form.Set(field, "")
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
	f := newConnectUIFixture()
	f.form.Set("scope", strings.Repeat("x", 20000))
	assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	for field := range newConnectUIFixture().form {
		f := newConnectUIFixture()
		f.form.Add(field, f.form.Get(field))
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
	for _, query := range []string{"?principal=synthetic", "?code=BCDF-GHJK"} {
		f := newConnectUIFixture()
		r := f.request(http.MethodPost)
		r.URL.RawQuery = strings.TrimPrefix(query, "?")
		assertConnectRefused(t, f, f.run(r))
	}
	for _, key := range []string{"request_id", "org_id"} {
		f := newConnectUIFixture()
		f.form.Set(key, "not-a-uuid")
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
	for _, query := range []string{"", "code=", "code=A&code=B", "code=BCDF-GHJK&profile=bb-plugin"} {
		f := newConnectUIFixture()
		r := f.request(http.MethodGet)
		r.URL.RawQuery = query
		assertConnectRefused(t, f, f.run(r))
	}
}

func TestBBDeviceConnectSnapshot(t *testing.T) {
	for _, field := range []string{"code", "request_id", "org_id", "scope", "confirmation_hash", "decision"} {
		t.Run(field, func(t *testing.T) {
			f := newConnectUIFixture()
			value := "tampered"
			if field == "request_id" || field == "org_id" {
				value = uuid.NewString()
			}
			f.form.Set(field, value)
			assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
		})
	}
	f := newConnectUIFixture()
	f.d.view.Choices[0].ConfirmationHash = "malformed"
	f.form.Set("confirmation_hash", "malformed")
	assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	for _, state := range []string{"approved", "denied", "consumed", "expired", "unknown"} {
		f := newConnectUIFixture()
		f.d.view.State = state
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
	for _, mutate := range []func(*identity.DeviceConnectView){func(v *identity.DeviceConnectView) { v.ExpiresAt = time.Time{} }, func(v *identity.DeviceConnectView) { v.Profile = "other" }, func(v *identity.DeviceConnectView) { v.Client = "other" }, func(v *identity.DeviceConnectView) { v.RequestID = uuid.Nil }, func(v *identity.DeviceConnectView) { v.Choices = nil }} {
		f := newConnectUIFixture()
		mutate(&f.d.view)
		assertConnectRefused(t, f, f.run(f.request(http.MethodPost)))
	}
}

func TestBBDeviceConnectNoSession(t *testing.T) {
	h := NewRouter(obs.New(io.Discard), nil, Deps{})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://keep.example.test/console/connect?code=BCDF-GHJK", nil))
	connectSecurityHeaders(t, w)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/console/login" || len(w.Result().Cookies()) != 1 || returnPath(w.Result().Cookies()[0].Value) != "/console/connect?code=BCDF-GHJK" {
		t.Fatal("registered connect route did not preserve sign-in destination")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://keep.example.test/console/connect", nil))
	connectSecurityHeaders(t, w)
	if w.Code != http.StatusForbidden {
		t.Fatal("anonymous connect POST did not fail closed")
	}
}

func TestBBDeviceConnectErrors(t *testing.T) {
	secret := canary.New()
	for _, err := range []error{identity.ErrDeviceDenied, identity.ErrDeviceDecided, identity.ErrDeviceUnavailable, errors.New(secret.Value(0))} {
		for _, stage := range []string{"describe", "decide"} {
			f := newConnectUIFixture()
			if stage == "describe" {
				f.d.describeErr = err
			} else {
				f.d.decideErr = err
			}
			w := f.run(f.request(http.MethodPost))
			connectSecurityHeaders(t, w)
			if w.Code < 400 || secret.In(w.Body.String()) || !strings.Contains(w.Body.String(), "Connection unavailable") {
				t.Fatal("service error was not closed")
			}
		}
	}
	f := newConnectUIFixture()
	f.c.service = nil
	w := f.run(f.request(http.MethodPost))
	if w.Code != http.StatusServiceUnavailable || f.d.described != 0 || f.d.decided != 0 {
		t.Fatal("nil service did not fail closed")
	}
}
