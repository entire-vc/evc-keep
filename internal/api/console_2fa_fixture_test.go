package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/google/uuid"
)

// fakeTOTP stands in for the zone's vault, which this package may not import
// (zone-internals boundary). It keeps the vault's contract: one code is
// accepted once per user (a replayed code is refused), a locked factor
// refuses everything, Confirm needs a pending enrollment. The end-to-end
// test over the real vault lives in cmd/keep-server.
type fakeTOTP struct {
	mu      sync.Mutex
	uri     string
	code    string
	pending map[uuid.UUID]bool
	active  map[uuid.UUID]bool
	used    map[uuid.UUID]map[string]bool
	locked  map[uuid.UUID]bool
	begun   int
	err     error
}

func newFakeTOTP() *fakeTOTP {
	return &fakeTOTP{uri: "otpauth://totp/Keep:boss?secret=JBSWY3DPEHPK3PXP&issuer=Keep", code: "123456",
		pending: map[uuid.UUID]bool{}, active: map[uuid.UUID]bool{}, used: map[uuid.UUID]map[string]bool{}, locked: map[uuid.UUID]bool{}}
}

func (f *fakeTOTP) Begin(_ context.Context, _, user uuid.UUID, _, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	f.begun++
	f.pending[user] = true
	return f.uri, nil
}

func (f *fakeTOTP) accept(user uuid.UUID, code string) bool {
	if code != f.code || f.used[user][code] {
		return false
	}
	if f.used[user] == nil {
		f.used[user] = map[string]bool{}
	}
	f.used[user][code] = true
	return true
}

func (f *fakeTOTP) Confirm(_ context.Context, _, user uuid.UUID, code string, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	if !f.pending[user] || f.locked[user] {
		return false, ErrSecondFactorRefused
	}
	if !f.accept(user, code) {
		return false, nil
	}
	delete(f.pending, user)
	f.active[user] = true
	return true, nil
}

func (f *fakeTOTP) Verify(_ context.Context, _, user uuid.UUID, code string, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	if !f.active[user] || f.locked[user] {
		return false, ErrSecondFactorRefused
	}
	return f.accept(user, code), nil
}

func (f *fakeTOTP) Enrolled(_ context.Context, _, user uuid.UUID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	return f.active[user], nil
}

// nextCode moves the fake authenticator to the next step.
func (f *fakeTOTP) nextCode(code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.code = code
}

func (f *fakeTOTP) enroll(user uuid.UUID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active[user] = true
}

type twoFAFixture struct {
	*consoleFixture
	totp *fakeTOTP
}

const consoleOrigin = "https://keep.example.test"

func newTwoFAFixture(t *testing.T) *twoFAFixture {
	t.Helper()
	c := newConsoleFixture(t)
	f := &twoFAFixture{consoleFixture: c, totp: newFakeTOTP()}
	c.logbuf.Reset()
	c.router = NewRouter(obs.New(c.logbuf), c.pool, Deps{Approvals: c.svc, PublicURL: consoleOrigin, ConsoleTOTP: f.totp})
	return f
}

// signIn posts the token and returns the AAL1 session, the redirect target
// and the CSRF token of the enrollment status page (reachable at AAL1).
func (f *twoFAFixture) signIn(token string) (*consoleSession, string) {
	f.t.Helper()
	rec := f.req(http.MethodPost, "/console/login", nil, url.Values{"token": {token}}, map[string]string{"Origin": consoleOrigin})
	if rec.Code != http.StatusSeeOther {
		f.t.Fatalf("login: status %d", rec.Code)
	}
	s := f.cookieOf(rec)
	if s == nil {
		f.t.Fatal("login set no console cookie")
	}
	f.refreshCSRF(s)
	return s, rec.Header().Get("Location")
}

func (f *twoFAFixture) cookieOf(rec *httptest.ResponseRecorder) *consoleSession {
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == consoleCookie && ck.Value != "" {
			return &consoleSession{cookie: &http.Cookie{Name: ck.Name, Value: ck.Value}} //nolint:gosec // G124: a request cookie in a test
		}
	}
	return nil
}

func (f *twoFAFixture) refreshCSRF(s *consoleSession) {
	f.t.Helper()
	page := f.req(http.MethodGet, "/console/2fa", s, nil, nil)
	if m := csrfField.FindStringSubmatch(page.Body.String()); m != nil {
		s.csrf = m[1]
	}
}

func (f *twoFAFixture) post(path string, s *consoleSession, form url.Values) *httptest.ResponseRecorder {
	f.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if _, ok := form["csrf"]; !ok && s != nil {
		form.Set("csrf", s.csrf)
	}
	return f.req(http.MethodPost, path, s, form, map[string]string{"Origin": consoleOrigin})
}

// raise passes the second step with form and returns the AAL2 session.
func (f *twoFAFixture) raise(s *consoleSession, form url.Values) *consoleSession {
	f.t.Helper()
	rec := f.post("/console/login/2fa", s, form)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/console/approvals" {
		f.t.Fatalf("second step: status %d location %q", rec.Code, rec.Header().Get("Location"))
	}
	n := f.cookieOf(rec)
	if n == nil {
		f.t.Fatal("second step set no new cookie")
	}
	f.refreshCSRF(n)
	return n
}

// enroll runs begin and confirm and returns the recovery codes shown.
func (f *twoFAFixture) enroll(s *consoleSession) []string {
	f.t.Helper()
	if rec := f.post("/console/2fa/begin", s, nil); rec.Code != http.StatusOK {
		f.t.Fatalf("begin: status %d", rec.Code)
	}
	rec := f.post("/console/2fa/confirm", s, url.Values{"code": {f.totp.code}})
	if rec.Code != http.StatusOK {
		f.t.Fatalf("confirm: status %d", rec.Code)
	}
	return recoveryCodesOn(rec.Body.String())
}

var recoveryCodeItem = regexp.MustCompile(`<li><code>([a-z2-7]{4}(?:-[a-z2-7]{4}){3})</code></li>`)

func recoveryCodesOn(body string) []string {
	var out []string
	for _, m := range recoveryCodeItem.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

// containsCode finds a recovery code in s as displayed, without its dashes,
// and in either case.
func containsCode(s, code string) bool {
	low := strings.ToLower(s)
	bare := strings.ReplaceAll(code, "-", "")
	return strings.Contains(low, code) || strings.Contains(low, bare)
}

func (f *twoFAFixture) journalDump() string {
	f.t.Helper()
	var out string
	if err := f.pool.QueryRow(f.ctx, `SELECT coalesce(string_agg(row_to_json(a)::text, E'\n' ORDER BY org_seq), '') FROM audit_records a WHERE org_id=$1`, f.org.ID.String()).Scan(&out); err != nil {
		f.t.Fatalf("read journal: %v", err)
	}
	return out
}

func (f *twoFAFixture) setRequire(on bool) {
	f.t.Helper()
	if err := f.ir.SetRequire2FA(f.ctx, f.org.ID, on, "test"); err != nil {
		f.t.Fatalf("set require: %v", err)
	}
}

func everything(rec *httptest.ResponseRecorder) string {
	all := rec.Body.String()
	for k, v := range rec.Header() {
		all += "\n" + k + ": " + strings.Join(v, ",")
	}
	return all
}
