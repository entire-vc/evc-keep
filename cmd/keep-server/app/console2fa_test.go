package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/api"
	"github.com/entire-vc/evc-keep/internal/builtin"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/hotp"
)

// Only tests play the authenticator; production code verifies only.
func totpCode(t *testing.T, otpauthURI string, step int64) string {
	t.Helper()
	u, err := url.Parse(otpauthURI)
	if err != nil || len(u.Query().Get("secret")) < 16 {
		t.Fatal("otpauth URI does not parse or carries no seed")
	}
	code, err := hotp.GenerateCode(u.Query().Get("secret"), uint64(step)) // #nosec G115 -- a positive Unix step
	if err != nil {
		t.Fatal("test authenticator: code generation failed")
	}
	return code
}

func totpStep(at time.Time) int64 { return at.Unix() / 30 }

type twoFAWorld struct {
	t     *testing.T
	ctx   context.Context
	pool  *pgxpool.Pool
	org   uuid.UUID
	admin uuid.UUID
	token string
	st    console2FAStore
	logs  *bytes.Buffer
}

func newTwoFAWorld(t *testing.T) *twoFAWorld {
	t.Helper()
	pool := testPool(t)
	org, token := bootstrapAcme(t, pool)
	w := &twoFAWorld{t: t, ctx: context.Background(), pool: pool, org: org, token: token, logs: &bytes.Buffer{}}
	must(t, pool.QueryRow(w.ctx, `SELECT id FROM users WHERE org_id=$1`, org).Scan(&w.admin))
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	local, err := builtin.NewLocal(pool, "console-2fa-test-root", raw, obs.New(w.logs), nopAudit)
	must(t, err)
	w.st = console2FAStore{ir: identity.NewRepo(pool), vault: local.TOTPVault()}
	return w
}

// addUser adds a user of the organization with role at org scope.
func (w *twoFAWorld) addUser(role identity.Role) uuid.UUID {
	w.t.Helper()
	id := uuid.New()
	_, err := w.pool.Exec(w.ctx, `INSERT INTO users(id,org_id,email) VALUES($1,$2,$3)`, id, w.org, id.String()+"@acme.test")
	must(w.t, err)
	_, err = w.pool.Exec(w.ctx, `INSERT INTO memberships(id,org_id,user_id,scope,role) VALUES($1,$2,$3,$4,$5)`,
		uuid.New(), w.org, id, "org:"+w.org.String(), string(role))
	must(w.t, err)
	return id
}

// enrollVault confirms a TOTP for user straight in the vault and returns its URI.
func (w *twoFAWorld) enrollVault(user uuid.UUID) string {
	w.t.Helper()
	uri, err := w.st.vault.Begin(w.ctx, w.org, user, user.String(), "Keep test")
	must(w.t, err)
	now := time.Now()
	ok, err := w.st.vault.Confirm(w.ctx, w.org, user, totpCode(w.t, uri, totpStep(now)), now)
	if err != nil || !ok {
		w.t.Fatalf("confirm: ok=%v err=%v", ok, err)
	}
	return uri
}

func (w *twoFAWorld) run(fn func(context.Context, console2FAStore, []string, *bytes.Buffer, *bytes.Buffer) int, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := fn(w.ctx, w.st, args, &out, &errb)
	return code, out.String(), errb.String()
}

func runRequire(ctx context.Context, st console2FAStore, args []string, out, errb *bytes.Buffer) int {
	return console2FA(ctx, st, args, out, errb)
}

func runReset(ctx context.Context, st console2FAStore, args []string, out, errb *bytes.Buffer) int {
	return console2FAReset(ctx, st, args, out, errb)
}

func (w *twoFAWorld) require() bool {
	w.t.Helper()
	on, err := w.st.ir.Require2FA(w.ctx, w.org)
	must(w.t, err)
	return on
}

func (w *twoFAWorld) journalCount(action string) int {
	w.t.Helper()
	var n int
	must(w.t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM audit_records WHERE org_id=$1 AND action=$2`, w.org.String(), action).Scan(&n))
	return n
}

func TestConsole2FARequireOnRefusedWithoutConfirmedApprover(t *testing.T) {
	w := newTwoFAWorld(t)
	org := w.org.String()

	// A viewer with a confirmed TOTP does not count: a viewer cannot approve.
	viewer := w.addUser(identity.RoleViewer)
	w.enrollVault(viewer)
	// An approver who began but never confirmed does not count either.
	_, err := w.st.vault.Begin(w.ctx, w.org, w.admin, w.admin.String(), "Keep test")
	must(t, err)

	code, out, errOut := w.run(runRequire, "--org", org, "--require", "on")
	if code != 1 || out != "" || !strings.Contains(errOut, "error_class=not_ready") {
		t.Fatalf("require on without a confirmed approver: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if w.require() || w.journalCount("org.console_require_2fa.changed") != 0 {
		t.Fatal("a refused require on changed the setting or journaled a change")
	}

	// Positive control: the same command passes once an approver has a factor.
	w.enrollVault(w.admin)
	code, out, errOut = w.run(runRequire, "--org", org, "--require", "on")
	if code != 0 || out != fmt.Sprintf("org_id=%s console_require_2fa=on\n", org) || errOut != "" {
		t.Fatalf("require on with a confirmed approver: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if !w.require() || w.journalCount("org.console_require_2fa.changed") != 1 {
		t.Fatal("require on was not stored or not journaled")
	}
	var actor, via string
	must(t, w.pool.QueryRow(w.ctx, `SELECT actor_id, actor_via FROM audit_records WHERE org_id=$1 AND action='org.console_require_2fa.changed'`, org).Scan(&actor, &via))
	if actor != console2FAActor || via != "cli" {
		t.Fatalf("setting change journaled as %s via %s", actor, via)
	}

	// Off needs no approver.
	code, _, errOut = w.run(runRequire, "--org", org, "--require", "off")
	if code != 0 || w.require() {
		t.Fatalf("require off: exit %d, stderr %q", code, errOut)
	}
}

func TestConsole2FAArgumentsAndUnknownOrg(t *testing.T) {
	w := newTwoFAWorld(t)
	for _, args := range [][]string{
		{"--org", w.org.String()},
		{"--org", w.org.String(), "--require", "yes"},
		{"--org", "not-a-uuid", "--require", "off"},
		{"--org", uuid.Nil.String(), "--require", "off"},
		{"--org", w.org.String(), "--require", "off", "extra"},
	} {
		if code, _, errOut := w.run(runRequire, args...); code != 2 || !strings.Contains(errOut, "usage: keep-server console-2fa ") {
			t.Errorf("args %q: exit %d, stderr %q", args, code, errOut)
		}
	}
	for _, args := range [][]string{
		{"--org", w.org.String()},
		{"--user", w.admin.String()},
		{"--org", w.org.String(), "--user", "x"},
	} {
		if code, _, errOut := w.run(runReset, args...); code != 2 || !strings.Contains(errOut, "usage: keep-server console-2fa-reset ") {
			t.Errorf("reset args %q: exit %d, stderr %q", args, code, errOut)
		}
	}
	if code, _, errOut := w.run(runRequire, "--org", uuid.New().String(), "--require", "off"); code != 1 || !strings.Contains(errOut, "error_class=not_found") {
		t.Fatalf("unknown org: exit %d, stderr %q", code, errOut)
	}
	if code, _, errOut := w.run(runReset, "--org", w.org.String(), "--user", uuid.New().String()); code != 1 || !strings.Contains(errOut, "error_class=not_found") {
		t.Fatalf("unknown user: exit %d, stderr %q", code, errOut)
	}
}

func TestConsole2FAResetErasesFactorAndCodesAndOpensWindow(t *testing.T) {
	w := newTwoFAWorld(t)
	uri, codes := w.console().enroll()
	seed, _ := url.Parse(uri)
	if open, err := w.st.ir.EnrollWindowOpen(w.ctx, w.org, w.admin); err != nil || open {
		t.Fatalf("fixture: window open=%v err=%v before the reset", open, err)
	}

	code, out, errOut := w.run(runReset, "--org", w.org.String(), "--user", w.admin.String())
	want := fmt.Sprintf("org_id=%s user_id=%s totp=erased recovery_codes_revoked=10 enroll_window_minutes=60\n", w.org, w.admin)
	if code != 0 || out != want || errOut != "" {
		t.Fatalf("reset: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if enrolled, err := w.st.vault.Enrolled(w.ctx, w.org, w.admin); err != nil || enrolled {
		t.Fatalf("after reset: enrolled=%v err=%v", enrolled, err)
	}
	if ok, err := w.st.vault.Verify(w.ctx, w.org, w.admin, totpCode(t, uri, totpStep(time.Now())+1), time.Now()); ok || !errors.Is(err, builtin.ErrTOTPNotEnrolled) {
		t.Fatalf("after reset the old seed still verifies: ok=%v err=%v", ok, err)
	}
	if ok, err := w.st.ir.UseRecoveryCode(w.ctx, w.org, w.admin, codes[0]); ok || err != nil {
		t.Fatalf("after reset an old recovery code still works: ok=%v err=%v", ok, err)
	}
	if open, err := w.st.ir.EnrollWindowOpen(w.ctx, w.org, w.admin); err != nil || !open {
		t.Fatalf("after reset: window open=%v err=%v", open, err)
	}
	var expires time.Time
	must(t, w.pool.QueryRow(w.ctx, `SELECT expires_at FROM console_enroll_windows WHERE org_id=$1 AND user_id=$2`, w.org, w.admin).Scan(&expires))
	if d := time.Until(expires); d < 59*time.Minute || d > time.Hour {
		t.Fatalf("enrollment window ends in %v, want one hour", d)
	}
	var reason, actor, via string
	must(t, w.pool.QueryRow(w.ctx, `SELECT intent_reason, actor_id, actor_via FROM audit_records WHERE org_id=$1 AND action='identity.totp_reset'`, w.org.String()).Scan(&reason, &actor, &via))
	if actor != console2FAResetActor || via != "cli" || !strings.Contains(reason, "user_id="+w.admin.String()) || !strings.Contains(reason, "recovery_codes_revoked=10") {
		t.Fatalf("reset journaled as %s via %s: %q", actor, via, reason)
	}

	// Nothing the command or the journal says carries the seed or a code.
	var journal string
	must(t, w.pool.QueryRow(w.ctx, `SELECT coalesce(string_agg(row_to_json(a)::text, E'\n'), '') FROM audit_records a WHERE org_id=$1`, w.org.String()).Scan(&journal))
	secretParam := seed.Query().Get("secret")
	if len(secretParam) < 16 {
		t.Fatal("positive control: the URI carries no seed; the test proves nothing")
	}
	for name, text := range map[string]string{"stdout": out, "stderr": errOut, "journal": journal, "server log": w.logs.String()} {
		if strings.Contains(strings.ToUpper(text), secretParam) {
			t.Errorf("%s carries the seed", name)
		}
		for _, c := range codes {
			if strings.Contains(strings.ToLower(text), c) || strings.Contains(strings.ToLower(text), strings.ReplaceAll(c, "-", "")) {
				t.Errorf("%s carries a recovery code", name)
				break
			}
		}
	}

	// A second reset of a user without a factor is not an error.
	if code, out, errOut := w.run(runReset, "--org", w.org.String(), "--user", w.admin.String()); code != 0 || !strings.Contains(out, "recovery_codes_revoked=0") {
		t.Fatalf("second reset: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// The adapter turns every vault refusal into the console's 403 and leaves
// every other failure an outage.
func TestConsoleTOTPAdapterMapsRefusals(t *testing.T) {
	for _, e := range []error{builtin.ErrTOTPLocked, builtin.ErrTOTPNotEnrolled, builtin.ErrTOTPNoPending, builtin.ErrTOTPInvalid, fmt.Errorf("wrapped: %w", builtin.ErrTOTPLocked)} {
		if !errors.Is(totpErr(e), api.ErrSecondFactorRefused) {
			t.Errorf("%v is not a refusal", e)
		}
	}
	outage := errors.New("database gone")
	if got := totpErr(outage); errors.Is(got, api.ErrSecondFactorRefused) || got != outage {
		t.Fatal("an outage became a refusal")
	}
	if totpErr(nil) != nil {
		t.Fatal("nil became an error")
	}
}

// console is a browser against the server's router wired the way runServe
// wires it: the real identity repository and the real vault behind the
// adapter.
type console struct {
	w      *twoFAWorld
	router http.Handler
	cookie string
	csrf   string
}

const consoleTestOrigin = "https://keep.example.test"

var consoleCSRF = regexp.MustCompile(`name="csrf" value="([a-z2-7]+)"`)
var consoleURI = regexp.MustCompile(`otpauth://totp/[^"<\s]+`)
var consoleRecoveryCode = regexp.MustCompile(`<li><code>([a-z2-7-]+)</code></li>`)

func (w *twoFAWorld) console() *console {
	logger := obs.New(w.logs)
	return &console{w: w, router: api.NewRouter(logger, w.pool, api.Deps{
		Identity:    w.st.ir,
		PublicURL:   consoleTestOrigin,
		ConsoleTOTP: consoleTOTP{w.st.vault},
	})}
}

func (c *console) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	c.w.t.Helper()
	var r *http.Request
	if form != nil {
		if _, ok := form["csrf"]; !ok && c.csrf != "" {
			form.Set("csrf", c.csrf)
		}
		r = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", consoleTestOrigin)
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Host = "keep.example.test"
	if c.cookie != "" {
		r.AddCookie(&http.Cookie{Name: "keep_console", Value: c.cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	rec := httptest.NewRecorder()
	c.router.ServeHTTP(rec, r)
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "keep_console" {
			c.cookie = ck.Value
		}
	}
	if m := consoleCSRF.FindStringSubmatch(rec.Body.String()); m != nil {
		c.csrf = m[1]
	}
	return rec
}

func (c *console) expect(rec *httptest.ResponseRecorder, status int, location string) {
	c.w.t.Helper()
	if rec.Code != status || rec.Header().Get("Location") != location {
		c.w.t.Fatalf("status %d location %q, want %d %q", rec.Code, rec.Header().Get("Location"), status, location)
	}
}

func (c *console) enroll() (string, []string) {
	c.w.t.Helper()
	c.expect(c.do(http.MethodPost, "/console/login", url.Values{"token": {c.w.token}}), http.StatusSeeOther, "/console/approvals")
	c.do(http.MethodGet, "/console/2fa", nil)
	begin := c.do(http.MethodPost, "/console/2fa/begin", url.Values{})
	uri := html.UnescapeString(consoleURI.FindString(begin.Body.String()))
	if begin.Code != http.StatusOK || uri == "" {
		c.w.t.Fatalf("begin: status %d, URI found %v", begin.Code, uri != "")
	}
	confirm := c.do(http.MethodPost, "/console/2fa/confirm", url.Values{"code": {totpCode(c.w.t, uri, totpStep(time.Now())-1)}})
	var codes []string
	for _, match := range consoleRecoveryCode.FindAllStringSubmatch(confirm.Body.String(), -1) {
		codes = append(codes, match[1])
	}
	if confirm.Code != http.StatusOK || len(codes) != identity.RecoveryCodeCount {
		c.w.t.Fatalf("confirm: status %d, code count %d", confirm.Code, len(codes))
	}
	return uri, codes
}

// The server's wiring end to end: enrollment through the console against
// the real vault, then a sign-in that needs the second factor, with codes
// computed by an independent authenticator from the otpauth URI.
func TestConsoleSecondFactorThroughServerWiring(t *testing.T) {
	w := newTwoFAWorld(t)
	c := w.console()

	uri, _ := c.enroll()
	step := totpStep(time.Now())
	if enrolled, err := w.st.vault.Enrolled(w.ctx, w.org, w.admin); err != nil || !enrolled {
		t.Fatalf("the console enrolled nothing in the vault: %v %v", enrolled, err)
	}
	c.do(http.MethodPost, "/console/logout", url.Values{})

	c.cookie = ""
	c.expect(c.do(http.MethodPost, "/console/login", url.Values{"token": {w.token}}), http.StatusSeeOther, "/console/login/2fa")
	c.expect(c.do(http.MethodGet, "/console/approvals", nil), http.StatusSeeOther, "/console/login/2fa")
	c.do(http.MethodGet, "/console/login/2fa", nil)
	aal1 := c.cookie
	// A wrong code is a refusal (403), not an outage, and keeps the session.
	c.expect(c.do(http.MethodPost, "/console/login/2fa", url.Values{"code": {"000000"}}), http.StatusForbidden, "")
	if c.cookie != aal1 {
		t.Fatal("a refused code changed the session")
	}
	c.expect(c.do(http.MethodPost, "/console/login/2fa", url.Values{"code": {totpCode(t, uri, step+1)}}), http.StatusSeeOther, "/console/approvals")
	if c.cookie == aal1 || c.cookie == "" {
		t.Fatal("raising the session issued no new handle")
	}
	// Past the gate: no approval service is wired here, so the list answers
	// 503 instead of sending the session back to the second step.
	if rec := c.do(http.MethodGet, "/console/approvals", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("AAL2 approvals: status %d location %q", rec.Code, rec.Header().Get("Location"))
	}
}
