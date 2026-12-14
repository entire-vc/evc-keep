package api

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
)

// An approval link (/console/approvals/<id>, as the API, the CLI and the chat
// notice print it) opened without a session leads to the sign-in page of the
// approval's organization, and after sign-in, second step included, back to
// the same card. The tests follow the redirects with a cookie jar, as a
// browser does, and know the return cookie only by its name.

const returnCookieName = "keep_console_return"

// consoleJar keeps cookies between requests the way a browser does for one
// origin: a cookie set is kept, a cookie expired is dropped.
type consoleJar map[string]string

func (j consoleJar) take(rec *httptest.ResponseRecorder) {
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(j, ck.Name)
			continue
		}
		j[ck.Name] = ck.Value
	}
}

// visit sends one same-origin request with the jar's cookies and keeps what
// the response sets. rawCookie, when not empty, is sent as is (a value no
// browser API would build).
func visit(t *testing.T, h http.Handler, jar consoleJar, method, path string, form url.Values, rawCookie string) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.Host = "keep.example.test"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", consoleOrigin)
	}
	for name, value := range jar {
		r.AddCookie(&http.Cookie{Name: name, Value: value}) //nolint:gosec // G124: a request cookie in a test
	}
	if rawCookie != "" {
		r.Header.Add("Cookie", rawCookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	jar.take(rec)
	return rec
}

func (f *twoFAFixture) enableOIDC() {
	f.t.Helper()
	cfg := identity.ConsoleOIDC{Issuer: "https://idp.example.test", ClientID: "console", SubjectScheme: identity.SubjectSchemeOIDC, Enabled: true, TokenLogin: true}
	if err := f.ir.SetConsoleOIDC(f.ctx, f.org.ID, cfg, "console-oidc"); err != nil {
		f.t.Fatal("configure OIDC")
	}
}

func (f *twoFAFixture) link() string { return "/console/approvals/" + f.approval.ID.String() }

// open follows the approval link without a session: 303 to the sign-in page
// of the approval's organization, with the return cookie set.
func (f *twoFAFixture) open(jar consoleJar) *httptest.ResponseRecorder {
	f.t.Helper()
	rec := visit(f.t, f.router, jar, http.MethodGet, f.link(), nil, "")
	f.expect(rec, http.StatusSeeOther, "/console/login?org="+f.org.ID.String())
	if jar[returnCookieName] != f.approval.ID.String() {
		f.t.Fatalf("the link set no return cookie naming the approval: %q", cookieShape(rec.Header().Values("Set-Cookie")))
	}
	return rec
}

// secondStep passes the second step with the current TOTP code.
func (f *twoFAFixture) secondStep(jar consoleJar) *httptest.ResponseRecorder {
	f.t.Helper()
	page := visit(f.t, f.router, jar, http.MethodGet, "/console/login/2fa", nil, "")
	m := csrfField.FindStringSubmatch(page.Body.String())
	if page.Code != http.StatusOK || m == nil {
		f.t.Fatalf("second step page: status %d", page.Code)
	}
	return visit(f.t, f.router, jar, http.MethodPost, "/console/login/2fa", url.Values{"csrf": {m[1]}, "code": {f.totp.code}}, "")
}

// cardOpens: the jar's session opens the card itself.
func (f *twoFAFixture) cardOpens(jar consoleJar) {
	f.t.Helper()
	card := visit(f.t, f.router, jar, http.MethodGet, f.link(), nil, "")
	if card.Code != http.StatusOK || !strings.Contains(card.Body.String(), f.approval.SecretName) {
		f.t.Fatalf("the card did not open after sign-in: status %d", card.Code)
	}
}

// AC1: the bare link leads to a sign-in page that already offers the
// identity provider of the approval's organization, and the return cookie is
// bounded. Before sign-in nothing of the request but the two ids leaves.
func TestConsoleApprovalLinkOpensSignInOfItsOrg(t *testing.T) {
	f := newTwoFAFixture(t)
	f.enableOIDC()
	jar := consoleJar{}
	rec := f.open(jar)
	ret := cookieNamed(rec, returnCookieName)
	if ret == nil || !ret.HttpOnly || !ret.Secure || ret.SameSite != http.SameSiteLaxMode || ret.Path != consolePath || ret.MaxAge != 600 {
		t.Fatalf("return cookie is not HttpOnly, Secure, Lax, /console, 10 minutes: %q", cookieShape(rec.Header().Values("Set-Cookie")))
	}
	page := visit(t, f.router, jar, http.MethodGet, rec.Header().Get("Location"), nil, "")
	body := page.Body.String()
	if page.Code != http.StatusOK || !strings.Contains(body, `href="/console/login/oidc?org=`+f.org.ID.String()+`"`) || strings.Contains(body, `name="org" maxlength`) {
		t.Fatalf("sign-in page of the approval's org has no identity provider link (status %d):\n%s", page.Code, body)
	}
	// The organization comes from the server's lookup, never from the
	// request: a link carrying another organization still names the
	// approval's own, and an unknown id carrying one stays bare.
	forged := visit(t, f.router, consoleJar{}, http.MethodGet, f.link()+"?org="+uuid.New().String(), nil, "")
	f.expect(forged, http.StatusSeeOther, "/console/login?org="+f.org.ID.String())
	unknown := visit(t, f.router, consoleJar{}, http.MethodGet, "/console/approvals/"+uuid.New().String()+"?org="+f.org.ID.String(), nil, "")
	f.expect(unknown, http.StatusSeeOther, "/console/login")
	if len(unknown.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("an unknown id with an organization in the query set a cookie: %q", cookieShape(unknown.Header().Values("Set-Cookie")))
	}
	a := f.approval
	private := []string{a.SecretName, a.BindingHash, a.RequestID, a.Target.Path, a.RunnerID.String(), a.SecretID.String(), a.Requester.ID, a.Requester.SponsorID}
	for _, rr := range []*httptest.ResponseRecorder{rec, page} {
		all := everything(rr)
		for _, v := range private {
			if strings.Contains(all, v) {
				t.Fatalf("approval metadata %q before sign-in", v)
			}
		}
	}
	// Positive control: the same fields are on the card once signed in, so the
	// scan above looks for strings a response would really carry.
	signed := consoleJar{}
	visit(t, f.router, signed, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
	card := everything(visit(t, f.router, signed, http.MethodGet, f.link(), nil, ""))
	for _, v := range private[:4] {
		if !strings.Contains(card, v) {
			t.Fatalf("positive control: the card does not show %q", v)
		}
	}
}

// AC2: every way through sign-in ends on the same card, and the return
// cookie is spent on the way.
func TestConsoleApprovalLinkReturnsAfterSignIn(t *testing.T) {
	t.Run("token", func(t *testing.T) {
		f := newTwoFAFixture(t)
		jar := consoleJar{}
		f.open(jar)
		rec := visit(t, f.router, jar, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
		f.expect(rec, http.StatusSeeOther, f.link())
		if ck := cookieNamed(rec, returnCookieName); ck == nil || ck.MaxAge != -1 || ck.Path != consolePath {
			t.Fatal("sign-in did not spend the return cookie")
		}
		f.cardOpens(jar)
	})
	t.Run("token and TOTP", func(t *testing.T) {
		f := newTwoFAFixture(t)
		f.totp.enroll(f.admin.ID)
		jar := consoleJar{}
		f.open(jar)
		rec := visit(t, f.router, jar, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
		f.expect(rec, http.StatusSeeOther, "/console/login/2fa")
		if jar[returnCookieName] != f.approval.ID.String() {
			t.Fatal("the first factor spent the return cookie before the second step")
		}
		rec = f.secondStep(jar)
		f.expect(rec, http.StatusSeeOther, f.link())
		if _, kept := jar[returnCookieName]; kept {
			t.Fatal("the second step did not spend the return cookie")
		}
		f.cardOpens(jar)
	})
	t.Run("signed in on one factor", func(t *testing.T) {
		f := newTwoFAFixture(t)
		f.totp.enroll(f.admin.ID)
		jar := consoleJar{}
		visit(t, f.router, jar, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
		rec := visit(t, f.router, jar, http.MethodGet, f.link(), nil, "")
		f.expect(rec, http.StatusSeeOther, "/console/login/2fa")
		if jar[returnCookieName] != f.approval.ID.String() {
			t.Fatalf("the second-step gate set no return cookie: %q", cookieShape(rec.Header().Values("Set-Cookie")))
		}
		f.expect(f.secondStep(jar), http.StatusSeeOther, f.link())
		f.cardOpens(jar)
	})
}

// AC2, the OIDC half: the callback ends on the card, or keeps the return
// cookie for the second step when that is required.
func TestConsoleApprovalLinkReturnsAfterOIDC(t *testing.T) {
	f := newOIDCConsoleFixture(t, identity.SubjectSchemeOIDC)
	approval := deployment.Approval{ID: uuid.New(), Status: "requested", RequestedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		BindingHash: strings.Repeat("cd", 32), SecretName: "db-password", Scope: tenancy.Org(f.org.ID)}
	svc := &fakeApprovals{items: map[uuid.UUID]deployment.Approval{approval.ID: approval}, orgs: map[uuid.UUID]uuid.UUID{approval.ID: f.org.ID}}
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{Identity: f.ir, PublicURL: consoleOrigin, ConsoleOIDC: f.rp, Approvals: svc})
	link := "/console/approvals/" + approval.ID.String()
	for _, require := range []bool{false, true} {
		if err := f.ir.SetRequire2FA(f.ctx, f.org.ID, require, "console-2fa"); err != nil {
			t.Fatal("set second factor requirement")
		}
		jar := consoleJar{}
		if rec := visit(t, f.router, jar, http.MethodGet, link, nil, ""); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/console/login?org="+f.org.ID.String() {
			t.Fatalf("link: status %d location %q", rec.Code, rec.Header().Get("Location"))
		}
		ck, callback := f.authorize()
		jar[ck.Name] = ck.Value
		rec := visit(t, f.router, jar, http.MethodGet, callback.RequestURI(), nil, "")
		want := link
		if require {
			want = "/console/login/2fa"
		}
		if got := bounceTarget(t, rec); got != want {
			t.Fatalf("require=%v: callback went to %q, want %q", require, got, want)
		}
		if _, kept := jar[returnCookieName]; kept != require {
			t.Fatalf("require=%v: return cookie kept=%v after the callback", require, kept)
		}
	}
}

// A foreign URL, a raw path, or a malformed approval ID lands on the list.
func TestConsoleReturnCookieOnlyNamesAnApproval(t *testing.T) {
	f := newTwoFAFixture(t)
	id := f.approval.ID.String()
	for _, raw := range []string{
		"https://evil.example", "//evil.example", `/\evil`, "/console/approvals/" + id, "not-a-uuid",
		"urn:uuid:" + id, "{" + id + "}", strings.ReplaceAll(id, "-", ""), strings.ToUpper(id), uuid.Nil.String(), id + "/decision",
	} {
		jar := consoleJar{}
		rec := visit(t, f.router, jar, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, returnCookieName+"="+raw)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/console/approvals" {
			t.Fatalf("return cookie %q: went to %q", raw, rec.Header().Get("Location"))
		}
	}
	// Positive control: the canonical id of an approval is followed.
	rec := visit(t, f.router, consoleJar{}, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, returnCookieName+"="+id)
	f.expect(rec, http.StatusSeeOther, f.link())
}

// AC3: an id that does not resolve to an approval the visitor may be sent
// to changes nothing: status, Location, Set-Cookie and body are those of a
// route this change does not touch.
func TestConsoleApprovalLinkUnknownIDAnswersAsBefore(t *testing.T) {
	f := newTwoFAFixture(t)
	foreign := uuid.New()
	f.svc.orgs[foreign] = uuid.New()
	// The body is compared too where it carries no request id (redirects of
	// a page view).
	same := func(name string, got, want *httptest.ResponseRecorder) {
		t.Helper()
		g, w := got.Result(), want.Result()
		body := g.StatusCode == http.StatusSeeOther && got.Body.Len() > 0 && got.Body.String() != want.Body.String()
		if g.StatusCode != w.StatusCode || g.Header.Get("Location") != w.Header.Get("Location") ||
			strings.Join(g.Header.Values("Set-Cookie"), "|") != strings.Join(w.Header.Values("Set-Cookie"), "|") || body {
			t.Fatalf("%s: %d %q %q, want %d %q %q", name, g.StatusCode, g.Header.Get("Location"), cookieShape(g.Header.Values("Set-Cookie")),
				w.StatusCode, w.Header.Get("Location"), cookieShape(w.Header.Values("Set-Cookie")))
		}
	}
	get := func(jar consoleJar, path string) *httptest.ResponseRecorder {
		return visit(t, f.router, jar, http.MethodGet, path, nil, "")
	}
	id := f.approval.ID.String()

	// No session.
	bare := get(consoleJar{}, "/console/approvals")
	if bare.Code != http.StatusSeeOther || bare.Header().Get("Location") != "/console/login" || len(bare.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("reference: the list without a session is not a bare redirect")
	}
	for name, path := range map[string]string{
		"unknown": "/console/approvals/" + uuid.NewString(), "malformed": "/console/approvals/not-a-uuid",
		"dashless": "/console/approvals/" + strings.ReplaceAll(id, "-", ""), "upper case": "/console/approvals/" + strings.ToUpper(id),
		"urn": "/console/approvals/urn:uuid:" + id,
	} {
		same(name, get(consoleJar{}, path), bare)
	}
	f.svc.orgErr = errors.New("lookup down")
	same("lookup failed", get(consoleJar{}, f.link()), bare)
	f.svc.orgErr = nil
	post := visit(t, f.router, consoleJar{}, http.MethodPost, f.link()+"/decision", url.Values{"decision": {"approve"}}, "")
	same("decision", post, bare)

	// A session of this organization at full assurance: another
	// organization's id is a plain 404, as an unknown one.
	full := consoleJar{}
	visit(t, f.router, full, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
	same("foreign id, signed in", get(full, "/console/approvals/"+foreign.String()), get(full, "/console/approvals/"+uuid.NewString()))
	// On one factor with the second one required: the gate's redirect sets no
	// return cookie for another organization's id or an unknown one.
	f.totp.enroll(f.admin.ID)
	one := consoleJar{}
	visit(t, f.router, one, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
	gate := get(one, "/console/approvals")
	if gate.Code != http.StatusSeeOther || gate.Header().Get("Location") != "/console/login/2fa" || len(gate.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("reference: the list on one factor is not a bare redirect to the second step")
	}
	same("foreign id, one factor", get(one, "/console/approvals/"+foreign.String()), gate)
	same("unknown id, one factor", get(one, "/console/approvals/"+uuid.NewString()), gate)
}

// returnPath without a database: only the canonical id of an approval
// becomes a path, and the path is always this origin's card.
func TestConsoleReturnPath(t *testing.T) {
	id := uuid.New().String()
	for _, raw := range []string{
		"", "https://evil.example", "//evil.example", `/\evil`, "/console/approvals/" + id, "not-a-uuid", "urn:uuid:" + id,
		"{" + id + "}", strings.ReplaceAll(id, "-", ""), strings.ToUpper(id), uuid.Nil.String(), id + "/decision", id + "?x=1",
	} {
		if got := returnPath(raw); got != "/console/approvals" {
			t.Fatalf("returnPath(%q) = %q, want the list", raw, got)
		}
	}
	if got := returnPath(id); got != "/console/approvals/"+id {
		t.Fatalf("positive control: returnPath(id) = %q", got)
	}
}

func TestConsoleMappingReturnPath(t *testing.T) {
	id := "bf3dcc18-9286-4f13-a98c-49a958a098ae"
	encoded := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	for _, invalid := range []string{
		"mapping." + id, "mapping." + id + ".%%%bad", "mapping." + id + ".",
		"mapping." + strings.ToUpper(id) + "." + encoded("runner"),
		"mapping." + id + "." + encoded("host\n"),
		"mapping." + id + "." + encoded(strings.Repeat("😀", 129)),
	} {
		if got := returnPath(invalid); got != consoleApprovalList {
			t.Errorf("invalid mapping return value led to %q", got)
		}
	}
	host := "Office & lab#4"
	want := "/console/connections/" + id + "/mappings?host_id=" + url.QueryEscape(host)
	if got := returnPath("mapping." + id + "." + encoded(host)); got != want {
		t.Errorf("valid mapping return value led to %q, want %q", got, want)
	}
}

type noRotations struct{}

func (noRotations) GetRotationApproval(context.Context, uuid.UUID, uuid.UUID) (deployment.Approval, error) {
	return deployment.Approval{}, deployment.ErrNotFound
}
func (noRotations) ListRotationApprovals(context.Context, uuid.UUID, int) ([]deployment.Approval, error) {
	return nil, nil
}
func (noRotations) DecideRotation(context.Context, deployment.DecideInput) (deployment.DecideResult, error) {
	return deployment.DecideResult{}, deployment.ErrNotFound
}

type noRetires struct{}

func (noRetires) GetRetireApproval(context.Context, uuid.UUID, uuid.UUID) (deployment.Approval, error) {
	return deployment.Approval{}, deployment.ErrNotFound
}
func (noRetires) ListRetireApprovals(context.Context, uuid.UUID, int) ([]deployment.Approval, error) {
	return nil, nil
}
func (noRetires) DecideRetire(context.Context, deployment.DecideInput) (deployment.DecideResult, error) {
	return deployment.DecideResult{}, deployment.ErrNotFound
}

// The production console reads approvals through the rotation and retire
// wrappers around the deployment repository; the pre-session lookup must
// survive both, or the link silently falls back to the plain sign-in page.
func TestConsoleApprovalOrgThroughWrappedService(t *testing.T) {
	id, org := uuid.New(), uuid.New()
	dep := &fakeApprovals{orgs: map[uuid.UUID]uuid.UUID{id: org}}
	svc := withRetireApprovals(withRotationApprovals(dep, noRotations{}), noRetires{})
	if _, wrapped := svc.(mergedApprovals); !wrapped {
		t.Fatal("the chain is not wrapped: the test proves nothing")
	}
	c := newConsoleRoutes(nil, svc, nil, consoleOrigin)
	if c.orgs == nil {
		t.Fatal("the wrapped service gives the console no approval lookup")
	}
	if got, err := c.orgs.ApprovalOrg(context.Background(), id); err != nil || got != org {
		t.Fatalf("lookup through the wrappers: %v %v", got, err)
	}
	if _, err := c.orgs.ApprovalOrg(context.Background(), uuid.New()); !errors.Is(err, deployment.ErrNotFound) {
		t.Fatalf("unknown id through the wrappers: %v", err)
	}
	// The card's route only, and only an organization the lookup names.
	page := func(method string) *http.Request {
		r := httptest.NewRequest(method, "/console/approvals/"+id.String(), nil)
		r.SetPathValue("id", id.String())
		return r
	}
	card := consoleRoute{method: http.MethodGet, pattern: "/console/approvals/{id}"}
	if got, gotOrg, ok := c.linkedApproval(page(http.MethodGet), card); !ok || got != id || gotOrg != org {
		t.Fatalf("positive control: the card's link did not resolve: %v %v %v", got, gotOrg, ok)
	}
	if _, _, ok := c.linkedApproval(page(http.MethodPost), consoleRoute{method: http.MethodPost, pattern: "/console/approvals/{id}/decision"}); ok {
		t.Fatal("the decision route was taken for a link")
	}
	dep.orgs[id] = uuid.Nil
	if _, _, ok := c.linkedApproval(page(http.MethodGet), card); ok {
		t.Fatal("a nil organization was taken for an answer")
	}
	// No approval service at all: no lookup and no panic.
	if _, _, ok := newConsoleRoutes(nil, nil, nil, consoleOrigin).linkedApproval(page(http.MethodGet), card); ok {
		t.Fatal("a console without approvals resolved a link")
	}
	// Rotations served alone: no deployment approvals, no lookup, the plain
	// sign-in page as before.
	if _, err := newConsoleRoutes(nil, withRotationApprovals(nil, noRotations{}), nil, consoleOrigin).orgs.ApprovalOrg(context.Background(), id); !errors.Is(err, deployment.ErrNotFound) {
		t.Fatalf("rotations alone resolved an id: %v", err)
	}
}

// Signing out spends a pending return cookie: the next person at the browser
// does not land on the previous one's card.
func TestConsoleLogoutSpendsTheReturnCookie(t *testing.T) {
	f := newTwoFAFixture(t)
	jar := consoleJar{}
	visit(t, f.router, jar, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
	jar[returnCookieName] = f.approval.ID.String()
	page := visit(t, f.router, jar, http.MethodGet, "/console/2fa", nil, "")
	m := csrfField.FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatal("no CSRF token on the two-factor page")
	}
	rec := visit(t, f.router, jar, http.MethodPost, "/console/logout", url.Values{"csrf": {m[1]}}, "")
	f.expect(rec, http.StatusSeeOther, "/console/login")
	if ck := cookieNamed(rec, returnCookieName); ck == nil || ck.MaxAge != -1 || ck.Path != consolePath {
		t.Fatalf("sign-out kept the return cookie: %q", cookieShape(rec.Header().Values("Set-Cookie")))
	}
}

// cookieShape renders Set-Cookie lines for a failure message with each value
// replaced by its length, so a session handle never reaches the test output.
func cookieShape(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		name, rest, _ := strings.Cut(l, "=")
		value, attrs, _ := strings.Cut(rest, ";")
		out[i] = name + "=<" + strconv.Itoa(len(value)) + " bytes>;" + attrs
	}
	return out
}

// A sign-in that started from no link sets nothing about a return; a visitor
// already at full assurance who reaches the second step (page or form) with a
// pending return cookie is sent on to that card, and the cookie is spent the
// same way as at the end of sign-in.
func TestConsoleReturnCookieAtFullAssurance(t *testing.T) {
	f := newTwoFAFixture(t)
	jar := consoleJar{}
	rec := visit(t, f.router, jar, http.MethodPost, "/console/login", url.Values{"token": {f.adminTok}}, "")
	f.expect(rec, http.StatusSeeOther, "/console/approvals")
	if ck := cookieNamed(rec, returnCookieName); ck != nil {
		t.Fatalf("a sign-in with no link touched the return cookie: %q", cookieShape(rec.Header().Values("Set-Cookie")))
	}
	f.totp.enroll(f.admin.ID)
	rec = f.secondStep(jar)
	f.expect(rec, http.StatusSeeOther, "/console/approvals")
	if ck := cookieNamed(rec, returnCookieName); ck != nil {
		t.Fatalf("a second step with no link touched the return cookie: %q", cookieShape(rec.Header().Values("Set-Cookie")))
	}
	page := visit(t, f.router, jar, http.MethodGet, "/console/2fa", nil, "")
	m := csrfField.FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatal("no CSRF token on the two-factor page")
	}
	for _, c := range []struct {
		name, method, value, want string
	}{
		{"page", http.MethodGet, f.approval.ID.String(), f.link()},
		{"form", http.MethodPost, f.approval.ID.String(), f.link()},
		{"page, not an approval id", http.MethodGet, "https://evil.example", "/console/approvals"},
		{"form, not an approval id", http.MethodPost, "//evil.example", "/console/approvals"},
	} {
		jar[returnCookieName] = c.value
		var form url.Values
		if c.method == http.MethodPost {
			form = url.Values{"csrf": {m[1]}, "code": {f.totp.code}}
		}
		rec := visit(t, f.router, jar, c.method, "/console/login/2fa", form, "")
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != c.want {
			t.Fatalf("%s: status %d location %q, want 303 %q", c.name, rec.Code, rec.Header().Get("Location"), c.want)
		}
		if ck := cookieNamed(rec, returnCookieName); ck == nil || ck.MaxAge != -1 || ck.Path != consolePath {
			t.Fatalf("%s: the return cookie was not spent: %q", c.name, cookieShape(rec.Header().Values("Set-Cookie")))
		}
	}
}
