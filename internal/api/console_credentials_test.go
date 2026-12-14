package api

import (
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

const agentsPage = "/console/agents"
const runnersPage = "/console/runners"

func consoleCredentialRoutes() []struct{ method, path string } {
	agent := agentsPage + "/" + uuid.NewString()
	return []struct{ method, path string }{
		{http.MethodGet, agentsPage},
		{http.MethodPost, agentsPage},
		{http.MethodGet, agent},
		{http.MethodPost, agent + "/grants"},
		{http.MethodPost, agent + "/tokens"},
		{http.MethodPost, agent + "/tokens/" + uuid.NewString() + "/revoke"},
		{http.MethodGet, runnersPage},
		{http.MethodPost, runnersPage},
	}
}

func TestConsoleAgentsAndRunnersRequireSession(t *testing.T) {
	router := NewRouter(obs.New(io.Discard), nil, Deps{PublicURL: consoleOrigin})
	for _, endpoint := range consoleCredentialRoutes() {
		r := policyRequest(router, endpoint.method, endpoint.path, "", consoleOrigin, nil)
		if r.Code != http.StatusForbidden || r.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: got %d, want 403 and no-store", endpoint.method, endpoint.path, r.Code)
		}
	}
}

func TestConsoleAgentsRejectApprove(t *testing.T) {
	// Test the real request parser and permission gate independently of
	// PostgreSQL. Allowed requests reach the repository readiness check.
	c := newConsoleRoutes(nil, nil, nil, consoleOrigin)
	path := agentsPage + "/" + uuid.NewString() + "/grants"
	for permission, want := range map[string]int{"approve": http.StatusBadRequest, "rotate": http.StatusServiceUnavailable} {
		req := httptest.NewRequest(http.MethodPost, consoleOrigin+path,
			strings.NewReader(`{"permission":"`+permission+`","enabled":true}`))
		req.SetPathValue("agent_id", uuid.NewString())
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", "test-csrf")
		rec := httptest.NewRecorder()
		c.changeAgentGrant(rec, req, consoleVisit{Session: identity.Session{CSRF: "test-csrf"}})
		if rec.Code != want {
			t.Fatalf("grant %s: got %d, want %d", permission, rec.Code, want)
		}
	}
}

func TestConsoleAgentsAndRunnersRequireAAL2Admin(t *testing.T) {
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	admin, _ := f.signIn(f.adminTok)
	viewer := f.mustUser("viewer")
	f.totp.enroll(viewer.ID)
	viewerAAL1, _ := f.signIn(f.mustToken(identity.KindUser, viewer.ID, "org:"+f.org.ID.String()))
	viewerAAL2 := f.raise(viewerAAL1, url.Values{"code": {f.totp.code}})
	for _, endpoint := range consoleCredentialRoutes() {
		for _, session := range []*consoleSession{admin, viewerAAL2} {
			r := policyRequest(f.router, endpoint.method, endpoint.path, "", consoleOrigin, session)
			if r.Code != http.StatusForbidden {
				t.Errorf("%s %s: got %d, want 403", endpoint.method, endpoint.path, r.Code)
			}
		}
	}
}

func credentialAdmin(t *testing.T) (*twoFAFixture, *consoleSession) {
	t.Helper()
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	admin, _ := f.signIn(f.adminTok)
	return f, f.raise(admin, url.Values{"code": {f.totp.code}})
}

func TestConsoleAgentsRejectApproveAndRevealBearerOnce(t *testing.T) {
	f, admin := credentialAdmin(t)
	create := policyRequest(f.router, http.MethodPost, agentsPage, `{"name":"worker"}`, consoleOrigin, admin)
	var agent struct {
		ID uuid.UUID `json:"id"`
	}
	if create.Code != http.StatusCreated || json.Unmarshal(create.Body.Bytes(), &agent) != nil || agent.ID == uuid.Nil {
		t.Fatalf("create agent: got %d or missing agent ID", create.Code)
	}
	detail := agentsPage + "/" + agent.ID.String()
	list := policyRequest(f.router, http.MethodGet, agentsPage+"?q="+agent.ID.String(), "", "", admin)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), agent.ID.String()) {
		t.Fatal("agent list did not return the created agent")
	}
	for _, permission := range []string{"approve", "rotate", "create_ref", "adopt_carrier"} {
		r := policyRequest(f.router, http.MethodPost, detail+"/grants", `{"permission":"`+permission+`","enabled":true}`, consoleOrigin, admin)
		want := http.StatusNoContent
		if permission == "approve" {
			want = http.StatusBadRequest
		}
		if r.Code != want {
			t.Fatalf("grant %s: got %d, want %d", permission, r.Code, want)
		}
	}
	grants, err := f.ir.AgentExplicitGrants(f.ctx, f.org.ID, agent.ID)
	if err != nil || grants[identity.PermApprove] || !grants[identity.PermRotate] ||
		!grants[identity.PermCreateRef] || !grants[identity.PermAdoptCarrier] {
		t.Fatal("stored grants do not match allowed permissions")
	}
	html := f.req(http.MethodGet, detail, admin, nil, nil)
	if html.Code != http.StatusOK || strings.Contains(html.Body.String(), `name="permission" value="approve"`) ||
		!strings.Contains(html.Body.String(), `name="permission" value="adopt_carrier"`) {
		t.Fatal("agent grant controls differ from the allowlist")
	}

	issue := policyRequest(f.router, http.MethodPost, detail+"/tokens", `{"ttl_hours":24}`, consoleOrigin, admin)
	issued := readConsoleIssuedToken(t, issue)
	bad := policyRequest(f.router, http.MethodPost, detail+"/tokens", `{"ttl_hours":0,"token":"`+issued.Token+`"}`, consoleOrigin, admin)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid issue request: got %d, want 400", bad.Code)
	}
	wrongAgent := policyRequest(f.router, http.MethodPost, agentsPage+"/"+uuid.NewString()+"/tokens/"+issued.ID.String()+"/revoke", `{}`, consoleOrigin, admin)
	if wrongAgent.Code != http.StatusNotFound {
		t.Fatalf("revoking a different agent's token: got %d, want 404", wrongAgent.Code)
	}
	if _, err := f.ir.Authenticate(f.ctx, identity.NewToken(issued.Token)); err != nil {
		t.Fatal("issuing a bearer did not produce a usable credential")
	}
	revoke := policyRequest(f.router, http.MethodPost, detail+"/tokens/"+issued.ID.String()+"/revoke", `{}`, consoleOrigin, admin)
	if revoke.Code != http.StatusNoContent {
		t.Fatalf("revoke: got %d, want 204", revoke.Code)
	}
	if _, err := f.ir.Authenticate(f.ctx, identity.NewToken(issued.Token)); !errors.Is(err, identity.ErrTokenRevoked) {
		t.Fatal("revoked bearer still usable or never existed")
	}
	next := policyRequest(f.router, http.MethodGet, detail, "", "", admin)
	if next.Code != http.StatusOK || !strings.Contains(next.Body.String(), issued.ID.String()) {
		t.Fatal("agent details did not return token metadata")
	}
	checkConsoleTokenLeak(t, f, audit.ActionTokenIssue, issued.Token, everything(bad)+everything(wrongAgent)+everything(revoke)+everything(next))

	browserIssue := f.post(detail+"/tokens", admin, url.Values{"ttl_hours": {"24"}})
	browserToken := readConsoleHTMLToken(t, browserIssue)
	checkConsoleTokenLeak(t, f, audit.ActionTokenIssue, browserToken, everything(f.req(http.MethodGet, detail, admin, nil, nil)))

	removed := f.post(detail+"/grants", admin, url.Values{"permission": {"rotate"}, "enabled": {"false"}})
	grants, err = f.ir.AgentExplicitGrants(f.ctx, f.org.ID, agent.ID)
	if removed.Code != http.StatusSeeOther || err != nil || grants[identity.PermRotate] {
		t.Fatal("the form did not remove the grant")
	}
}

func TestConsoleRunnersRevealEnrollTokenOnce(t *testing.T) {
	f, admin := credentialAdmin(t)
	data := `{"host":"runner.example.test","uid_shared":false,"environment":"production","platform":"linux","policy_sha256":"` + validPolicySHA256() + `","server":"https://runner.example.test","policy_path":"/etc/keep/policy.json"}`
	issue := policyRequest(f.router, http.MethodPost, runnersPage, data, consoleOrigin, admin)
	issued := readConsoleIssuedToken(t, issue)
	const command = "keep-runner enroll -host 'runner.example.test' -policy '/etc/keep/policy.json' -server 'https://runner.example.test' < ./keep-enroll.token"
	if issued.Command != command {
		t.Fatal("enrollment did not return the expected command")
	}
	var attrs string
	if err := f.pool.QueryRow(f.ctx, "SELECT host_attrs::text FROM enroll_tokens WHERE org_id=$1 AND id=$2", f.org.ID, issued.ID).Scan(&attrs); err != nil ||
		!strings.Contains(attrs, `"uid_shared": false`) || !strings.Contains(attrs, `"environment": "production"`) || !strings.Contains(attrs, `"platform": "linux"`) {
		t.Fatal("runner attributes were not bound to the token")
	}
	bad := policyRequest(f.router, http.MethodPost, runnersPage, `{"host":"`+issued.Token+`"}`, consoleOrigin, admin)
	next := f.req(http.MethodGet, runnersPage, admin, nil, nil)
	if bad.Code != http.StatusBadRequest || next.Code != http.StatusOK {
		t.Fatalf("runner wizard error/GET: got %d/%d, want 400/200", bad.Code, next.Code)
	}
	checkConsoleTokenLeak(t, f, audit.ActionRunnerEnrollTokenIssue, issued.Token, everything(bad)+everything(next))

	tokens := enrolltoken.NewRepo(f.pool)
	token := enrolltoken.NewToken(issued.Token)
	binding := enrolltoken.RedeemParams{Host: "runner.example.test", PolicySHA256: validPolicySHA256()}
	redeemed, err := tokens.Redeem(f.ctx, token, binding)
	if err != nil || redeemed.HostAttrs == nil || redeemed.HostAttrs.UIDShared == nil || *redeemed.HostAttrs.UIDShared {
		t.Fatal("the issued enrollment token did not bind the dedicated runner")
	}
	if _, err := tokens.Redeem(f.ctx, token, binding); !errors.Is(err, enrolltoken.ErrTokenRejected) {
		t.Fatal("repeat redemption did not fail")
	}

	browserIssue := f.post(runnersPage, admin, url.Values{
		"host": {"laptop.example.test"}, "uid_shared": {"true"}, "environment": {"development"}, "platform": {"darwin"},
		"policy_sha256": {validPolicySHA256()}, "server": {"https://runner.example.test"}, "policy_path": {"./policy.json"},
	})
	browserToken := readConsoleHTMLToken(t, browserIssue)
	if !strings.Contains(browserIssue.Body.String(), "keep-runner enroll") ||
		!strings.Contains(browserIssue.Body.String(), "&lt; ./keep-enroll.token") {
		t.Fatal("the browser result did not render the stdin enrollment command")
	}
	checkConsoleTokenLeak(t, f, audit.ActionRunnerEnrollTokenIssue, browserToken, everything(f.req(http.MethodGet, runnersPage, admin, nil, nil)))
}

type consoleIssuedToken struct {
	ID      uuid.UUID `json:"token_id"`
	Token   string    `json:"token"`
	Command string    `json:"command"`
}

var consoleCredentialText = regexp.MustCompile(`<textarea id="issued-credential"[^>]*>([^<]+)</textarea>`)

func readConsoleHTMLToken(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	match := consoleCredentialText.FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("Content-Security-Policy") != consoleCSP || len(match) != 2 || len(match[1]) < 40 ||
		strings.Count(everything(rec), match[1]) != 1 || rec.Header().Get("Location") != "" {
		t.Fatalf("HTML issuance: got %d without a protected single token display", rec.Code)
	}
	return html.UnescapeString(match[1])
}

func TestConsoleRunnersCredentialPageEscapesOneTimeValue(t *testing.T) {
	c := newConsoleRoutes(nil, nil, nil, consoleOrigin)
	value := canary.New().Value(1) + "</textarea><span>probe</span>"
	issued := (enrolltoken.IssueResult{Token: enrolltoken.NewToken(value)}).Response()
	rec := httptest.NewRecorder()
	consoleHeaders(rec)
	req := httptest.NewRequest(http.MethodPost, consoleOrigin+runnersPage, nil)
	c.credentialResponse(rec, req, consoleCredentialView{Title: "Enrollment token", CSRF: "test", Back: runnersPage},
		issued, issued.WireJSON)
	if strings.Contains(rec.Body.String(), "<span>probe</span>") ||
		readConsoleHTMLToken(t, rec) != value {
		t.Fatal("HTML issuance did not confine escaped token text to its field")
	}
}

func readConsoleIssuedToken(t *testing.T, rec *httptest.ResponseRecorder) consoleIssuedToken {
	t.Helper()
	r := rec.Result()
	var issued consoleIssuedToken
	if r.StatusCode != http.StatusCreated || r.Header.Get("Cache-Control") != "no-store" ||
		json.NewDecoder(r.Body).Decode(&issued) != nil || issued.ID == uuid.Nil || len(issued.Token) < 40 {
		t.Fatalf("issue token: got %d without a one-time credential or no-store", r.StatusCode)
	}
	return issued
}

func checkConsoleTokenLeak(t *testing.T, f *twoFAFixture, action audit.Action, token, surface string) {
	t.Helper()
	can := canary.New()
	value := can.Value(1)
	if !can.In(value) {
		t.Fatal("leak detector positive control failed")
	}
	logs, journal := f.logbuf.String(), f.journalDump()
	if !strings.Contains(logs, string(action)) || !strings.Contains(journal, string(action)) {
		t.Fatal("the issuance action is missing from logs or the audit journal")
	}
	if strings.Contains(surface+logs+journal, token) {
		t.Fatal("issued credential escaped its one-time response")
	}
}
