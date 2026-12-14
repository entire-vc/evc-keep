package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/identity/oidc"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

const membersPage = "/console/org/members"
const authPage = "/console/org/auth"

func TestConsoleOrgAuthRejectsSecretFields(t *testing.T) {
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	s, _ := f.signIn(f.adminTok)
	s = f.raise(s, url.Values{"code": {f.totp.code}})
	can := canary.New()
	for _, field := range []string{"client_secret", "issuer"} {
		form := url.Values{"issuer": {"https://accounts.example.test"}, "client_id": {"public-client"},
			"subject_scheme": {"oidc"}, "enabled": {"true"}, "token_login": {"true"}}
		value := can.Value(1)
		if field == "issuer" {
			value = "https://accounts.example.test?secret=" + value
		}
		form.Set(field, value)
		refusal := f.post(authPage+"/oidc", s, form)
		if refusal.Code != http.StatusBadRequest {
			t.Errorf("invalid OIDC request: got %d, want 400", refusal.Code)
		}
		if !can.In(value) || can.In(everything(refusal)) {
			t.Fatal("invalid OIDC input was echoed or the canary detector is blind")
		}
	}
	page := f.req(http.MethodGet, authPage, s, nil, nil)
	if page.Code != http.StatusOK || can.In(everything(page)+f.logbuf.String()+f.journalDump()) {
		t.Fatal("auth page unavailable or rejected input escaped")
	}
}

func TestConsoleOrgMembersAndAuthAccess(t *testing.T) {
	f := newTwoFAFixture(t)
	viewer := f.mustUser("viewer")
	viewerToken := f.mustToken(identity.KindUser, viewer.ID, "org:"+f.org.ID.String())
	viewerSession, _ := f.signIn(viewerToken)
	f.totp.enroll(viewer.ID)
	viewerSession = f.raise(viewerSession, url.Values{"code": {f.totp.code}})
	adminSession, _ := f.signIn(f.adminTok)
	for _, path := range []string{membersPage, authPage} {
		hdr := map[string]string{"Accept": "application/json"}
		for _, session := range []*consoleSession{nil, viewerSession, adminSession} {
			r := f.req(http.MethodGet, path, session, nil, hdr)
			if r.Code != http.StatusForbidden || r.Header().Get("Content-Security-Policy") != consoleCSP {
				t.Errorf("GET %s without AAL2 org admin: got %d", path, r.Code)
			}
		}
	}
	f.totp.enroll(f.admin.ID)
	adminSession = f.raise(adminSession, url.Values{"code": {f.totp.code}})
	for _, path := range []string{membersPage, authPage + "/2fa"} {
		form := url.Values{"csrf": {"invalid"}}
		r := f.req(http.MethodPost, path, adminSession, form, map[string]string{"Origin": consoleOrigin})
		if r.Code != http.StatusForbidden {
			t.Errorf("POST %s without CSRF: got %d", path, r.Code)
		}
	}
}

func TestConsoleOrgMembersInvariants(t *testing.T) {
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	s, _ := f.signIn(f.adminTok)
	s = f.raise(s, url.Values{"code": {f.totp.code}})
	demotion := url.Values{"user_id": {f.admin.ID.String()}, "role": {"member"}, "status": {"active"}, "external_ref": {""}}
	if r := f.post(membersPage, s, demotion); r.Code != http.StatusConflict {
		t.Fatalf("demote last admin: got %d, want 409", r.Code)
	}
	second := f.mustAdmin("second")
	if r := f.post(authPage+"/2fa", s, url.Values{"required": {"true"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("require 2FA: got %d", r.Code)
	}
	demotion.Set("role", "admin")
	demotion.Set("status", "blocked")
	if r := f.post(membersPage, s, demotion); r.Code != http.StatusConflict {
		t.Fatalf("block last TOTP admin: got %d, want 409", r.Code)
	}
	f.totp.enroll(second.ID)
	target := f.mustUser("member-to-edit")
	token := f.mustToken(identity.KindUser, target.ID, "org:"+f.org.ID.String())
	ref := "oidc:https://accounts.example.test#subject-42"
	form := url.Values{"user_id": {target.ID.String()}, "role": {"viewer"}, "status": {"blocked"}, "external_ref": {ref}}
	if r := f.post(membersPage, s, form); r.Code != http.StatusSeeOther {
		t.Fatalf("save membership: got %d", r.Code)
	}
	if _, err := f.ir.Authenticate(f.ctx, identity.NewToken(token)); err == nil {
		t.Fatal("blocked user's token still authenticates")
	}
	page := f.req(http.MethodGet, membersPage+"?q=member-to-edit", s, nil, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), ref) {
		t.Fatal("saved reference missing from the members page")
	}
	journal := f.journalDump()
	if !strings.Contains(journal, "org.membership.changed") || !strings.Contains(journal, target.ID.String()) || strings.Contains(journal, ref) {
		t.Fatal("journal must describe the membership change without its subject reference")
	}
	form.Set("status", "active")
	if r := f.post(membersPage, s, form); r.Code != http.StatusSeeOther {
		t.Fatalf("activate user: got %d", r.Code)
	}
}

func TestConsoleOrgAuthIssuerAndSettings(t *testing.T) {
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	s, _ := f.signIn(f.adminTok)
	s = f.raise(s, url.Values{"code": {f.totp.code}})
	form := url.Values{"client_id": {"public-client"}, "subject_scheme": {"oidc"}, "enabled": {"false"}, "token_login": {"true"}}
	for _, issuer := range []string{"http://accounts.example.test", "https://192.0.2.10"} {
		form.Set("issuer", issuer)
		if r := f.post(authPage+"/oidc", s, form); r.Code != http.StatusBadRequest {
			t.Errorf("non-public or insecure issuer: got %d, want 400", r.Code)
		}
	}
	form.Set("issuer", "https://accounts.example.test")
	if r := f.post(authPage+"/oidc", s, form); r.Code != http.StatusSeeOther {
		t.Fatalf("save OIDC settings: got %d", r.Code)
	}
	cfg, err := f.ir.ConsoleOIDC(f.ctx, f.org.ID)
	if err != nil || cfg.Issuer != form.Get("issuer") || cfg.SubjectScheme != identity.SubjectSchemeOIDC {
		t.Fatal("OIDC settings were not persisted")
	}
	page := f.req(http.MethodGet, authPage, s, nil, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), consoleOrigin+"/console/login/oidc/callback?org="+f.org.ID.String()) {
		t.Fatal("auth page must show the exact configured redirect URI")
	}
}

func TestConsoleOrgMembersAuditRollback(t *testing.T) {
	f := newRouteFixtureOn(t, scratchPool(t))
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{PublicURL: consoleOrigin})
	admin := f.mustAdmin("admin")
	target := f.mustUser("target")
	token := f.mustToken(identity.KindUser, admin.ID, "org:"+f.org.ID.String())
	handle, _, err := f.ir.OpenSession(f.ctx, identity.NewToken(token))
	if err != nil {
		t.Fatal("open admin session:", err)
	}
	handle, s, err := f.ir.RaiseSession(f.ctx, handle, identity.MethodTOTP)
	if err != nil {
		t.Fatal("raise admin session:", err)
	}
	if _, err := f.pool.Exec(f.ctx, `ALTER TABLE audit_records ADD CHECK (action <> 'org.membership.changed')`); err != nil {
		t.Fatal("install audit write failure:", err)
	}

	ref := "mesh:https://accounts.example.test:da2e57b8-2b4a-4f48-a6d1-1bca520194d0"
	body, err := json.Marshal(identity.OrgMemberSettings{UserID: target.ID, Role: identity.RoleViewer, Status: "blocked", ExternalRef: &ref})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, consoleOrigin+membersPage, strings.NewReader(string(body)))
	req.Header.Set("Origin", consoleOrigin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", s.CSRF)
	req.AddCookie(&http.Cookie{
		Name: consoleCookie, Value: handle, Path: "/console",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed audit append: got %d, want 503", rec.Code)
	}
	members, err := f.ir.ConsoleOrgMembers(f.ctx, f.org.ID, target.ID.String(), 2, 0)
	if err != nil || len(members) != 1 || members[0].Role != "" || members[0].Status != "active" || members[0].ExternalRef != "" {
		t.Fatal("membership changes must roll back when the audit append fails")
	}
}

func TestConsoleOrgAuthStagedIssuerValidation(t *testing.T) {
	rp := oidc.New(oidc.Options{})
	if err := rp.CheckIssuer(context.Background(), "https://accounts.example.test/oidc", false); err != nil {
		t.Fatal("valid staged issuer rejected")
	}
	for _, issuer := range []string{"http://accounts.example.test", "https://example.localhost", "https://192.0.2.10", "https://accounts.example.test?query", "https://accounts.example.test/#fragment"} {
		if err := rp.CheckIssuer(context.Background(), issuer, false); err == nil {
			t.Errorf("invalid staged issuer accepted: %s", issuer)
		}
	}
}
