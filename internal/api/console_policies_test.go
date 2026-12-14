package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
)

const policiesPage = "/console/policies"

func TestConsolePoliciesRequireSession(t *testing.T) {
	router := NewRouter(obs.New(io.Discard), nil, Deps{PublicURL: consoleOrigin})
	for _, endpoint := range []struct{ method, path string }{
		{http.MethodGet, policiesPage},
		{http.MethodPost, policiesPage},
		{http.MethodPost, policiesPage + "/preview"},
	} {
		req := httptest.NewRequest(endpoint.method, consoleOrigin+endpoint.path, nil)
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Security-Policy") != consoleCSP {
			t.Errorf("%s %s: got %d, want 403 with Console CSP", endpoint.method, endpoint.path, rec.Code)
		}
	}
}

func policyRequest(router http.Handler, method, path, body, origin string, s *consoleSession) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, consoleOrigin+path, strings.NewReader(body))
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
	}
	if s != nil {
		req.AddCookie(s.cookie)
		req.Header.Set("X-CSRF-Token", s.csrf)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestConsolePoliciesAccessAndLeak(t *testing.T) {
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	adminLogin, _ := f.signIn(f.adminTok)
	admin := f.raise(adminLogin, url.Values{"code": {f.totp.code}})
	adminAAL1, _ := f.signIn(f.adminTok)
	viewer := f.mustUser("viewer")
	viewerSession, _ := f.signIn(f.mustToken(identity.KindUser, viewer.ID, "org:"+f.org.ID.String()))
	f.totp.enroll(viewer.ID)
	viewerSession = f.raise(viewerSession, url.Values{"code": {f.totp.code}})
	draft := `{"expect_revision":0,"max_deploys_per_hour":12,"rules":[]}`
	for _, s := range []*consoleSession{adminAAL1, viewerSession} {
		for _, path := range []string{policiesPage, policiesPage + "/preview"} {
			if r := policyRequest(f.router, http.MethodPost, path, draft, consoleOrigin, s); r.Code != http.StatusForbidden {
				t.Fatalf("write without AAL2 admin privileges: got %d, want 403", r.Code)
			}
		}
		if r := policyRequest(f.router, http.MethodGet, policiesPage, "", "", s); r.Code != http.StatusForbidden {
			t.Fatalf("read without AAL2 admin privileges: got %d, want 403", r.Code)
		}
	}
	if r := f.req(http.MethodGet, policiesPage, adminAAL1, nil, nil); r.Code != http.StatusSeeOther ||
		r.Header().Get("Location") != "/console/login/2fa" {
		t.Fatal("admin should be prompted to step up in the browser")
	}
	if r := policyRequest(f.router, http.MethodPost, policiesPage, draft, "https://foreign.example.test", admin); r.Code != http.StatusForbidden {
		t.Fatalf("cross-origin write: got %d, want 403", r.Code)
	}
	noCSRF := *admin
	noCSRF.csrf = ""
	if r := policyRequest(f.router, http.MethodPost, policiesPage+"/preview", draft, consoleOrigin, &noCSRF); r.Code != http.StatusForbidden {
		t.Fatalf("preview without CSRF: got %d, want 403", r.Code)
	}

	can := canary.New()
	value := can.Value(1)
	if !can.In(value) {
		t.Fatal("canary detector is blind")
	}
	for _, probe := range []string{
		`{"expect_revision":0,"max_deploys_per_hour":12,"rules":[],"value":%q}`,
		`{"expect_revision":0,"max_deploys_per_hour":12,"rules":[{"secret_id":%q,"kind":"file","path_prefix":"/srv/app"}]}`,
	} {
		r := policyRequest(f.router, http.MethodPost, policiesPage+"/preview", fmt.Sprintf(probe, value), consoleOrigin, admin)
		if r.Code != http.StatusBadRequest || can.In(everything(r)) {
			t.Fatalf("invalid policy data should be rejected without reflection, got %d", r.Code)
		}
	}
	form := url.Values{
		"expect_revision": {"0"}, "max_deploys_per_hour": {"12"},
		"policy": {fmt.Sprintf(`{"rules":[],"value":%q}`, value)},
	}
	page := f.post(policiesPage+"/preview", admin, form)
	current := f.req(http.MethodGet, policiesPage, admin, nil, nil)
	if page.Code != http.StatusBadRequest || current.Code != http.StatusOK ||
		f.logbuf.Len() == 0 || can.In(everything(page)+everything(current)+f.logbuf.String()+f.journalDump()) {
		t.Fatal("invalid policy data should be absent from HTML, logs and the journal")
	}
}

func TestConsolePoliciesPreviewConflictAndAudit(t *testing.T) {
	f := newRouteFixtureOn(t, scratchPool(t))
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{PublicURL: consoleOrigin})
	admin := f.mustAdmin("admin")
	token := f.mustToken(identity.KindUser, admin.ID, "org:"+f.org.ID.String())
	handle, _, err := f.ir.OpenSession(f.ctx, identity.NewToken(token))
	if err != nil {
		t.Fatal("open admin session:", err)
	}
	handle, session, err := f.ir.RaiseSession(f.ctx, handle, identity.MethodTOTP)
	if err != nil {
		t.Fatal("raise admin session:", err)
	}
	s := &consoleSession{cookie: &http.Cookie{Name: consoleCookie, Value: handle}, csrf: session.CSRF} //nolint:gosec // G124: a request cookie in a test
	get := func(revision int64, limit int) {
		t.Helper()
		r := policyRequest(f.router, http.MethodGet, policiesPage, "", "", s)
		var policy struct {
			Revision int64 `json:"revision"`
			Limit    int   `json:"max_deploys_per_hour"`
		}
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &policy) != nil ||
			policy.Revision != revision || policy.Limit != limit {
			t.Fatalf("want revision %d with limit %d, got status %d and %+v", revision, limit, r.Code, policy)
		}
	}
	post := func(path, body string, status int) {
		t.Helper()
		if r := policyRequest(f.router, http.MethodPost, path, body, consoleOrigin, s); r.Code != status {
			t.Fatalf("POST %s: got %d, want %d", path, r.Code, status)
		}
	}

	get(0, 10)
	for _, body := range []string{
		`{"max_deploys_per_hour":1,"rules":[]}`,
		`{"expect_revision":0,"max_deploys_per_hour":1}`,
		`{"expect_revision":-1,"max_deploys_per_hour":1,"rules":[]}`,
		`{"expect_revision":0,"max_deploys_per_hour":0,"rules":[]}`,
		`{"expect_revision":0,"max_deploys_per_hour":1001,"rules":[]}`,
		`{"expect_revision":0,"max_deploys_per_hour":1,"rules":[{"secret_id":"*","labels":{"platform":"linux"},"kind":"file","path_prefix":"/srv/app"}]}`,
		`{"expect_revision":0,"max_deploys_per_hour":1,"rules":[],"exec_rules":[{"secret_id":"*","labels":{"platform":"linux"},"template_id":"run"}]}`,
		`{"expect_revision":0,"max_deploys_per_hour":1,"rules":[],"adoption_rules":[{"secret_id":"*","runner_id":"00000000-0000-0000-0000-000000000001","kind":"yaml-scalar","path":"/srv/app/settings.yaml","field":"api_key"}]}`,
	} {
		post(policiesPage, body, http.StatusBadRequest)
	}
	first := `{"expect_revision":0,"max_deploys_per_hour":1000,"rules":[]}`
	post(policiesPage+"/preview", first, http.StatusOK)
	get(0, 10)
	post(policiesPage, first, http.StatusOK)
	get(1, 1000)
	post(policiesPage, first, http.StatusConflict)
	post(policiesPage+"/preview", first, http.StatusConflict)

	// A constraint rejects the audit append after the policy upsert has run.
	if _, err := f.pool.Exec(f.ctx, `ALTER TABLE audit_records ADD CHECK (action <> 'deploy.policy_set') NOT VALID`); err != nil {
		t.Fatal("install audit failure:", err)
	}
	post(policiesPage, `{"expect_revision":1,"max_deploys_per_hour":1,"rules":[]}`, http.StatusServiceUnavailable)
	get(1, 1000)
	var count int
	var actor, via string
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*), coalesce(min(actor_id),''), coalesce(min(actor_via),'')
		FROM audit_records WHERE org_id=$1 AND action='deploy.policy_set'`, f.org.ID.String()).Scan(&count, &actor, &via); err != nil {
		t.Fatal("read policy audit:", err)
	}
	if count != 1 || actor != admin.ID.String() || via != "console" {
		t.Fatalf("want one audit record attributed to the Console admin, got %d via %q", count, via)
	}
}

func TestConsolePoliciesEditAllRuleLists(t *testing.T) {
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	login, _ := f.signIn(f.adminTok)
	s := f.raise(login, url.Values{"code": {f.totp.code}})
	scope := tenancy.Org(f.org.ID)
	store := f.mustStore("builtin", scope)
	ref, err := f.cat.CreateRef(f.ctx, catalog.CreateRefInput{
		Org: f.org.ID, Scope: scope, StoreID: store.ID,
		Name: "test-policy-ref", Class: "credential", Type: "generic", ProviderRef: "builtin://default/test-policy-ref",
	})
	if err != nil {
		t.Fatal("create policy reference:", err)
	}
	runner := seedMetadataRunner(t, f.routeFixture, map[string]any{}, false)
	p := deployment.Policy{
		Rules:         []deployment.Rule{{SecretID: ref.ID, RunnerID: runner.String(), Kind: runnerproto.TargetFile, PathPrefix: "/srv/app"}},
		ExecRules:     []deployment.ExecRule{{SecretID: ref.ID, RunnerID: runner.String(), TemplateID: "render-config"}},
		AdoptionRules: []deployment.AdoptionRule{{SecretID: ref.ID, RunnerID: runner, Kind: runnerproto.TargetYAMLScalar, Path: "/srv/app/config.yaml", Field: "service.api_key"}},
	}
	p.Rules[0].PathPrefix = "/srv/app/../private"
	traversal := url.Values{"expect_revision": {"0"}, "max_deploys_per_hour": {"12"}, "policy": {mustJSON(t, p)}}
	if r := f.post(policiesPage+"/preview", s, traversal); r.Code != http.StatusBadRequest {
		t.Fatalf("path traversal with valid references: got %d, want 400", r.Code)
	}
	p.Rules[0].PathPrefix = "/srv/app"
	replace := func(revision string, added, removed []string) {
		t.Helper()
		editor := f.req(http.MethodGet, policiesPage, s, nil, nil)
		if editor.Code != http.StatusOK || !strings.Contains(editor.Body.String(), "Preview changes") ||
			strings.Contains(editor.Body.String(), "Save changes") {
			t.Fatal("policy editor should submit to the preview step")
		}
		form := url.Values{"expect_revision": {revision}, "max_deploys_per_hour": {"12"}, "policy": {mustJSON(t, p)}}
		review := f.post(policiesPage+"/preview", s, form)
		body := review.Body.String()
		if review.Code != http.StatusOK || !strings.Contains(body, `action="/console/policies"`) {
			t.Fatalf("policy preview should offer to save the draft, got %d", review.Code)
		}
		for _, change := range []struct {
			heading string
			keys    []string
		}{{"Rules added", added}, {"Rules removed", removed}} {
			if (len(change.keys) != 0) != strings.Contains(body, change.heading) {
				t.Fatalf("unexpected presence of the %q section", change.heading)
			}
			for _, key := range change.keys {
				if !strings.Contains(body, key) {
					t.Fatalf("preview is missing %q in %s", key, change.heading)
				}
			}
		}
		if saved := f.post(policiesPage, s, form); saved.Code != http.StatusSeeOther ||
			saved.Header().Get("Location") != policiesPage+"?saved=1" {
			t.Fatalf("save previewed policy: got %d, want 303 to the editor", saved.Code)
		}
	}
	replace("0", []string{"/file//srv/app", "/render-config", "/srv/app/config.yaml/service.api_key"}, nil)
	p.Rules[0].PathPrefix = "/srv/other"
	p.ExecRules[0].TemplateID = "validate-config"
	p.AdoptionRules[0].Field = "service.other_key"
	replace("1", []string{"/file//srv/other", "/validate-config", "/srv/app/config.yaml/service.other_key"},
		[]string{"/file//srv/app", "/render-config", "/srv/app/config.yaml/service.api_key"})
	p = deployment.Policy{Rules: []deployment.Rule{}}
	replace("2", nil, []string{"/file//srv/other", "/validate-config", "/srv/app/config.yaml/service.other_key"})
	r := policyRequest(f.router, http.MethodGet, policiesPage, "", "", s)
	var current deployment.Policy
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &current) != nil ||
		current.Rules == nil || len(current.Rules)+len(current.ExecRules)+len(current.AdoptionRules) != 0 {
		t.Fatal("policy should have no rules after deleting all three lists")
	}
}
