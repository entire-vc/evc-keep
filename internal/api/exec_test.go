package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/registry"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

type execFixture struct {
	*consoleFixture
	deploy    *deployment.Repo
	requester string
	body      map[string]string
}

func newExecFixture(t *testing.T, policy registry.ExecVersionPairPolicy, class, environment string) *execFixture {
	t.Helper()
	c := newConsoleFixture(t)
	requester := c.mustAdmin("exec-requester")
	scope := tenancy.Org(c.org.ID)
	token := c.mustToken(identity.KindUser, requester.ID, scope.String())
	journal := audit.NewJournal(c.pool).WithLogger(obs.New(c.logbuf))
	repo := deployment.NewRepo(c.pool, journal).WithExecVersionPairPolicy(policy)
	deps := Deps{Deployments: repo, Approvals: repo, PublicURL: "https://keep.example.test"}
	if policy.Enabled() {
		deps.Exec = repo
	}
	c.router = NewRouter(obs.New(c.logbuf), c.pool, deps)
	store := c.mustStore("exec-default", scope)
	ref, err := c.cat.CreateRef(c.ctx, catalog.CreateRefInput{Org: c.org.ID, Scope: scope, Name: "synthetic-pair", Class: class,
		Type: "generic", ProviderRef: "builtin://exec-default/pair", StoreID: store.ID})
	if err != nil {
		t.Fatal("create pair reference")
	}
	expected, err := c.cat.AddVersion(c.ctx, c.org.ID, ref.ID, "1", "kfp1:k1:abcdefghijklmnop", 20)
	if err != nil {
		t.Fatal("register expected version metadata")
	}
	replacement, err := c.cat.AddVersion(c.ctx, c.org.ID, ref.ID, "2", "kfp1:k1:bcdefghijklmnopq", 20)
	if err != nil {
		t.Fatal("register replacement version metadata")
	}
	runner := uuid.New()
	public, private := deliveryPublicKey(t)
	clear(private)
	if _, err := c.pool.Exec(c.ctx, `INSERT INTO runners(id,org_id,host,cert_serial,cert_not_after,hpke_public_key,uid_shared,host_labels,attrs_source)
	 VALUES($1,$2,'test-pair','serial',$3,$4,false,jsonb_build_object('platform','linux','environment',$5::text),'enroll_token')`,
		runner, c.org.ID, time.Now().Add(time.Hour), public, environment); err != nil {
		t.Fatal("enroll pair runner")
	}
	templateStatus := http.StatusNotFound
	if policy.Enabled() {
		templateStatus = http.StatusNoContent
	}
	if rec := c.do(http.MethodPut, "/v1/exec-templates/pair-check", token,
		map[string]string{"binary": "/opt/keep/bin/pair-check", "secret_env": "KEEP_PAIR"}); rec.Code != templateStatus {
		t.Fatalf("register fixed pair template: status %d", rec.Code)
	}
	return &execFixture{consoleFixture: c, deploy: repo, requester: token, body: map[string]string{
		"secret": ref.Name, "runner_id": runner.String(), "template_id": "pair-check", "request_id": uuid.NewString(),
		"expected_version_id": expected.ID.String(), "replacement_version_id": replacement.ID.String(),
	}}
}

func (f *execFixture) submit(t *testing.T) {
	t.Helper()
	rec := f.do(http.MethodPost, "/v1/exec-with-secret", f.requester, f.body)
	var res DeployResult
	if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &res) != nil || res.RequestID != f.body["request_id"] ||
		res.Approval == nil || res.Approval.Status != "requested" || res.OK || res.Fingerprint != "" || res.Version != "" {
		t.Fatalf("pair submission did not return closed pending approval metadata: status %d", rec.Code)
	}
	id, err := uuid.Parse(res.Approval.ID)
	if err != nil {
		t.Fatal("invalid approval reference")
	}
	f.approval, err = f.deploy.GetApproval(f.ctx, f.org.ID, id)
	if err != nil {
		t.Fatal("read pair approval")
	}
}

func (f *execFixture) assertJobs(t *testing.T, want int) {
	t.Helper()
	var got int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM deployment_jobs WHERE org_id=$1`, f.org.ID).Scan(&got); err != nil || got != want {
		t.Fatalf("queued jobs = %d, want %d", got, want)
	}
}

func TestExecWithSecretVersionPair(t *testing.T) {
	f := newExecFixture(t, registry.ExecVersionPairPolicy{Nonprod: true}, "dev", "staging")
	f.submit(t)
	f.assertJobs(t, 0)
	if f.approval.Exec == nil || f.approval.Exec.ReplacementVersionID != f.body["replacement_version_id"] ||
		f.approval.VersionID.String() != f.body["expected_version_id"] || f.approval.Exec.Mode != "none" {
		t.Fatal("HTTP did not freeze the ordered pair in the approval")
	}
	status := f.do(http.MethodGet, "/v1/deployments/"+f.body["request_id"], f.requester, nil)
	if status.Code != http.StatusAccepted || !strings.Contains(status.Body.String(), f.approval.ID.String()) {
		t.Fatal("status route did not return the same approval")
	}
	f.submit(t)
	f.assertJobs(t, 0)
}

func TestExecWithSecretAAL2(t *testing.T) {
	f := newExecFixture(t, registry.ExecVersionPairPolicy{Production: true}, "prod", "production")
	f.submit(t)
	f.assertJobs(t, 0)
	s := f.login(f.adminTok)
	form := f.goodForm(s, "approve")
	form.Set("target_key", f.approval.TargetKey)
	cardPath := "/console/approvals/" + f.approval.ID.String()
	rec := f.req(http.MethodGet, cardPath, s, nil, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `name="target_key"`) {
		t.Fatal("AAL1 console rendered a decision form")
	}
	if code := f.decide(s, form, nil).Code; code != http.StatusForbidden {
		t.Fatalf("AAL1 console POST status %d, want 403", code)
	}
	f.assertJobs(t, 0)
	handle, raised, err := f.ir.RaiseSession(f.ctx, s.cookie.Value, identity.MethodTOTP)
	if err != nil {
		t.Fatal("prepare AAL2 session")
	}
	s.cookie = &http.Cookie{
		Name: consoleCookie, Value: handle, Path: consolePath,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
	s.csrf = raised.CSRF
	rec = f.req(http.MethodGet, cardPath, s, nil, nil)
	for _, metadata := range []string{f.approval.TargetKey, f.approval.BindingHash, f.body["expected_version_id"], f.body["replacement_version_id"]} {
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), metadata) {
			t.Fatal("AAL2 card omitted the exact target, binding or version")
		}
	}
	form.Set("csrf", s.csrf)
	form.Set("target_key", strings.Repeat("a", 64))
	if code := f.decide(s, form, nil).Code; code != http.StatusConflict {
		t.Fatalf("wrong target console POST status %d, want 409", code)
	}
	f.assertJobs(t, 0)
	form.Set("target_key", f.approval.TargetKey)
	form.Set("binding", strings.Repeat("a", 64))
	if code := f.decide(s, form, nil).Code; code != http.StatusConflict {
		t.Fatalf("wrong binding console POST status %d, want 409", code)
	}
	f.assertJobs(t, 0)
	form.Set("binding", f.approval.BindingHash)
	if code := f.decide(s, form, nil).Code; code != http.StatusSeeOther {
		t.Fatalf("exact AAL2 console POST status %d, want 303", code)
	}
	f.assertJobs(t, 1)
}

func TestExecWithSecretNoLeak(t *testing.T) {
	f := newExecFixture(t, registry.ExecVersionPairPolicy{Production: true}, "prod", "production")
	f.submit(t)
	c := canary.New()
	f.body["expected_version_id"] = c.Value(1)
	f.body["replacement_version_id"] = c.Value(2)
	bad := f.do(http.MethodPost, "/v1/exec-with-secret", f.requester, f.body)
	if bad.Code != http.StatusBadRequest || c.In(bad.Body.String()) || c.In(f.logbuf.String()) {
		t.Fatal("invalid pair references were not safely refused")
	}
	if !strings.Contains(f.logbuf.String(), f.body["request_id"]) {
		t.Fatal("missing audit positive control")
	}
	f.assertJobs(t, 0)
}

func TestExecWithSecretRoutesAndNonprodOptIn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy registry.ExecVersionPairPolicy
		want   int
	}{
		{"disabled", registry.ExecVersionPairPolicy{}, http.StatusNotFound},
		{"nonprod only", registry.ExecVersionPairPolicy{Nonprod: true}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExecFixture(t, tc.policy, "prod", "production")
			rec := f.do(http.MethodPost, "/v1/exec-with-secret", f.requester, f.body)
			if rec.Code != tc.want {
				t.Fatalf("production pair returned %d, want %d", rec.Code, tc.want)
			}
			f.assertJobs(t, 0)
		})
	}
}
