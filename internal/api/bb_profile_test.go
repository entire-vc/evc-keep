package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/notify"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func bbNoLeak(t *testing.T, c canary.Canary, surfaces ...string) {
	t.Helper()
	for _, surface := range surfaces {
		if c.In(surface) {
			t.Fatal("credential leaked on captured surface")
		}
	}
}

// mock: external boundary — the notification transport, not the decision service.
type bbNotices chan notify.ApprovalNotice

func (n bbNotices) ApprovalRequested(_ context.Context, notice notify.ApprovalNotice) error {
	n <- notice
	return nil
}

func bbToken(t *testing.T, f *routeFixture, sponsor uuid.UUID, scope string) (string, identity.Principal) {
	t.Helper()
	a, err := f.tr.CreateAgent(f.ctx, f.org.ID, sponsor, "bb-plugin:test")
	if err != nil {
		t.Fatal("create integration agent")
	}
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal("begin issue")
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	issued, err := f.ir.IssueBBPluginTx(f.ctx, tx, identity.IssueParams{OrgID: f.org.ID, Kind: identity.KindAgent, PrincipalID: a.ID, Scope: scope})
	if err != nil {
		t.Fatalf("issue profile: %v", err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal("commit issue")
	}
	raw := identity.Reveal(issued.Token)
	p, err := f.ir.Authenticate(f.ctx, issued.Token)
	if err != nil || p.IntegrationProfile != identity.ProfileBBPlugin || p.TokenID == uuid.Nil {
		t.Fatal("missing authenticated claims")
	}
	return raw, p
}

func TestBBPluginProfileRoutes(t *testing.T) {
	f := newDeployFixture(t, nil).routeFixture
	u := f.mustAdmin("sponsor")
	scope := "org:" + f.org.ID.String()
	token, p := bbToken(t, f, u.ID, scope)
	for _, permission := range []identity.Permission{identity.PermRotate, identity.PermCreateRef, identity.PermAdoptCarrier} {
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO agent_grants(id,org_id,agent_id,permission) VALUES(gen_random_uuid(),$1,$2,$3)`, f.org.ID, p.ID, string(permission)); err != nil {
			t.Fatal("grant fixture permission")
		}
	}
	perms, err := f.ir.EffectiveAgentPermissions(f.ctx, p, scope)
	if err != nil || len(perms) != 2 || !perms[identity.PermReadMetadata] || !perms[identity.PermDeploy] {
		t.Fatal("profile widened explicit grants or lost positive permissions")
	}
	base := "/orgs/" + f.org.ID.String()
	for _, path := range []string{base + "/secrets", base + "/secrets/x/rotate", base + "/secrets/x/carriers/adopt", "/runners/enroll-tokens", base + "/tokens", "/v1/input-links", "/v1/exec", "/v1/carriers/verify", "/console/approvals/x/decision", "/mesh/lookup"} {
		if got := f.do("POST", path, token, map[string]any{}); got.Code != 403 {
			t.Fatalf("closed route %s: status %d", path, got.Code)
		}
	}
	path := base + "/secrets?scope_level=org&scope_id=" + f.org.ID.String()
	if got := f.do("GET", path, token, nil); got.Code != 200 || !strings.Contains(got.Body.String(), "db-password") {
		t.Fatalf("read positive control: status %d", got.Code)
	}
	personal, _ := bbToken(t, f, u.ID, "user:"+u.ID.String())
	if got := f.do("GET", path, personal, nil); got.Code != 200 || strings.TrimSpace(got.Body.String()) != "[]" {
		t.Fatal("confirmed scope escaped into organization metadata")
	}
	ws, err := f.tr.CreateWorkspace(f.ctx, f.org.ID, "profile-ws")
	if err != nil {
		t.Fatal("create profile workspace")
	}
	wsScope := tenancy.Scope{Level: tenancy.LevelWorkspace, ID: ws.ID}
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, u.ID, wsScope, string(identity.RoleAdmin)); err != nil {
		t.Fatal("grant workspace membership")
	}
	wsStore := f.mustStore("ws-store", wsScope)
	if _, err := f.cat.CreateRef(f.ctx, catalog.CreateRefInput{
		Org: f.org.ID, Scope: wsScope, StoreID: wsStore.ID,
		Name: "ws-only-secret", Class: "dev", Type: "generic", ProviderRef: "builtin://ws-store/ws-only-secret",
	}); err != nil {
		t.Fatal("seed workspace secret")
	}
	wsPath := base + "/secrets?scope_level=" + string(wsScope.Level) + "&scope_id=" + ws.ID.String()
	if got := f.do("GET", wsPath, token, nil); got.Code != 200 || strings.TrimSpace(got.Body.String()) != "[]" {
		t.Fatal("confirmed org scope descended into child workspace metadata")
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE memberships SET role='viewer' WHERE org_id=$1 AND user_id=$2`, f.org.ID, u.ID); err != nil {
		t.Fatal("downgrade sponsor")
	}
	perms, err = f.ir.EffectiveAgentPermissions(f.ctx, p, scope)
	if err != nil || !perms[identity.PermReadMetadata] || perms[identity.PermDeploy] {
		t.Fatal("sponsor intersection not refreshed")
	}
	if _, err = f.pool.Exec(f.ctx, `DELETE FROM memberships WHERE org_id=$1 AND user_id=$2`, f.org.ID, u.ID); err != nil {
		t.Fatal("remove sponsor role")
	}
	if got := f.do("GET", path, token, nil); got.Code != 200 || strings.TrimSpace(got.Body.String()) != "[]" {
		t.Fatalf("read after sponsor loss: status %d", got.Code)
	}
}

func TestBBPluginProfileDeploy(t *testing.T) {
	d := newDeployFixture(t, nil)
	u := d.mustAdmin("integration-sponsor")
	token, p := bbToken(t, d.routeFixture, u.ID, "org:"+d.org.ID.String())
	var logs bytes.Buffer
	notices := make(bbNotices, 4)
	d.router = NewRouter(slog.New(obs.NewHandler(&logs, slog.LevelDebug)), d.pool, Deps{Deployments: deployment.NewRepo(d.pool, audit.NewJournal(d.pool)), Notifier: notices})
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate runner key")
	}
	if _, err := d.pool.Exec(d.ctx, `INSERT INTO runners(id,org_id,host,cert_serial,cert_not_after,hpke_public_key) VALUES($1,$2,'test-host','serial',$3,$4)`, d.body["runner_id"], d.org.ID, time.Now().Add(time.Hour), key.PublicKey().Bytes()); err != nil {
		t.Fatal("insert runner")
	}
	c := canary.New()
	// Capture a malformed credential-bearing request too, without echoing it.
	bad := d.do("POST", "/v1/deployments", token, map[string]any{"credential": c.Value(1)})
	bbNoLeak(t, c, bad.Body.String(), logs.String())
	for _, spoof := range []string{"via", "profile", "actor"} {
		body := map[string]any{}
		for k, v := range d.body {
			body[k] = v
		}
		body[spoof] = "bb-plugin"
		if got := d.do("POST", "/v1/deployments", token, body); got.Code != 400 {
			t.Fatalf("spoof %s accepted: %d", spoof, got.Code)
		}
	}
	for _, kind := range []string{"launchd-env", "exec-with-secret", "unknown"} {
		d.bearer = token
		_, code := d.post(func(target map[string]any) { target["kind"] = kind })
		if code != 403 {
			t.Fatalf("target restriction %s: %d", kind, code)
		}
	}
	personal, _ := bbToken(t, d.routeFixture, u.ID, "user:"+u.ID.String())
	// Exercise resolution before the independent deploy permission check.
	resolve := identity.RequireAuth(d.ir, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := identity.FromContext(r.Context())
		if _, err := catalog.ResolveAuthorized(r.Context(), d.tr, d.ir, contextFromRequest(r, p), "db-password"); err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	for bearer, want := range map[string]int{personal: http.StatusNotFound, token: http.StatusOK} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		resolve.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal("resolved resource escaped the confirmed scope or lost its positive control")
		}
	}
	if got := d.do("POST", "/v1/deployments", personal, d.body); got.Code != 404 {
		t.Fatal("deploy escaped confirmed scope")
	}
	for kind, field := range map[string]string{
		"env-file": "DB_PASSWORD", "mcp-config": "mcpServers.test.env.DB_PASSWORD",
		"file": "", "yaml-scalar": "service.token",
	} {
		body := map[string]any{}
		for k, v := range d.body {
			body[k] = v
		}
		target := map[string]any{"kind": kind, "path": "/srv/app/config", "uid": 1001, "gid": 1001}
		if field != "" {
			target["field"] = field
		}
		body["target"] = target
		got := d.do("POST", "/v1/deployments", token, body)
		var result DeployResult
		if json.Unmarshal(got.Body.Bytes(), &result) != nil || got.Code != 202 || result.Approval == nil {
			t.Fatalf("allowed deploy did not reach approval (%s): %d", kind, got.Code)
		}
		for _, probe := range []canary.Canary{c, canary.Of(token), canary.Of(strings.TrimPrefix(token, "keep_a_"))} {
			bbNoLeak(t, probe, got.Body.String(), logs.String())
			for _, values := range got.Header() {
				bbNoLeak(t, probe, values...)
			}
		}
		select {
		case notice := <-notices:
			b, err := json.Marshal(notice)
			if err != nil {
				t.Fatal("serialize event")
			}
			bbNoLeak(t, c, string(b))
			bbNoLeak(t, canary.Of(token), string(b))
			bbNoLeak(t, canary.Of(strings.TrimPrefix(token, "keep_a_")), string(b))
		case <-time.After(5 * time.Second):
			t.Fatal("notification capture positive control failed")
		}
	}
	rows, err := d.pool.Query(d.ctx, `SELECT row_to_json(a)::text,actor_via,actor_id,actor_sponsor_id FROM audit_records a WHERE org_id=$1 AND actor_id=$2`, d.org.ID.String(), p.ID.String())
	if err != nil {
		t.Fatal("read audit")
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var text, via, id, sponsor string
		if rows.Scan(&text, &via, &id, &sponsor) != nil {
			t.Fatal("scan audit")
		}
		count++
		if via != "bb-plugin" || id != p.ID.String() || sponsor != u.ID.String() {
			t.Fatal("audit provenance not claim-derived")
		}
		bbNoLeak(t, c, text)
		bbNoLeak(t, canary.Of(token), text)
		bbNoLeak(t, canary.Of(strings.TrimPrefix(token, "keep_a_")), text)
	}
	if rows.Err() != nil || count == 0 {
		t.Fatal("audit capture positive control failed")
	}
}

func TestBBPluginNewDeploymentTargets(t *testing.T) {
	for _, kind := range []string{"file", "yaml-scalar"} {
		t.Run(kind, func(t *testing.T) {
			d := newDeployFixture(t, nil)
			sponsor := d.mustAdmin("prod-sponsor")
			token, _ := bbToken(t, d.routeFixture, sponsor.ID, "org:"+d.org.ID.String())
			logger := obs.New(d.logbuf)
			d.router = NewRouter(logger, d.pool, Deps{Deployments: deployment.NewRepo(d.pool, audit.NewJournal(d.pool))})
			ref, err := d.cat.CreateRef(d.ctx, catalog.CreateRefInput{
				Org: d.org.ID, Scope: tenancy.Org(d.org.ID), StoreID: d.secret.StoreID,
				Name: "prod-config", Class: "prod", Type: "generic", ProviderRef: "builtin://default/prod-config",
			})
			if err != nil {
				t.Fatal("create production ref")
			}
			if _, err := d.cat.AddVersion(d.ctx, d.org.ID, ref.ID, "7", "kfp1:k1:abcdefghijklmnop", 12); err != nil {
				t.Fatal("add production version")
			}
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal("generate runner key")
			}
			if _, err := d.pool.Exec(d.ctx, `INSERT INTO runners
				(id,org_id,host,cert_serial,cert_not_after,hpke_public_key,uid_shared,host_labels,attrs_source)
				VALUES($1,$2,'test-host','serial',$3,$4,true,'{}','enroll_token')`,
				d.body["runner_id"], d.org.ID, time.Now().Add(time.Hour), key.PublicKey().Bytes()); err != nil {
				t.Fatal("insert shared runner")
			}
			c := canary.New()
			requireDetector(t, c)
			target := map[string]any{"kind": kind, "path": "/srv/app/" + c.Value(1), "uid": 1001, "gid": 1001, "mode": "0600"}
			if kind == "yaml-scalar" {
				target["field"] = "service.token"
			}
			const path = "/v1/deployments"
			assertError := func(t *testing.T, rec *httptest.ResponseRecorder, status int, class string) {
				t.Helper()
				for _, probe := range []canary.Canary{c, canary.Of(token), canary.Of(strings.TrimPrefix(token, "keep_a_"))} {
					bbNoLeak(t, probe, rec.Body.String(), d.logbuf.String())
					for _, values := range rec.Header() {
						bbNoLeak(t, probe, values...)
					}
				}
				var fields map[string]string
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Fatal("response is cacheable")
				}
				if rec.Code != status || json.Unmarshal(rec.Body.Bytes(), &fields) != nil ||
					len(fields) != 3 || fields["error_class"] != class || fields["message"] == "" || fields["request_id"] == "" {
					t.Fatalf("unexpected error envelope: status %d, want %d with class %s", rec.Code, status, class)
				}
			}
			rejectedFields := map[string]any{"unsupported": c.Value(2), "consumer": "systemd:example.service", "unit": nil, "UID": 1001}
			if kind == "file" {
				rejectedFields["field"] = ""
			}
			for field, value := range rejectedFields {
				t.Run(field, func(t *testing.T) {
					body, badTarget := maps.Clone(d.body), maps.Clone(target)
					badTarget[field] = value
					body["target"] = badTarget
					assertError(t, d.do(http.MethodPost, path, token, body), http.StatusBadRequest, "invalid_argument")
				})
			}
			if kind == "yaml-scalar" {
				for name, field := range map[string]any{"missing-field": nil, "invalid-field": "service..token"} {
					t.Run(name, func(t *testing.T) {
						body, badTarget := maps.Clone(d.body), maps.Clone(target)
						if field == nil {
							delete(badTarget, "field")
						} else {
							badTarget["field"] = field
						}
						body["target"] = badTarget
						assertError(t, d.do(http.MethodPost, path, token, body), http.StatusBadRequest, "invalid_argument")
					})
				}
			}
			t.Run("prod-on-shared-runner", func(t *testing.T) {
				body := maps.Clone(d.body)
				body["secret"], body["target"], body["request_id"] = ref.Name, target, "prod-shared-runner"
				assertError(t, d.do(http.MethodPost, path, token, body), http.StatusForbidden, "permission_denied")
				assertError(t, d.do(http.MethodGet, path+"/prod-shared-runner", token, nil), http.StatusForbidden, "permission_denied")
				var status string
				if err := d.pool.QueryRow(d.ctx, `SELECT decision FROM deployment_requests WHERE org_id=$1 AND request_id=$2`,
					d.org.ID, "prod-shared-runner").Scan(&status); err != nil || status != string(deployment.Denied) {
					t.Fatal("production refusal was not recorded")
				}
				var pending bool
				if err := d.pool.QueryRow(d.ctx, `SELECT EXISTS (SELECT 1 FROM deployment_jobs WHERE org_id=$1)
					OR EXISTS (SELECT 1 FROM approval_requests WHERE org_id=$1)`, d.org.ID).Scan(&pending); err != nil || pending {
					t.Fatal("refusal created a job or approval")
				}
			})
			t.Run("prod-on-dedicated-runner", func(t *testing.T) {
				if _, err := d.pool.Exec(d.ctx, `UPDATE runners SET uid_shared=false WHERE org_id=$1 AND id=$2`,
					d.org.ID, d.body["runner_id"]); err != nil {
					t.Fatal("mark runner as dedicated")
				}
				body := maps.Clone(d.body)
				body["secret"], body["target"], body["request_id"] = ref.Name, target, "prod-dedicated-runner"
				rec := d.do(http.MethodPost, path, token, body)
				var result DeployResult
				if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &result) != nil || result.Approval == nil {
					t.Fatalf("production request did not reach approval on dedicated runner: status %d", rec.Code)
				}
				bbNoLeak(t, c, rec.Body.String(), d.logbuf.String())
			})
			if d.logbuf.Len() == 0 {
				t.Fatal("HTTP log capture is empty")
			}
		})
	}
}

func TestBBPluginDeploymentTargetKinds(t *testing.T) {
	p := identity.Principal{IntegrationProfile: identity.ProfileBBPlugin}
	for kind, want := range map[string]bool{
		"env-file": true, "mcp-config": true, "file": true, "yaml-scalar": true,
		"launchd-env": false, "systemd-credential": false, "hermes-config": false, "unknown": false,
	} {
		if got := integrationTargetAllowed(p, kind); got != want {
			t.Errorf("deploy target %s allowed = %v, want %v", kind, got, want)
		}
	}
	for _, kind := range []string{"file", "yaml-scalar"} {
		if p.IntegrationProfile.AllowsCarrierTarget(kind) {
			t.Errorf("verify target %s was allowed by the deployment expansion", kind)
		}
	}
}

func TestBBPluginProfileNoLeak(t *testing.T) {
	c := canary.New()
	raw := c.Value(1)
	reversed := []byte(raw)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	for _, encoded := range []string{raw, hex.EncodeToString([]byte(raw)), base64.StdEncoding.EncodeToString([]byte(raw)), base64.RawURLEncoding.EncodeToString([]byte(raw)), url.QueryEscape(raw), string(reversed)} {
		if !c.In(encoded) {
			t.Fatal("leak detector positive control failed")
		}
	}
	var logs bytes.Buffer
	h := NewRouter(slog.New(obs.NewHandler(&logs, slog.LevelDebug)), nil, Deps{})
	r := httptest.NewRequest(http.MethodGet, "/orgs/invalid/secrets", strings.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || logs.Len() == 0 {
		t.Fatal("authentication or log capture positive control failed")
	}
	bbNoLeak(t, c, w.Body.String(), w.Header().Get("Authorization"), logs.String())
	for _, values := range w.Header() {
		bbNoLeak(t, c, values...)
	}
}
