package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
)

func TestScopeHierarchy_EnforcementAndDelegation(t *testing.T) {
	f := newRouteFixture(t)
	foreign := newRouteFixture(t)

	admin := f.mustAdmin("admin")
	ws1, err := f.tr.CreateWorkspace(f.ctx, f.org.ID, "ws1")
	if err != nil {
		t.Fatalf("create ws1: %v", err)
	}
	ws2, err := f.tr.CreateWorkspace(f.ctx, f.org.ID, "ws2")
	if err != nil {
		t.Fatalf("create ws2: %v", err)
	}
	proj1, err := f.tr.CreateProject(f.ctx, f.org.ID, ws1.ID, "proj1")
	if err != nil {
		t.Fatalf("create proj1: %v", err)
	}
	proj2, err := f.tr.CreateProject(f.ctx, f.org.ID, ws2.ID, "proj2")
	if err != nil {
		t.Fatalf("create proj2: %v", err)
	}

	ws1Scope := tenancy.Scope{Level: tenancy.LevelWorkspace, ID: ws1.ID}
	ws2Scope := tenancy.Scope{Level: tenancy.LevelWorkspace, ID: ws2.ID}
	proj1Scope := tenancy.Scope{Level: tenancy.LevelProject, ID: proj1.ID}
	proj2Scope := tenancy.Scope{Level: tenancy.LevelProject, ID: proj2.ID}
	for _, sc := range []tenancy.Scope{ws1Scope, ws2Scope, proj1Scope, proj2Scope} {
		if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, admin.ID, sc, string(identity.RoleAdmin)); err != nil {
			t.Fatalf("grant admin at %s: %v", sc, err)
		}
	}

	stOrg := f.mustStore("store-org", tenancy.Org(f.org.ID))
	stProj1 := f.mustStore("store-p1", proj1Scope)
	stProj2 := f.mustStore("store-p2", proj2Scope)

	_, err = f.cat.CreateRef(f.ctx, catalog.CreateRefInput{
		Org: f.org.ID, Scope: tenancy.Org(f.org.ID), StoreID: stOrg.ID,
		Name: "org-secret", Class: "dev", Type: "generic", ProviderRef: "builtin://store-org/org-secret",
	})
	if err != nil {
		t.Fatalf("create org secret: %v", err)
	}
	p1Secret, err := f.cat.CreateRef(f.ctx, catalog.CreateRefInput{
		Org: f.org.ID, Scope: proj1Scope, StoreID: stProj1.ID,
		Name: "p1-secret", Class: "dev", Type: "generic", ProviderRef: "builtin://store-p1/p1-secret",
	})
	if err != nil {
		t.Fatalf("create proj1 secret: %v", err)
	}
	p2Secret, err := f.cat.CreateRef(f.ctx, catalog.CreateRefInput{
		Org: f.org.ID, Scope: proj2Scope, StoreID: stProj2.ID,
		Name: "p2-secret", Class: "dev", Type: "generic", ProviderRef: "builtin://store-p2/p2-secret",
	})
	if err != nil {
		t.Fatalf("create proj2 secret: %v", err)
	}
	for _, s := range []tenancy.SecretRef{p1Secret, p2Secret} {
		if _, err := f.cat.AddVersion(f.ctx, f.org.ID, s.ID, "1", "kfp1:k1:abcdefghijklmnop", 12); err != nil {
			t.Fatalf("add version for %s: %v", s.Name, err)
		}
	}

	agent := f.mustAgent(admin, "scope-agent")
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO agent_grants (id, org_id, agent_id, permission) VALUES ($1, $2, $3, $4)`,
		uuid.Must(uuid.NewV7()), f.org.ID, agent.ID, string(identity.PermRotate)); err != nil {
		t.Fatalf("grant agent rotate: %v", err)
	}
	runnerID := uuid.New()

	dep := &fakeDeployments{report: deployment.Report{Status: deployment.Queued}}
	rot := &fakeRotations{}
	inp := &inputServiceProbe{}
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{
		Catalog:     CatalogLimit{PerMinute: 120, Burst: 60},
		Deployments: dep,
		Rotations:   rot,
		Input:       inp,
	})

	orgToken := f.mustToken(identity.KindUser, admin.ID, "org:"+f.org.ID.String())
	ws1Token := f.mustToken(identity.KindUser, admin.ID, ws1Scope.String())
	proj1Token := f.mustToken(identity.KindUser, admin.ID, proj1Scope.String())

	// Foreign-org UUIDs and nonexistent org UUIDs in token issuance are rejected.
	foreignWS, err := foreign.tr.CreateWorkspace(f.ctx, foreign.org.ID, "fws")
	if err != nil {
		t.Fatalf("create foreign ws: %v", err)
	}
	foreignProj, err := foreign.tr.CreateProject(f.ctx, foreign.org.ID, foreignWS.ID, "fproj")
	if err != nil {
		t.Fatalf("create foreign proj: %v", err)
	}
	foreignUser := foreign.mustUser("fuser")

	for _, badScope := range []string{
		"ws:" + foreignWS.ID.String(),
		"proj:" + foreignProj.ID.String(),
		"user:" + foreignUser.ID.String(),
		"ws:" + uuid.NewString(),
		"proj:" + uuid.NewString(),
	} {
		rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/tokens", orgToken, map[string]any{
			"kind": "a", "principal_id": agent.ID.String(), "scope": badScope,
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /tokens scope=%q status=%d, want 400", badScope, rec.Code)
		}
	}
	for _, okScope := range []string{ws1Scope.String(), proj1Scope.String(), "user:" + admin.ID.String()} {
		rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/tokens", orgToken, map[string]any{
			"kind": "a", "principal_id": agent.ID.String(), "scope": okScope,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /tokens scope=%q status=%d, want 201 (%s)", okScope, rec.Code, rec.Body.String())
		}
	}

	// Project-scoped token denied on org routes and on other projects.
	if rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/tokens", proj1Token, map[string]any{
		"kind": "a", "principal_id": agent.ID.String(), "scope": proj1Scope.String(),
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("proj token POST /tokens status=%d, want 404", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/tokens/"+uuid.NewString()+"/revoke", proj1Token, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("proj token POST /tokens/revoke status=%d, want 404", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/runners", proj1Token, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("proj token GET /runners status=%d, want 404", rec.Code)
	}
	enrollBody, _ := json.Marshal(map[string]any{
		"host": "host.example.test", "policy_sha256": validPolicySHA256(),
	})
	enrollReq := httptest.NewRequest(http.MethodPost, "/runners/enroll-tokens", bytes.NewReader(enrollBody))
	enrollReq.Header.Set("Authorization", "Bearer "+proj1Token)
	enrollReq.Header.Set("Content-Type", "application/json")
	enrollReq.TLS = &tls.ConnectionState{}
	enrollRec := httptest.NewRecorder()
	f.router.ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusForbidden {
		t.Fatalf("proj token POST /runners/enroll-tokens status=%d, want 403", enrollRec.Code)
	}

	for _, deniedCreate := range []tenancy.Scope{tenancy.Org(f.org.ID), proj2Scope} {
		rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/secrets", proj1Token, map[string]any{
			"scope_level": string(deniedCreate.Level), "scope_id": deniedCreate.ID.String(),
			"name": "denied-" + string(deniedCreate.Level), "class": "dev", "type": "generic",
			"provider_ref": "builtin://store-org/x",
		})
		if rec.Code != http.StatusNotFound {
			t.Fatalf("proj1 token create secret at %s status=%d, want 404", deniedCreate, rec.Code)
		}
		listRec := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/secrets?scope_level="+string(deniedCreate.Level)+"&scope_id="+deniedCreate.ID.String(), proj1Token, nil)
		var items []Secret
		if listRec.Code != http.StatusOK || json.Unmarshal(listRec.Body.Bytes(), &items) != nil || len(items) != 0 {
			t.Fatalf("proj1 token list %s got code=%d body=%s, want empty 200", deniedCreate, listRec.Code, listRec.Body.String())
		}
	}
	if rec := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/secrets/"+p2Secret.ID.String(), proj1Token, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("proj1 token GET p2Secret meta status=%d, want 404", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/secrets/"+p2Secret.ID.String()+"/rotate", proj1Token, map[string]any{"mode": "generate"}); rec.Code != http.StatusNotFound {
		t.Fatalf("proj1 token rotate p2Secret status=%d, want 404", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/v1/deployments", proj1Token, map[string]any{
		"secret": "p2-secret", "workspace_id": ws2.ID.String(), "project_id": proj2.ID.String(),
		"runner_id": runnerID.String(), "target": map[string]any{"kind": "file", "path": "/etc/app/key", "uid": 1001, "gid": 1001},
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("proj1 token deploy p2Secret status=%d, want 404", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/v1/input-links", proj1Token, map[string]any{
		"secret": "p2-secret", "workspace_id": ws2.ID.String(), "project_id": proj2.ID.String(), "ttl": "1m",
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("proj1 token intake p2Secret status=%d, want 404", rec.Code)
	}

	// Org-scoped and parent-workspace tokens are allowed on child project secrets across endpoints.
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"org_token", orgToken},
		{"ws1_token", ws1Token},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/secrets/"+p1Secret.ID.String(), tc.token, nil); rec.Code != http.StatusOK {
				t.Fatalf("GET proj1 meta status=%d, want 200 (%s)", rec.Code, rec.Body.String())
			}
			if rec := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/secrets/"+p1Secret.ID.String()+"/versions", tc.token, nil); rec.Code != http.StatusOK {
				t.Fatalf("GET proj1 versions status=%d, want 200 (%s)", rec.Code, rec.Body.String())
			}
			if rec := f.do(http.MethodPost, "/v1/deployments", tc.token, map[string]any{
				"secret": "p1-secret", "workspace_id": ws1.ID.String(), "project_id": proj1.ID.String(),
				"runner_id": runnerID.String(), "request_id": uuid.NewString(),
				"target": map[string]any{"kind": "file", "path": "/etc/app/key", "uid": 1001, "gid": 1001},
			}); rec.Code != http.StatusAccepted {
				t.Fatalf("POST /v1/deployments proj1 secret status=%d, want 202 (%s)", rec.Code, rec.Body.String())
			}
			if rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/secrets/"+p1Secret.ID.String()+"/rotate", tc.token, map[string]any{"mode": "generate"}); rec.Code != http.StatusAccepted {
				t.Fatalf("POST rotate(generate) proj1 secret status=%d, want 202 (%s)", rec.Code, rec.Body.String())
			}
			if rec := f.do(http.MethodPost, "/orgs/"+f.org.ID.String()+"/secrets/"+p1Secret.ID.String()+"/rotate", tc.token, map[string]any{"mode": "human_input"}); rec.Code != http.StatusAccepted {
				t.Fatalf("POST rotate(human_input) proj1 secret status=%d, want 202 (%s)", rec.Code, rec.Body.String())
			}
			if rec := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/secrets/"+p1Secret.ID.String()+"/rotations", tc.token, nil); rec.Code != http.StatusOK {
				t.Fatalf("GET rotations proj1 secret status=%d, want 200 (%s)", rec.Code, rec.Body.String())
			}
			if rec := f.do(http.MethodPost, "/v1/input-links", tc.token, map[string]any{
				"secret": "p1-secret", "workspace_id": ws1.ID.String(), "project_id": proj1.ID.String(), "ttl": "1m",
			}); rec.Code != http.StatusCreated {
				t.Fatalf("POST /v1/input-links proj1 secret status=%d, want 201 (%s)", rec.Code, rec.Body.String())
			}
		})
	}

	// Workspace token stays denied on a project under a different workspace.
	if rec := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/secrets/"+p2Secret.ID.String(), ws1Token, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("ws1 token read ws2/proj2 secret status=%d, want 404", rec.Code)
	}
}
