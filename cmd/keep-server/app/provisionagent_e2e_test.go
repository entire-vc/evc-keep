package app

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/api"
	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/registry"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
)

// Exercise the operator command, real authentication and authorization, HTTP
// adoption admission, the stored requester and the sponsor's bound decision.
// No HTTP/MCP implementation or default permissions change for provisioning.
func TestProvisionAgent_SponsorApprovesProdAdoption(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	f := newIssueFixture(t, pool, "single-admin")
	var humans int
	must(t, pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id=$1`, f.org).Scan(&humans))
	if humans != 1 {
		t.Fatal("fixture must have exactly one human")
	}
	cat := catalog.New(pool)
	scope := tenancy.Org(f.org)
	storeID, err := cat.ResolveStore(ctx, f.org, []tenancy.Scope{scope})
	must(t, err)
	ref, err := cat.CreateRef(ctx, catalog.CreateRefInput{Org: f.org, Scope: scope, Name: "prod-yaml", Class: "prod", Type: "generic", ProviderRef: "builtin://default/prod-yaml", StoreID: storeID})
	must(t, err)
	_, err = cat.AddVersion(ctx, f.org, ref.ID, "1", "kfp1:k1:bbbbbbbbbbbbbbbb", 12)
	must(t, err)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	runner := uuid.New()
	shared := false
	must(t, registry.NewRepo(pool).CreateEnrolled(ctx, f.org, runner, "disposable-adoption-runner", "1", time.Now().Add(time.Hour), registry.Enrollment{HPKEPublicKey: key.PublicKey().Bytes(), HostAttrs: &enrolltoken.HostAttrs{UIDShared: &shared}}))
	var logb bytes.Buffer
	logger := obs.New(&logb)
	repo := deployment.NewRepo(pool, audit.NewJournal(pool).WithLogger(logger))
	router := api.NewRouter(logger, pool, api.Deps{Deployments: repo, Carriers: carriers.NewService(pool), Catalog: api.CatalogLimit{PerMinute: 10000, Burst: 10000}})
	path := fmt.Sprintf("/orgs/%s/secrets/%s/carriers/adopt", f.org, ref.ID)
	submit := func(bearer, requestID string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"request_id": requestID, "runner_id": runner, "target": map[string]string{"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "service.token"}})
		must(t, err)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	provision := func(permission string) (identity.Principal, string) {
		t.Helper()
		tokenPath := filepath.Join(t.TempDir(), "agent.token")
		if res := runProvision(t, pool, provisionArgs(f, tokenPath, "--grant", permission)...); res.code != 0 {
			t.Fatal(res.stderr)
		}
		token := readToken(t, tokenPath)
		principal, err := identity.NewRepo(pool).Authenticate(ctx, identity.NewToken(token))
		must(t, err)
		return principal, token
	}
	approval := func(token, id string) deployment.Approval {
		t.Helper()
		rec := submit(token, id)
		var out api.CarrierAdoptionResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusAccepted || out.Status != "approval_required" || out.Approval == nil {
			t.Fatalf("prod adoption did not request approval: HTTP %d", rec.Code)
		}
		a, err := repo.GetApproval(ctx, f.org, uuid.MustParse(out.Approval.ID))
		must(t, err)
		if a.Status != "requested" || !a.Adopt || a.SecretClass != "prod" {
			t.Fatal("wrong bound prod adoption approval")
		}
		return a
	}
	p, token := provision("adopt_carrier")
	a := approval(token, "agent-prod-adopt")
	if a.Requester.Type != audit.ActorAgent || a.Requester.ID != p.ID.String() || a.Requester.SponsorID != f.admin.String() {
		t.Fatal("requester is not the provisioned sponsored agent")
	}
	decision := deployment.DecideInput{OrgID: f.org, ApprovalID: a.ID, ApproverID: f.admin, ApproverIsUser: true, Approve: true, BindingHash: a.BindingHash}
	agentDecision := decision
	agentDecision.ApproverID = p.ID
	agentDecision.ApproverIsUser = false
	if _, err := repo.Decide(ctx, agentDecision); !errors.Is(err, deployment.ErrNotHuman) {
		t.Fatal("agent was allowed to approve")
	}
	out, err := repo.Decide(ctx, decision)
	if err != nil || out.Status != "approved" {
		t.Fatal("sponsor could not approve the agent's adoption")
	}
	stored, err := repo.GetApproval(ctx, f.org, a.ID)
	must(t, err)
	if stored.Status != "approved" || stored.DecidedBy != f.admin {
		t.Fatal("sponsor decision was not stored")
	}
	self := approval(f.oldToken, "sponsor-self-adopt")
	decision.ApprovalID = self.ID
	decision.BindingHash = self.BindingHash
	if _, err = repo.Decide(ctx, decision); !errors.Is(err, deployment.ErrSelfApproval) {
		t.Fatal("sponsor approved their own request")
	}
	_, ungranted := provision("rotate")
	if submit(ungranted, "ungranted-agent").Code != http.StatusNotFound {
		t.Fatal("agent without explicit adoption grant was admitted")
	}
	if res := runGrants(t, pool, "--org", f.org.String(), "--agent", p.ID.String(), "--remove", "adopt_carrier"); res.code != 0 {
		t.Fatal(res.stderr)
	}
	if submit(token, "revoked-agent").Code != http.StatusNotFound {
		t.Fatal("removed grant did not take effect on next request")
	}
	if res := runGrants(t, pool, "--org", f.org.String(), "--agent", p.ID.String(), "--add", "adopt_carrier"); res.code != 0 {
		t.Fatal(res.stderr)
	}
	// A restored explicit grant is still intersected with the sponsor's role.
	_, err = pool.Exec(ctx, `UPDATE memberships SET role='member' WHERE user_id=$1`, f.admin)
	must(t, err)
	if submit(token, "demoted-sponsor").Code != http.StatusNotFound {
		t.Fatal("agent retained adoption after sponsor lost admin")
	}
	if tokenIn(token, logb.String()) || tokenIn(ungranted, logb.String()) {
		t.Fatal("token leaked into adoption log")
	}
}
