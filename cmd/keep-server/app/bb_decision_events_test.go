package app

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/api"
	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/meshgate"
	"github.com/entire-vc/evc-keep/internal/registry"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

// Signed HTTP event -> real gate -> real approval -> real journal/database.
// A valid legacy gate and linked approver cannot elevate a profile request.
func TestBBPluginDecisionEvent(t *testing.T) {
	ctx := context.Background()
	pool := scratchPool(t, ctx)
	repo := deployment.NewRepo(pool, audit.NewJournal(pool))
	pg := meshgate.NewPG(pool)
	svc := meshgate.New(pg, deployment.GateApprovals{Src: repo}, nil, nil).
		WithApprovers(gateApprovers{ir: identity.NewRepo(pool)})
	f := newMeshFixtureOn(t, pool, true, func(d *api.MeshDeps) { d.Gates = svc })
	c := canary.New()
	ws, eventsSecret := uuid.New(), c.Value(1)
	installedKeepSecret(t, f.install(f.admin, ws, c.Value(2), eventsSecret))
	ir := identity.NewRepo(pool)
	requester, err := ir.Authenticate(ctx, identity.NewToken(f.member))
	must(t, err)
	admin, err := ir.Authenticate(ctx, identity.NewToken(f.admin))
	must(t, err)
	cat, scope := catalog.New(pool), tenancy.Org(f.org.ID)
	st, err := cat.CreateStore(ctx, f.org.ID, "builtin", "bb-event", scope)
	must(t, err)
	ref, err := cat.CreateRef(ctx, catalog.CreateRefInput{Org: f.org.ID, Scope: scope, StoreID: st.ID, Name: "bb-event", Class: "dev", Type: "generic", ProviderRef: "builtin://default/bb-event"})
	must(t, err)
	version, err := cat.AddVersion(ctx, f.org.ID, ref.ID, "1", "kfp1:k1:abcdefghijklmnop", 32)
	must(t, err)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	runner, shared := uuid.New(), false
	must(t, registry.NewRepo(pool).CreateEnrolled(ctx, f.org.ID, runner, "bb-event.example.test", "1", time.Now().Add(time.Hour), registry.Enrollment{HPKEPublicKey: key.PublicKey().Bytes(), HostAttrs: &enrolltoken.HostAttrs{UIDShared: &shared}}))
	in := deployment.Request{OrgID: f.org.ID, Scope: scope, SecretID: ref.ID, VersionID: version.ID, RunnerID: runner,
		Target: runnerproto.Target{Kind: runnerproto.TargetEnvFile, Path: "/srv/app/credentials", Field: "APP_TOKEN", Mode: 0o600, UID: 1001, GID: 1001},
		Actor:  audit.Actor{Type: audit.ActorUser, ID: requester.ID.String(), Via: "bb-plugin"}}
	meshUser := uuid.New()
	must(t, pg.Link(ctx, ws, meshUser, f.org.ID, admin.ID))
	for _, via := range []audit.ActorVia{"bb-plugin", audit.ViaAPI} {
		in.Actor.Via, in.RequestID = via, uuid.NewString()
		out, err := repo.Submit(ctx, in)
		must(t, err)
		a, err := repo.GetApproval(ctx, f.org.ID, out.ApprovalID)
		must(t, err)
		raw, err := hex.DecodeString(a.BindingHash)
		must(t, err)
		gate := meshgate.Gate{Workspace: ws, Org: f.org.ID, Approval: a.ID, TaskID: uuid.New(), Status: "pending", ExpiresAt: a.ExpiresAt}
		copy(gate.Hash[:], raw)
		must(t, pg.Insert(ctx, gate))
		body, err := json.Marshal(map[string]string{"id": uuid.NewString(), "type": "task.gate.decided", "workspace_id": ws.String(),
			"task_id": gate.TaskID.String(), "decision": "approve " + c.Value(3), "decided_by": meshUser.String(), "decided_by_type": "user", "external_hash": a.BindingHash})
		must(t, err)
		if rec := f.post("/mesh/events", "", body, signedHeaders(ws, eventsSecret, time.Now(), body)); rec.Code != http.StatusOK {
			t.Fatalf("signed event status=%d", rec.Code)
		}
		a, err = repo.GetApproval(ctx, f.org.ID, a.ID)
		must(t, err)
		var jobs int
		must(t, pool.QueryRow(ctx, `SELECT count(*) FROM deployment_jobs WHERE org_id=$1`, f.org.ID).Scan(&jobs))
		if via == "bb-plugin" {
			if a.Status != "requested" || jobs != 0 {
				t.Fatal("valid Mesh event admitted a console-only delivery")
			}
		} else if a.Status != "approved" || jobs != 1 {
			t.Fatal("ordinary signed Mesh event positive control failed")
		}
	}
	if c.In(f.logbuf.String()) {
		t.Fatal("event credential leaked in logs")
	}
	rows, err := pool.Query(ctx, `SELECT row_to_json(a)::text FROM audit_records a WHERE org_id=$1`, f.org.ID.String())
	must(t, err)
	defer rows.Close()
	n := 0
	for rows.Next() {
		var record string
		must(t, rows.Scan(&record))
		if c.In(record) || strings.Contains(record, f.admin) || strings.Contains(record, f.member) {
			t.Fatal("credential leaked in journal")
		}
		n++
	}
	must(t, rows.Err())
	if n == 0 {
		t.Fatal("journal check had no positive control")
	}
}
