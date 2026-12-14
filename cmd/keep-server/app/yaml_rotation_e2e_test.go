//go:build unix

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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/api"
	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/builtin/orgpki"
	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/dispatch"
	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/mtls"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/registry"
	"github.com/entire-vc/evc-keep/internal/runner/deploy"
	"github.com/entire-vc/evc-keep/internal/runner/loop"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/provider"
	prot "github.com/entire-vc/evc-keep/pkg/rotation"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sys/unix"
)

// dispatchTransport connects the real keep-runner loop directly to keep-server's
// real dispatch.Service at the authenticated mTLS-principal boundary. Every
// message that would cross the wire (signed job, sealed value envelope,
// result) is kept, JSON-encoded, in capture for the leak scan.
type dispatchTransport struct {
	dis       *dispatch.Service
	principal mtls.Principal
	capture   *syncBuf
}

func (d *dispatchTransport) record(v any) {
	if b, err := json.Marshal(v); err == nil {
		_, _ = d.capture.Write(append(b, '\n'))
	}
}

func (d *dispatchTransport) NextJob(ctx context.Context) (*runnerproto.SignedJob, error) {
	sj, ok, err := d.dis.Poll(ctx, d.principal)
	if err != nil {
		return nil, err
	}
	if !ok {
		t := time.NewTimer(15 * time.Millisecond)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
		return nil, nil
	}
	d.record(sj)
	return &sj, nil
}

func (d *dispatchTransport) FetchValue(ctx context.Context, jobID string) (runnerproto.ValueEnvelope, error) {
	env, err := d.dis.Material(ctx, d.principal, jobID)
	if errors.Is(err, dispatch.ErrNotFound) {
		return runnerproto.ValueEnvelope{}, loop.ErrRefused
	}
	d.record(env)
	return env, err
}

func (d *dispatchTransport) SendResult(ctx context.Context, jobID string, r runnerproto.Result) error {
	d.record(r)
	err := d.dis.Result(ctx, d.principal, jobID, r)
	if errors.Is(err, dispatch.ErrNotFound) {
		return loop.ErrRefused
	}
	return err
}

func (d *dispatchTransport) SendDiscoverResult(ctx context.Context, jobID string, r runnerproto.DiscoverResult) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, _ = d.capture.Write(append(body, '\n'))
	err = d.dis.ResultBody(ctx, d.principal, jobID, body)
	if errors.Is(err, dispatch.ErrNotFound) {
		return loop.ErrRefused
	}
	return err
}

// fakeMeshAuthProvider models a dual-key agent-key backend with a legacy
// primary key (issued before Keep managed the secret) and an HTTP auth
// endpoint (200 for active keys, 401 otherwise). Key ids are UUIDs, as
// prot.ValidKeyID requires of every provider.
type fakeMeshAuthProvider struct {
	mu        sync.Mutex
	srv       *httptest.Server
	primaryID string
	keys      map[string]string // keyID -> value
	active    map[string]bool   // keyID -> active
	nextVals  []string
	issued    []string
	revoked   []string
}

func newFakeMeshAuthProvider(t *testing.T, primaryVal string, nextVals ...string) *fakeMeshAuthProvider {
	t.Helper()
	primaryID := uuid.NewString()
	p := &fakeMeshAuthProvider{
		primaryID: primaryID,
		keys:      map[string]string{primaryID: primaryVal},
		active:    map[string]bool{primaryID: true},
		nextVals:  append([]string(nil), nextVals...),
	}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		p.mu.Lock()
		defer p.mu.Unlock()
		for id, val := range p.keys {
			if p.active[id] && val == tok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeMeshAuthProvider) Kind() string { return "mesh-agent-key-test" }
func (p *fakeMeshAuthProvider) Capabilities() prot.Capabilities {
	return prot.Capabilities{DualKey: true}
}

func (p *fakeMeshAuthProvider) Issue(_ context.Context, _ prot.IssueRequest) (prot.Issued, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.nextVals) == 0 {
		return prot.Issued{}, errors.New("no test keys left")
	}
	val := p.nextVals[0]
	p.nextVals = p.nextVals[1:]
	id := uuid.NewString()
	p.keys[id] = val
	p.active[id] = true
	p.issued = append(p.issued, id)
	return prot.Issued{KeyID: id, Value: secret.New([]byte(val))}, nil
}

func (p *fakeMeshAuthProvider) Check(_ context.Context, id string) (prot.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return prot.Status{Active: p.active[id]}, nil
}

func (p *fakeMeshAuthProvider) Current(_ context.Context, _ string) (string, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, ok := range p.active {
		if ok {
			return id, true, nil
		}
	}
	return "", false, nil
}

func (p *fakeMeshAuthProvider) Revoke(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[id] = false
	p.revoked = append(p.revoked, id)
	return nil
}

func (p *fakeMeshAuthProvider) checkAuth(t *testing.T, keyVal string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, p.srv.URL+"/auth-check", nil)
	must(t, err)
	req.Header.Set("Authorization", "Bearer "+keyVal)
	resp, err := p.srv.Client().Do(req)
	must(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// ledger returns, in issue order, the key ids the backend issued, the ids
// active now (sorted) and the set it was asked to revoke, so a step proves a
// key it calls rolled back was really issued, not merely never known.
func (p *fakeMeshAuthProvider) ledger() (issued, active []string, revoked map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	issued = slices.Clone(p.issued)
	for id, ok := range p.active {
		if ok {
			active = append(active, id)
		}
	}
	slices.Sort(active)
	revoked = map[string]bool{}
	for _, id := range p.revoked {
		revoked[id] = true
	}
	return issued, active, revoked
}

// TestYAMLRotationE2E proves end-to-end rotation of two yaml-scalar carriers
// (a YAML config with comments and a neighboring secret, plus a JSON agent
// list with a [name=Alpha] selector and a neighboring agent) using a real
// PostgreSQL database, in-process keep-server, the real keep-runner loop,
// and a fake dual-key Mesh provider starting from a legacy "primary" key.
func TestYAMLRotationE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	pool := scratchPool(t, ctx)
	f := newMeshFixtureOn(t, pool, false)

	// Rule 1 canaries: positive control before touching any surface.
	cPrimary := canary.New()
	cV2 := canary.New()
	cV3 := canary.New()
	cNeighborYAML := canary.New()
	cNeighborJSON := canary.New()

	primaryVal := cPrimary.Value(1)
	v2Val := cV2.Value(1)
	v3Val := cV3.Value(1)
	neighborYAMLVal := cNeighborYAML.Value(1)
	neighborJSONVal := cNeighborJSON.Value(1)

	allCanaries := []struct {
		name string
		c    canary.Canary
		val  string
	}{
		{"primary", cPrimary, primaryVal},
		{"v2", cV2, v2Val},
		{"v3", cV3, v3Val},
		{"neighbor-yaml", cNeighborYAML, neighborYAMLVal},
		{"neighbor-json", cNeighborJSON, neighborJSONVal},
	}
	for _, tc := range allCanaries {
		if !tc.c.In("probe-" + tc.val) {
			t.Fatalf("canary detector positive control failed for %s", tc.name)
		}
	}

	// Stand directory with real 0700/0600 permissions and symlinks resolved
	// (macOS /var -> /private/var).
	rootDir, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	must(t, os.Chown(rootDir, -1, unix.Getegid()))

	carrierDir := filepath.Join(rootDir, "carriers")
	must(t, os.Mkdir(carrierDir, 0o700))
	must(t, os.Chown(carrierDir, -1, unix.Getegid()))

	readCarrier := func(t *testing.T, p string) []byte {
		t.Helper()
		b, err := os.ReadFile(p) //nolint:gosec // G304: test temp fixture path created under t.TempDir()
		must(t, err)
		return b
	}

	yamlPath := filepath.Join(carrierDir, "config.yaml")
	jsonPath := filepath.Join(carrierDir, "feeder-agents.json")
	const (
		yamlField = "mcp_servers.evc-mesh.env.MESH_AGENT_KEY"
		jsonField = "agents[name=Alpha].mesh_agent_key"
		hostName  = "alpha-host.example.test"
	)

	initialYAML := []byte("# Agent MCP configuration\n" +
		"mcp_servers:\n" +
		"  evc-mesh:\n" +
		"    env:\n" +
		"      # Keep neighbor token untouched\n" +
		"      NEIGHBOR_TOKEN: \"" + neighborYAMLVal + "\"\n" +
		"      MESH_AGENT_KEY: \"" + primaryVal + "\"\n")
	initialJSON := []byte(`{"agents":[{"name":"Other","mesh_agent_key":"` + neighborJSONVal + `"},{"name":"Alpha","mesh_agent_key":"` + primaryVal + `"}]}` + "\n")
	must(t, os.WriteFile(yamlPath, initialYAML, 0o600))
	must(t, os.WriteFile(jsonPath, initialJSON, 0o600))

	// Catalog store, prod secret, and initial version v1 ("1").
	cat := catalog.New(pool)
	scope := tenancy.Org(f.org.ID)
	st, err := cat.CreateStore(ctx, f.org.ID, "builtin", "yaml-rot-store", scope)
	must(t, err)
	_, err = cat.CreateStoreBinding(ctx, f.org.ID, scope, st.ID)
	must(t, err)
	ref, err := cat.CreateRef(ctx, catalog.CreateRefInput{
		Org:         f.org.ID,
		Scope:       scope,
		Name:        "alpha-mesh-key",
		Class:       "prod",
		Type:        "generic",
		ProviderRef: "builtin://default/alpha-mesh-key",
		StoreID:     st.ID,
	})
	must(t, err)

	prov := f.local.Provider(f.org.ID.String(), "", "", "")
	initSecret := secret.New([]byte(primaryVal))
	meta1, err := prov.Write(ctx, provider.Ref{Path: ref.ProviderRef}, initSecret)
	must(t, err)
	fpKey, err := prov.FingerprintKey(ctx)
	must(t, err)
	fp1, err := fingerprint.Compute(fpKey, initSecret)
	fpKey.Wipe()
	initSecret.Wipe()
	must(t, err)
	_, err = cat.AddVersion(ctx, f.org.ID, ref.ID, meta1.Version, fp1, len(primaryVal))
	must(t, err)

	// Second human admin to approve prod requests (distinct from requester admin).
	var adminID uuid.UUID
	must(t, pool.QueryRow(ctx, `SELECT id FROM users WHERE org_id=$1 AND email='admin@example.test'`, f.org.ID).Scan(&adminID))
	approverID := uuid.New()
	_, err = pool.Exec(ctx, `INSERT INTO users(id,org_id,email) VALUES($1,$2,'approver@example.test')`, approverID, f.org.ID)
	must(t, err)

	// Enrolled runner with real X25519 delivery key and non-shared UID.
	delivery, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	runnerID := uuid.New()
	uidShared := false
	reg := registry.NewRepo(pool)
	must(t, reg.CreateEnrolled(ctx, f.org.ID, runnerID, hostName, "1", time.Now().Add(time.Hour), registry.Enrollment{
		HPKEPublicKey: delivery.PublicKey().Bytes(),
		HostAttrs:     &enrolltoken.HostAttrs{UIDShared: &uidShared},
	}))
	pki := orgpki.NewRepoFromLocal(pool, f.local)
	bundle, err := pki.Ensure(ctx, f.org.ID)
	must(t, err)

	// Server services and router.
	var serverLogBuf syncBuf
	serverLogger := obs.New(&serverLogBuf)
	journal := audit.NewJournal(pool).WithLogger(serverLogger)
	depRepo := deployment.NewRepo(pool, journal)
	carSvc := carriers.NewService(pool)

	// Fake Mesh provider bound to ref.ID: v2 for Step 4, v3 for Step 5 rollback.
	// Step 1 rotation fails in deploy before issuing or rolls back; give an extra key
	// so Step 1's failed run (if it issues before deploy_failed) has its own canary.
	cStep1Fail := canary.New()
	step1FailVal := cStep1Fail.Value(1)
	if !cStep1Fail.In("probe-" + step1FailVal) {
		t.Fatal("canary detector positive control failed for step1-fail")
	}
	// Step 3 rotates once more before the carriers are promoted: its key is
	// issued and must be rolled back, so it gets a canary of its own.
	cStep3Fail := canary.New()
	step3FailVal := cStep3Fail.Value(1)
	if !cStep3Fail.In("probe-" + step3FailVal) {
		t.Fatal("canary detector positive control failed for step3-fail")
	}
	allCanaries = append(allCanaries, struct {
		name string
		c    canary.Canary
		val  string
	}{"step1-fail", cStep1Fail, step1FailVal}, struct {
		name string
		c    canary.Canary
		val  string
	}{"step3-fail", cStep3Fail, step3FailVal})

	meshProv := newFakeMeshAuthProvider(t, primaryVal, step1FailVal, step3FailVal, v2Val, v3Val)
	// assertKeys: the backend issued exactly wantIssued keys so far (one per
	// rotation that reached Issue, in the order step1-fail, step3-fail, v2, v3)
	// and exactly one key is active: issue index wantActive, or -1 for the
	// legacy primary.
	assertKeys := func(t *testing.T, step string, wantIssued, wantActive int) {
		t.Helper()
		issued, active, _ := meshProv.ledger()
		if len(issued) != wantIssued {
			t.Fatalf("%s backend issued %d keys, want %d", step, len(issued), wantIssued)
		}
		want := meshProv.primaryID
		if wantActive >= 0 {
			want = issued[wantActive]
		}
		if len(active) != 1 || active[0] != want {
			t.Fatalf("%s backend has %d active keys, want exactly key #%d", step, len(active), wantActive)
		}
	}
	rotSvc := newRotationsFrom(nil, func(_ context.Context, _, id uuid.UUID) (prot.RotationProvider, bool, error) {
		if id != ref.ID {
			return nil, false, nil
		}
		return meshProv, true, nil
	}, pool, f.local, depRepo, carSvc, serverLogger)
	t.Cleanup(func() {
		if w, ok := rotSvc.(interface{ Wait() }); ok {
			w.Wait()
		}
	})

	gate := gateSource{dep: depRepo, rot: rotSvc, car: carSvc}
	dis := dispatch.New(pool, journal, pki, f.local)
	router := api.NewRouter(serverLogger, pool, api.Deps{
		Deployments: depRepo,
		Carriers:    carSvc,
		Rotations:   rotSvc,
		Catalog:     api.CatalogLimit{PerMinute: 100000, Burst: 100000},
	})

	// Real keep-runner loop wired over dispatch.Service.
	var runnerLogBuf syncBuf
	runnerLogger := obs.New(&runnerLogBuf)
	outboxDir := filepath.Join(rootDir, "outbox")
	ob, err := loop.OpenOutbox(outboxDir)
	must(t, err)
	principal := mtls.Principal{OrgID: f.org.ID, RunnerID: runnerID, Serial: "1"}
	// The on-disk replay journal, as keep-runner keeps it: it lands under the
	// stand root, so the step 6 file scan covers it too.
	runnerJournal, err := runnerproto.OpenFileJournal(filepath.Join(rootDir, "replay.journal"), time.Now())
	must(t, err)
	t.Cleanup(func() { _ = runnerJournal.Close() })
	trustedKeys := runnerproto.TrustedKeys{bundle.SignKeyID: bundle.SignPubKey}
	runnerMe := runnerproto.Identity{OrgID: f.org.ID.String(), RunnerID: runnerID.String()}

	var wireBuf syncBuf
	var runnerCancel context.CancelFunc
	var runnerDone chan struct{}
	stopRunner := func() {
		if runnerCancel != nil {
			runnerCancel()
			<-runnerDone
			runnerCancel = nil
		}
	}
	startRunner := func(t *testing.T, pol runnerproto.HostPolicy) {
		t.Helper()
		stopRunner()
		must(t, pol.Validate())
		rctx, rcancel := context.WithCancel(ctx)
		done := make(chan struct{})
		r := &loop.Runner{
			Transport: &dispatchTransport{dis: dis, principal: principal, capture: &wireBuf},
			Me:        runnerMe,
			Keys:      trustedKeys,
			Policy:    pol,
			Journal:   runnerJournal,
			Limiter:   runnerproto.NewLimiter(pol),
			Delivery:  delivery,
			Outbox:    ob,
			Deploy:    deploy.Deps{Log: runnerLogger},
			Log:       runnerLogger,
		}
		go func() {
			defer close(done)
			defer rcancel()
			_ = r.Run(rctx)
		}()
		runnerCancel, runnerDone = rcancel, done
	}
	t.Cleanup(stopRunner)

	// HTTP helper: every response (body and headers) is scanned for every
	// canary as it arrives and kept for the step 6 scan. A failure names the
	// call and the canary, never the body.
	var seenHTTP []string
	doHTTP := func(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			must(t, err)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+f.admin)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var b strings.Builder
		b.WriteString(rec.Body.String())
		for k, v := range rec.Header() {
			b.WriteString(k + ":" + strings.Join(v, ","))
		}
		got := b.String()
		for _, tc := range allCanaries {
			if tc.c.In(got) {
				t.Fatalf("Rule 1 violation: canary %q in the response to %s %s (status %d)", tc.name, method, path, rec.Code)
			}
		}
		seenHTTP = append(seenHTTP, got)
		return rec
	}

	approve := func(t *testing.T, approvalID string) {
		t.Helper()
		aid, err := uuid.Parse(approvalID)
		must(t, err)
		a, err := gate.GetApproval(ctx, f.org.ID, aid)
		must(t, err)
		res, err := gate.Decide(ctx, deployment.DecideInput{
			OrgID:          f.org.ID,
			ApprovalID:     aid,
			ApproverID:     approverID,
			ApproverIsUser: true,
			Approve:        true,
			Reason:         "e2e test approval",
			BindingHash:    a.BindingHash,
		})
		must(t, err)
		if res.Status != "approved" {
			t.Fatalf("approval %s status=%q, want approved", approvalID, res.Status)
		}
	}

	carriersBase := fmt.Sprintf("/orgs/%s/secrets/%s/carriers", f.org.ID, ref.ID)
	rotateBase := fmt.Sprintf("/orgs/%s/secrets/%s/rotate", f.org.ID, ref.ID)

	pollRotate := func(t *testing.T, runID string) api.RotateResult {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			rec := doHTTP(t, http.MethodGet, rotateBase+"/"+runID, nil)
			if rec.Code == http.StatusOK {
				var out api.RotateResult
				must(t, json.Unmarshal(rec.Body.Bytes(), &out))
				return out
			}
			if rec.Code != http.StatusAccepted {
				t.Fatalf("GET rotate/%s: status=%d class=%s", runID, rec.Code, errClass(rec))
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("rotation %s did not finish", runID)
		return api.RotateResult{}
	}

	pollDeploy := func(t *testing.T, reqID string) api.DeployResult {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			rec := doHTTP(t, http.MethodGet, "/v1/deployments/"+reqID, nil)
			if rec.Code == http.StatusOK {
				var out api.DeployResult
				must(t, json.Unmarshal(rec.Body.Bytes(), &out))
				return out
			}
			if rec.Code != http.StatusAccepted {
				t.Fatalf("GET /v1/deployments/%s: status=%d class=%s", reqID, rec.Code, errClass(rec))
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("deployment %s did not finish", reqID)
		return api.DeployResult{}
	}

	pollAdopt := func(t *testing.T, reqID string) api.CarrierAdoptionResult {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			rec := doHTTP(t, http.MethodGet, carriersBase+"/adopt/"+reqID, nil)
			if rec.Code == http.StatusOK {
				var out api.CarrierAdoptionResult
				must(t, json.Unmarshal(rec.Body.Bytes(), &out))
				return out
			}
			if rec.Code != http.StatusAccepted {
				t.Fatalf("GET adopt/%s: status=%d class=%s", reqID, rec.Code, errClass(rec))
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("adoption %s did not finish", reqID)
		return api.CarrierAdoptionResult{}
	}

	pollVerify := func(t *testing.T, reqID string) api.CarrierVerifyResult {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			rec := doHTTP(t, http.MethodGet, carriersBase+"/verify/"+reqID, nil)
			if rec.Code == http.StatusOK {
				var out api.CarrierVerifyResult
				must(t, json.Unmarshal(rec.Body.Bytes(), &out))
				return out
			}
			if rec.Code != http.StatusAccepted {
				t.Fatalf("GET verify/%s: status=%d class=%s", reqID, rec.Code, errClass(rec))
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("verify %s did not finish", reqID)
		return api.CarrierVerifyResult{}
	}

	basePolicy := func(allowWrite bool) runnerproto.HostPolicy {
		return runnerproto.HostPolicy{
			Version:           1,
			MaxDeploysPerHour: 100,
			Targets: []runnerproto.TargetRule{{
				Kind:         runnerproto.TargetYAMLScalar,
				PathPrefixes: []string{carrierDir},
				Fields:       []string{yamlField, jsonField},
				AllowWrite:   allowWrite,
			}},
			AdoptionTargets: []runnerproto.AdoptionTarget{
				{Path: yamlPath, Field: yamlField},
				{Path: jsonPath, Field: jsonField},
			},
		}
	}

	// =========================================================================
	// Step 1: adopt both carriers + red control rotation before promotion
	// =========================================================================
	var rev deployment.PolicyChangeResult
	if !t.Run("step1_adopt_and_red_control_before_promotion", func(t *testing.T) {
		var err error
		rev, err = depRepo.SetPolicy(ctx, deployment.PolicyChange{
			OrgID:          f.org.ID,
			ExpectRevision: -1,
			Actor:          audit.Actor{Type: audit.ActorUser, ID: adminID.String(), Via: audit.ViaAPI},
			Policy: deployment.Policy{
				AdoptionRules: []deployment.AdoptionRule{
					{SecretID: ref.ID, RunnerID: runnerID, Kind: runnerproto.TargetYAMLScalar, Path: yamlPath, Field: yamlField},
					{SecretID: ref.ID, RunnerID: runnerID, Kind: runnerproto.TargetYAMLScalar, Path: jsonPath, Field: jsonField},
				},
			},
		})
		must(t, err)

		startRunner(t, basePolicy(false))

		for _, item := range []struct {
			reqID string
			path  string
			field string
		}{
			{"adopt-yaml-1", yamlPath, yamlField},
			{"adopt-json-1", jsonPath, jsonField},
		} {
			rec := doHTTP(t, http.MethodPost, carriersBase+"/adopt", map[string]any{
				"request_id": item.reqID,
				"runner_id":  runnerID.String(),
				"target": map[string]string{
					"kind":  string(runnerproto.TargetYAMLScalar),
					"path":  item.path,
					"field": item.field,
				},
			})
			if rec.Code != http.StatusAccepted {
				t.Fatalf("step 1 adopt %s: status=%d class=%s", item.reqID, rec.Code, errClass(rec))
			}
			var submitted api.CarrierAdoptionResult
			must(t, json.Unmarshal(rec.Body.Bytes(), &submitted))
			if submitted.Approval != nil && submitted.Approval.ID != "" {
				approve(t, submitted.Approval.ID)
			}
			done := pollAdopt(t, item.reqID)
			if !done.OK || done.Status != "registered" {
				t.Fatalf("step 1 adopt %s not registered: %s", item.reqID, brief(done))
			}
		}

		var adoptedCarriers []api.Carrier
		rec := doHTTP(t, http.MethodGet, carriersBase, nil)
		must(t, json.Unmarshal(rec.Body.Bytes(), &adoptedCarriers))
		if rec.Code != http.StatusOK || len(adoptedCarriers) != 2 {
			t.Fatalf("step 1 GET carriers: status=%d len=%d", rec.Code, len(adoptedCarriers))
		}
		for _, c := range adoptedCarriers {
			if c.Provenance != "adoption" || c.Status != "registered" || !c.FingerprintMatch {
				t.Fatalf("step 1 unexpected adopted carrier: %s", brief(c))
			}
		}

		// Attempt rotation before promotion -> must fail with ok=false, deploy_failed.
		rec = doHTTP(t, http.MethodPost, rotateBase, map[string]string{"mode": "generate"})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("step 1 rotate submit: status=%d class=%s", rec.Code, errClass(rec))
		}
		var rot1Start api.RotateResult
		must(t, json.Unmarshal(rec.Body.Bytes(), &rot1Start))
		if rot1Start.Approval == nil || rot1Start.Approval.ID == "" {
			t.Fatalf("step 1 prod rotate expected approval, got %s", brief(rot1Start))
		}
		approve(t, rot1Start.Approval.ID)
		rot1 := pollRotate(t, rot1Start.RequestID)
		if rot1.OK || rot1.ErrorClass != "deploy_failed" {
			t.Fatalf("step 1 red control failed: want ok=false deploy_failed, got %s", brief(rot1))
		}
		// Files on disk byte-for-byte unchanged, legacy primary key still active.
		gotYAML := readCarrier(t, yamlPath)
		gotJSON := readCarrier(t, jsonPath)
		if !bytes.Equal(gotYAML, initialYAML) || !bytes.Equal(gotJSON, initialJSON) {
			t.Fatal("step 1 red control modified carrier files on disk")
		}
		if code := meshProv.checkAuth(t, primaryVal); code != http.StatusOK {
			t.Fatalf("step 1 primary key status=%d, want 200", code)
		}
		if code := meshProv.checkAuth(t, step1FailVal); code != http.StatusUnauthorized {
			t.Fatalf("step 1 rolled-back key status=%d, want 401", code)
		}
		assertKeys(t, "step 1", 1, -1)
	}) {
		t.FailNow()
	}

	// =========================================================================
	// Step 2: red control allow_write: false -> runner refuses with policy_denied
	// =========================================================================
	if !t.Run("step2_red_control_allow_write_false", func(t *testing.T) {
		var err error
		rev, err = depRepo.SetPolicy(ctx, deployment.PolicyChange{
			OrgID:          f.org.ID,
			ExpectRevision: rev.Revision,
			Actor:          audit.Actor{Type: audit.ActorUser, ID: adminID.String(), Via: audit.ViaAPI},
			Policy: deployment.Policy{
				Rules: []deployment.Rule{{
					SecretID:   ref.ID,
					RunnerID:   runnerID.String(),
					Kind:       runnerproto.TargetYAMLScalar,
					PathPrefix: carrierDir,
				}},
				AdoptionRules: []deployment.AdoptionRule{
					{SecretID: ref.ID, RunnerID: runnerID, Kind: runnerproto.TargetYAMLScalar, Path: yamlPath, Field: yamlField},
					{SecretID: ref.ID, RunnerID: runnerID, Kind: runnerproto.TargetYAMLScalar, Path: jsonPath, Field: jsonField},
				},
			},
		})
		must(t, err)

		// Mode 0640 keeps this target's approval apart from step 3's 0600
		// targets: a prod approval is bound to the whole target, and the host
		// policy refusal below does not look at the mode.
		rec := doHTTP(t, http.MethodPost, "/v1/deployments", map[string]any{
			"request_id": "deploy-denied-no-allow-write",
			"secret":     ref.Name,
			"runner_id":  runnerID.String(),
			"target": map[string]any{
				"kind":  string(runnerproto.TargetYAMLScalar),
				"path":  yamlPath,
				"field": yamlField,
				"mode":  "0640",
				"uid":   os.Geteuid(),
				"gid":   os.Getegid(),
			},
		})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("step 2 deploy submit: status=%d class=%s", rec.Code, errClass(rec))
		}
		var depDeniedStart api.DeployResult
		must(t, json.Unmarshal(rec.Body.Bytes(), &depDeniedStart))
		if depDeniedStart.Approval == nil || depDeniedStart.Approval.ID == "" {
			t.Fatalf("step 2 prod deploy expected approval, got %s", brief(depDeniedStart))
		}
		approve(t, depDeniedStart.Approval.ID)
		depDenied := pollDeploy(t, "deploy-denied-no-allow-write")
		if depDenied.OK || depDenied.ErrorClass != string(runnerproto.ErrClassPolicyDenied) {
			t.Fatalf("step 2 red control failed: want ok=false policy_denied, got %s", brief(depDenied))
		}
		gotYAML := readCarrier(t, yamlPath)
		gotJSON := readCarrier(t, jsonPath)
		if !bytes.Equal(gotYAML, initialYAML) || !bytes.Equal(gotJSON, initialJSON) {
			t.Fatal("step 2 denied deploy modified carrier files on disk")
		}
	}) {
		t.FailNow()
	}

	// =========================================================================
	// Step 3: promotion adoption -> deployment (allow_write: true)
	// =========================================================================
	if !t.Run("step3_promotion_adoption_to_deployment", func(t *testing.T) {
		startRunner(t, basePolicy(true))

		promote := []struct {
			reqID string
			path  string
			field string
		}{
			{"promote-yaml-v1", yamlPath, yamlField},
			{"promote-json-v1", jsonPath, jsonField},
		}
		for _, item := range promote {
			rec := doHTTP(t, http.MethodPost, "/v1/deployments", map[string]any{
				"request_id": item.reqID,
				"secret":     ref.Name,
				"runner_id":  runnerID.String(),
				"target": map[string]any{
					"kind":  string(runnerproto.TargetYAMLScalar),
					"path":  item.path,
					"field": item.field,
					"mode":  "0600",
					"uid":   os.Geteuid(),
					"gid":   os.Getegid(),
				},
			})
			if rec.Code != http.StatusAccepted {
				t.Fatalf("step 3 deploy %s: status=%d class=%s", item.reqID, rec.Code, errClass(rec))
			}
			var depStart api.DeployResult
			must(t, json.Unmarshal(rec.Body.Bytes(), &depStart))
			if depStart.Approval == nil || depStart.Approval.ID == "" {
				t.Fatalf("step 3 deploy %s expected approval, got %s", item.reqID, brief(depStart))
			}
			approve(t, depStart.Approval.ID)
			depRes := pollDeploy(t, item.reqID)
			if !depRes.OK || depRes.Version != meta1.Version || depRes.Fingerprint != fp1 {
				t.Fatalf("step 3 deploy %s failed: %s", item.reqID, brief(depRes))
			}
		}

		// Red control for the provenance guard alone: both destinations now
		// have a completed, approved deployment, the host allows the write and
		// a deployment rule admits it, yet the carriers are still adopted
		// (provenance=adoption). Rotation must refuse to write them.
		var stillAdopted []api.Carrier
		rec := doHTTP(t, http.MethodGet, carriersBase, nil)
		must(t, json.Unmarshal(rec.Body.Bytes(), &stillAdopted))
		if rec.Code != http.StatusOK || len(stillAdopted) != 2 {
			t.Fatalf("step 3 GET carriers before registration: status=%d len=%d", rec.Code, len(stillAdopted))
		}
		for _, c := range stillAdopted {
			if c.Provenance != "adoption" {
				t.Fatalf("step 3 carrier promoted by deployment alone: %s", brief(c))
			}
		}
		yamlDelivered := readCarrier(t, yamlPath)
		jsonDelivered := readCarrier(t, jsonPath)
		rec = doHTTP(t, http.MethodPost, rotateBase, map[string]string{"mode": "generate"})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("step 3 rotate submit: status=%d class=%s", rec.Code, errClass(rec))
		}
		var rotWindowStart api.RotateResult
		must(t, json.Unmarshal(rec.Body.Bytes(), &rotWindowStart))
		if rotWindowStart.Approval == nil || rotWindowStart.Approval.ID == "" {
			t.Fatalf("step 3 prod rotate expected approval, got %s", brief(rotWindowStart))
		}
		approve(t, rotWindowStart.Approval.ID)
		rotWindow := pollRotate(t, rotWindowStart.RequestID)
		if rotWindow.OK || rotWindow.ErrorClass != "deploy_failed" {
			t.Fatalf("step 3 red control failed: rotation of adopted carriers want ok=false deploy_failed, got %s", brief(rotWindow))
		}
		if !bytes.Equal(readCarrier(t, yamlPath), yamlDelivered) || !bytes.Equal(readCarrier(t, jsonPath), jsonDelivered) {
			t.Fatal("step 3 rotation wrote an adopted carrier")
		}
		if code := meshProv.checkAuth(t, primaryVal); code != http.StatusOK {
			t.Fatalf("step 3 primary key status=%d, want 200", code)
		}
		if code := meshProv.checkAuth(t, step3FailVal); code != http.StatusUnauthorized {
			t.Fatalf("step 3 rolled-back key status=%d, want 401", code)
		}
		assertKeys(t, "step 3", 2, -1)

		for _, item := range promote {
			regRec := doHTTP(t, http.MethodPost, carriersBase, map[string]any{
				"version":      meta1.Version,
				"host":         hostName,
				"target_kind":  string(runnerproto.TargetYAMLScalar),
				"target_path":  item.path,
				"target_field": item.field,
			})
			if regRec.Code != http.StatusCreated {
				t.Fatalf("step 3 register carrier %s: status=%d class=%s", item.reqID, regRec.Code, errClass(regRec))
			}
		}

		var promotedCarriers []api.Carrier
		rec = doHTTP(t, http.MethodGet, carriersBase, nil)
		must(t, json.Unmarshal(rec.Body.Bytes(), &promotedCarriers))
		if rec.Code != http.StatusOK || len(promotedCarriers) != 2 {
			t.Fatalf("step 3 GET carriers: status=%d len=%d", rec.Code, len(promotedCarriers))
		}
		for _, c := range promotedCarriers {
			if c.Provenance != "deployment" || c.Status != "registered" || !c.FingerprintMatch {
				t.Fatalf("step 3 carrier not promoted: %s", brief(c))
			}
		}
	}) {
		t.FailNow()
	}

	// =========================================================================
	// Step 4: green one-command rotation
	// =========================================================================
	if !t.Run("step4_green_rotation_and_format_preservation", func(t *testing.T) {
		rec := doHTTP(t, http.MethodPost, rotateBase, map[string]string{"mode": "generate"})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("step 4 rotate submit: status=%d class=%s", rec.Code, errClass(rec))
		}
		var rot2Start api.RotateResult
		must(t, json.Unmarshal(rec.Body.Bytes(), &rot2Start))
		if rot2Start.Approval == nil || rot2Start.Approval.ID == "" {
			t.Fatalf("step 4 prod rotate expected approval, got %s", brief(rot2Start))
		}
		approve(t, rot2Start.Approval.ID)
		rot2 := pollRotate(t, rot2Start.RequestID)
		if !rot2.OK || rot2.ErrorClass != "" || len(rot2.Carriers) != 2 {
			t.Fatalf("step 4 rotation failed: %s", brief(rot2))
		}
		assertKeys(t, "step 4", 3, 2)
		for _, c := range rot2.Carriers {
			if c.Phase != "verify" || c.State != "ok" {
				t.Fatalf("step 4 carrier not verified ok: %s", brief(c))
			}
		}

		// Independent verify_carriers check for the new version.
		rec = doHTTP(t, http.MethodPost, carriersBase+"/verify", map[string]string{"request_id": "verify-after-rot2"})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("step 4 verify submit: status=%d class=%s", rec.Code, errClass(rec))
		}
		vReport := pollVerify(t, "verify-after-rot2")
		if !vReport.OK || len(vReport.Carriers) != 2 {
			t.Fatalf("step 4 verify report failed: %s", brief(vReport))
		}
		for _, c := range vReport.Carriers {
			if c.Status != "match" || c.FingerprintMatch == nil || !*c.FingerprintMatch {
				t.Fatalf("step 4 verify carrier mismatch: %s", brief(c))
			}
		}

		// Check YAML file: comments and neighbor secret preserved, key updated to v2.
		yamlAfterV2 := readCarrier(t, yamlPath)
		if !bytes.Contains(yamlAfterV2, []byte("# Agent MCP configuration")) ||
			!bytes.Contains(yamlAfterV2, []byte("# Keep neighbor token untouched")) ||
			!bytes.Contains(yamlAfterV2, []byte(neighborYAMLVal)) ||
			!bytes.Contains(yamlAfterV2, []byte(v2Val)) ||
			bytes.Contains(yamlAfterV2, []byte(primaryVal)) {
			t.Fatal("step 4 config.yaml did not preserve comments/neighbor or update key to v2")
		}

		// Check JSON file: valid JSON, Other agent untouched, Alpha updated to v2.
		jsonAfterV2 := readCarrier(t, jsonPath)
		if !json.Valid(jsonAfterV2) {
			t.Fatal("step 4 feeder-agents.json is not valid JSON after rotation")
		}
		var parsedAgents struct {
			Agents []struct {
				Name         string `json:"name"`
				MeshAgentKey string `json:"mesh_agent_key"`
			} `json:"agents"`
		}
		must(t, json.Unmarshal(jsonAfterV2, &parsedAgents))
		if len(parsedAgents.Agents) != 2 ||
			parsedAgents.Agents[0].Name != "Other" || parsedAgents.Agents[0].MeshAgentKey != neighborJSONVal ||
			parsedAgents.Agents[1].Name != "Alpha" || parsedAgents.Agents[1].MeshAgentKey != v2Val {
			t.Fatal("step 4 feeder-agents.json did not preserve Other or update Alpha to v2")
		}

		// Check fake Mesh auth: old primary revoked (401), new v2 key active (200).
		if code := meshProv.checkAuth(t, primaryVal); code != http.StatusUnauthorized {
			t.Fatalf("step 4 old primary key status=%d, want 401", code)
		}
		if code := meshProv.checkAuth(t, v2Val); code != http.StatusOK {
			t.Fatalf("step 4 new v2 key status=%d, want 200", code)
		}
	}) {
		t.FailNow()
	}

	// =========================================================================
	// Step 5: rollback when 2nd carrier fails
	// =========================================================================
	if !t.Run("step5_rollback_on_second_carrier_failure", func(t *testing.T) {
		// Break feeder-agents.json so selector [name=Alpha] no longer matches (missing scalar).
		brokenJSON := []byte(`{"agents":[{"name":"Other","mesh_agent_key":"` + neighborJSONVal + `"}]}` + "\n")
		must(t, os.WriteFile(jsonPath, brokenJSON, 0o600))

		rec := doHTTP(t, http.MethodPost, rotateBase, map[string]string{"mode": "generate"})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("step 5 rotate submit: status=%d class=%s", rec.Code, errClass(rec))
		}
		var rot3Start api.RotateResult
		must(t, json.Unmarshal(rec.Body.Bytes(), &rot3Start))
		if rot3Start.Approval == nil || rot3Start.Approval.ID == "" {
			t.Fatalf("step 5 prod rotate expected approval, got %s", brief(rot3Start))
		}
		approve(t, rot3Start.Approval.ID)
		rot3 := pollRotate(t, rot3Start.RequestID)
		if rot3.OK || rot3.ErrorClass != "deploy_failed" {
			t.Fatalf("step 5 failed rotation: want ok=false deploy_failed, got %s", brief(rot3))
		}

		// The incident belongs to this run: read its own result, not the log,
		// which already holds the incidents of the refused runs of steps 1 and 3.
		for end := time.Now().Add(10 * time.Second); !rot3.IncidentOpened && time.Now().Before(end); time.Sleep(25 * time.Millisecond) {
			rot3 = pollRotate(t, rot3Start.RequestID)
		}
		if !rot3.IncidentOpened {
			t.Fatal("step 5 expected the failed run to open an incident on rollback")
		}

		// config.yaml must be rolled back to v2 (not stuck on v3), comments & neighbor intact.
		yamlAfterRollback := readCarrier(t, yamlPath)
		if !bytes.Contains(yamlAfterRollback, []byte(v2Val)) ||
			bytes.Contains(yamlAfterRollback, []byte(v3Val)) ||
			!bytes.Contains(yamlAfterRollback, []byte(neighborYAMLVal)) ||
			!bytes.Contains(yamlAfterRollback, []byte("# Agent MCP configuration")) {
			t.Fatal("step 5 config.yaml was not rolled back to v2 cleanly")
		}
		// Old v2 key stays active (200) and failed v3 key is revoked (401).
		if code := meshProv.checkAuth(t, v2Val); code != http.StatusOK {
			t.Fatalf("step 5 v2 key status=%d, want 200 after rollback", code)
		}
		if code := meshProv.checkAuth(t, v3Val); code != http.StatusUnauthorized {
			t.Fatalf("step 5 failed v3 key status=%d, want 401 after rollback", code)
		}
		assertKeys(t, "step 5", 4, 2)
	}) {
		t.FailNow()
	}

	// =========================================================================
	// Step 6: Rule 1 — 0 leaks across HTTP, audit, DB tables, server & runner logs
	// =========================================================================
	t.Run("step6_zero_leaks_rule1", func(t *testing.T) {
		// Quiesce every writer before reading what it wrote: the runner, the
		// rotation runs still journaling after their result, and the key-level
		// auditor behind the store's logger.
		stopRunner()
		w, ok := rotSvc.(interface{ Wait() })
		if !ok {
			t.Fatal("step 6 rotation service has no Wait: its writers cannot be drained before the scan")
		}
		w.Wait()
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		derr := f.outcomes.Drain(dctx)
		dcancel()
		if derr != nil {
			t.Fatalf("step 6 key-level auditor did not drain before the scan: %v", derr)
		}

		// Every key the canaries stand for was really issued, and exactly the
		// primary and the three failed or superseded keys were revoked: a
		// canary of a key that never existed would make its scan vacuous.
		issued, _, revoked := meshProv.ledger()
		if len(issued) != 4 {
			t.Fatalf("step 6 backend issued %d keys, want 4", len(issued))
		}
		wantRevoked := []string{meshProv.primaryID, issued[0], issued[1], issued[3]}
		if len(revoked) != len(wantRevoked) {
			t.Fatalf("step 6 backend revoked %d keys, want %d", len(revoked), len(wantRevoked))
		}
		for i, id := range wantRevoked {
			if !revoked[id] {
				t.Fatalf("step 6 backend did not revoke expected key #%d", i)
			}
		}

		// The stand holds exactly the two carriers, still 0600: no temporary or
		// backup copy of a value was left behind by the writes or the rollback.
		entries, err := os.ReadDir(carrierDir)
		must(t, err)
		var names []string
		for _, e := range entries {
			info, err := e.Info()
			must(t, err)
			if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
				t.Fatalf("step 6 %s in the carrier directory: mode %v, want a regular 0600 file", e.Name(), info.Mode())
			}
			names = append(names, e.Name())
		}
		if strings.Join(names, ",") != "config.yaml,feeder-agents.json" {
			t.Fatalf("step 6 carrier directory holds %q, want exactly config.yaml and feeder-agents.json", names)
		}

		type surface struct {
			name    string
			data    string
			markers []string // known non-secret content: proves the capture is real
		}
		collect := func(t *testing.T) []surface {
			t.Helper()
			var httpAll strings.Builder
			for _, h := range seenHTTP {
				httpAll.WriteString(h)
			}
			// Every table of the scratch database, not a hand-kept list.
			var tables []string
			rows, err := pool.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename`)
			must(t, err)
			for rows.Next() {
				var tbl string
				must(t, rows.Scan(&tbl))
				tables = append(tables, tbl)
			}
			must(t, rows.Err())
			rows.Close()
			var db strings.Builder
			rowsIn := map[string]int{}
			for _, tbl := range tables {
				rows, err := pool.Query(ctx, `SELECT row_to_json(t)::text FROM `+pgx.Identifier{tbl}.Sanitize()+` t`)
				must(t, err)
				for rows.Next() {
					var row string
					must(t, rows.Scan(&row))
					db.WriteString(row)
					db.WriteByte('\n')
					rowsIn[tbl]++
				}
				must(t, rows.Err())
				rows.Close()
			}
			for _, tbl := range []string{"audit_records", "approval_requests", "carrier_adoption_receipts",
				"carrier_verification_items", "carrier_verifications", "carriers", "deployment_jobs",
				"deployment_requests", "keep_envelope", "rotation_intents", "rotation_keys", "rotation_runs",
				"rotation_steps", "secret_versions"} {
				if rowsIn[tbl] == 0 {
					t.Fatalf("step 6 table %s is empty: the scan would prove nothing about it", tbl)
				}
			}
			// Every file the runner left under the stand root besides the two
			// carriers, which hold values by design (outbox, spool, temp files).
			var files strings.Builder
			must(t, filepath.WalkDir(rootDir, func(p string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() || p == yamlPath || p == jsonPath {
					return err
				}
				b, err := os.ReadFile(p) //nolint:gosec // G304: path under the test's own t.TempDir()
				files.Write(b)
				return err
			}))
			return []surface{
				{"http", httpAll.String(), []string{fp1, "request_id"}},
				{"server-log", string(serverLogBuf.Bytes()), []string{"rotation incident opened"}},
				{"runner-log", string(runnerLogBuf.Bytes()), []string{`"msg":"runner.job"`}},
				{"store-log", f.logbuf.String(), []string{`"msg":"write"`}},
				{"wire", string(wireBuf.Bytes()), []string{bundle.SignKeyID, `"sealed":`, `"ok":true`}},
				{"database", db.String(), []string{fp1}},
				// Results are deleted from the outbox once acknowledged, so
				// this one may be empty; it is scanned all the same.
				{"stand-files", files.String(), nil},
			}
		}

		// Positive control through the same collection: a fresh canary
		// written into one captured surface must be found in the dump.
		planted := canary.New()
		_, _ = serverLogBuf.Write([]byte(planted.Value(1)))
		parts := collect(t)
		// The surfaces the scan must prove are fixed here, apart from
		// collect: emptying, unmarking or dropping one of its entries fails
		// below instead of silently shrinking the scan.
		mustProve := []string{"http", "server-log", "runner-log", "store-log", "wire", "database"}
		byName := map[string]surface{}
		var dump strings.Builder
		for _, sf := range parts {
			byName[sf.name] = sf
			for _, m := range sf.markers {
				if !strings.Contains(sf.data, m) {
					t.Fatalf("step 6 surface %s lacks its known marker: the capture is broken", sf.name)
				}
			}
			dump.WriteString(sf.data)
		}
		for _, name := range mustProve {
			sf, ok := byName[name]
			switch {
			case !ok:
				t.Fatalf("step 6 surface %s is not collected", name)
			case sf.data == "":
				t.Fatalf("step 6 surface %s captured nothing: the scan would prove nothing", name)
			case len(sf.markers) == 0:
				t.Fatalf("step 6 surface %s has no known marker: the capture is unproven", name)
			}
		}
		if !planted.In(dump.String()) {
			t.Fatal("step 6 positive control: a canary planted in the server log is not found in the collected dump")
		}
		for _, sf := range parts {
			for _, tc := range allCanaries {
				if tc.c.In(sf.data) {
					t.Errorf("step 6 Rule 1 violation: canary %q in %s (%d bytes inspected)", tc.name, sf.name, len(sf.data))
				}
			}
		}
	})
}

// errClass is the closed error class of an API error response, for failure
// messages that must not print a response body.
func errClass(rec *httptest.ResponseRecorder) string {
	var e struct {
		ErrorClass string `json:"error_class"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &e) != nil || e.ErrorClass == "" {
		return "-"
	}
	return e.ErrorClass
}

// brief renders an API value for a failure message as a closed allowlist of
// scalar outcome fields (no values, ids or paths), never the whole struct.
func brief(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "-"
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return "-"
	}
	var parts []string
	for _, k := range []string{"ok", "error_class", "status", "state", "phase", "provenance", "fingerprint_match", "incident_opened"} {
		switch x := m[k].(type) {
		case bool:
			parts = append(parts, fmt.Sprintf("%s=%t", k, x))
		case string:
			parts = append(parts, k+"="+x)
		}
	}
	if m["approval"] != nil {
		parts = append(parts, "approval=set")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}
