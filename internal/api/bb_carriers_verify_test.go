package api

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

func TestBBPluginCarrierVerify(t *testing.T) {
	f := newDeployFixture(t, nil)
	logger := obs.New(f.logbuf)
	repo := deployment.NewRepo(f.pool, audit.NewJournal(f.pool).WithLogger(logger))
	f.router = NewRouter(logger, f.pool, Deps{Deployments: repo})
	sponsor := f.mustUser("verify-sponsor")
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, sponsor.ID, tenancy.Org(f.org.ID), string(identity.RoleViewer)); err != nil {
		t.Fatal("grant sponsor read metadata")
	}
	token, p := bbToken(t, f.routeFixture, sponsor.ID, "org:"+f.org.ID.String())
	personal, _ := bbToken(t, f.routeFixture, sponsor.ID, "user:"+sponsor.ID.String())
	path := fmt.Sprintf("/orgs/%s/secrets/%s/carriers/verify", f.org.ID, f.secret.ID)
	foreign := fmt.Sprintf("/orgs/%s/secrets/%s/carriers/verify", uuid.New(), f.secret.ID)
	const requestID = "bb-verify"
	body := map[string]any{"request_id": requestID}
	c := canary.New()
	requireDetector(t, c)
	probes := []canary.Canary{c, canary.Of(token), canary.Of(strings.TrimPrefix(token, "keep_a_"))}
	request := func(method, path, bearer string, body any, status int) CarrierVerifyResult {
		t.Helper()
		rec := f.do(method, path, bearer, body)
		for _, probe := range probes {
			bbNoLeak(t, probe, rec.Body.String(), f.logbuf.String())
			for _, values := range rec.Header() {
				bbNoLeak(t, probe, values...)
			}
		}
		if rec.Code != status {
			t.Fatalf("%s scoped verify: status %d, want %d", method, rec.Code, status)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("verify response is cacheable")
		}
		return decodeVerify(t, rec.Body.Bytes())
	}

	// A planted field in the input and internal-only carrier metadata must
	// stay out of responses, logs, the journal and the durable runner queue.
	bad := f.do(http.MethodPost, path, token, map[string]any{"actor": c.Value(1)})
	for _, probe := range probes {
		bbNoLeak(t, probe, bad.Body.String(), f.logbuf.String())
		for _, values := range bad.Header() {
			bbNoLeak(t, probe, values...)
		}
	}

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate runner key")
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO runners(id,org_id,host,cert_serial,cert_not_after,hpke_public_key)
		VALUES($1,$2,'test-host','serial',$3,$4)`, uuid.New(), f.org.ID, time.Now().Add(time.Hour), key.PublicKey().Bytes()); err != nil {
		t.Fatal("insert runner")
	}
	for kind, field := range map[string]string{"env-file": "DB_PASSWORD", "mcp-config": "mcpServers.test.env.DB_PASSWORD", "file": ""} {
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO carriers
			(id,org_id,secret_id,version,host,target_kind,target_path,target_field,consumer,healthcheck_ref,last_fp,state)
			VALUES(gen_random_uuid(),$1,$2,'7','test-host',$3,'/srv/app/config',$4,$5,$6,'kfp1:k1:abcdefghijklmnop','registered')`,
			f.org.ID, f.secret.ID, kind, field, c.Value(2), c.Value(3)); err != nil {
			t.Fatal("insert carrier")
		}
	}
	for _, result := range []CarrierVerifyResult{
		request(http.MethodPost, path, token, body, http.StatusAccepted),
		request(http.MethodGet, path+"/"+requestID, token, nil, http.StatusAccepted),
		request(http.MethodPost, path, token, body, http.StatusAccepted),
	} {
		if result.RequestID != requestID || result.Version != "7" || result.OK || len(result.Carriers) != 2 {
			t.Fatal("verify report must contain exactly the two eligible pending carriers")
		}
		if result.Carriers[0].Target.Kind != "env-file" || result.Carriers[1].Target.Kind != "mcp-config" {
			t.Fatal("verify report contains an unsupported carrier")
		}
	}
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("spoofed actor accepted: status %d", bad.Code)
	}

	var record, via, actor, sponsorID string
	if err := f.pool.QueryRow(f.ctx, `SELECT row_to_json(a)::text,actor_via,actor_id,actor_sponsor_id FROM audit_records a
		WHERE org_id=$1 AND request_id=$2 AND action='carrier.verify'`, f.org.ID.String(), requestID).Scan(&record, &via, &actor, &sponsorID); err != nil {
		t.Fatal("missing verification audit")
	}
	if via != "bb-plugin" || actor != p.ID.String() || sponsorID != sponsor.ID.String() {
		t.Fatal("verify provenance must come from the authenticated token")
	}
	if !strings.Contains(f.logbuf.String(), "audit record appended") {
		t.Fatal("audit log capture has no verification event")
	}
	var payloads [][]byte
	var events string
	if err := f.pool.QueryRow(f.ctx, `SELECT array_agg(j.job_payload), coalesce(json_agg(to_jsonb(j) || jsonb_build_object('target',r.target))::text,'')
		FROM deployment_jobs j JOIN deployment_requests r ON (r.org_id,r.id)=(j.org_id,j.deployment_request_id)
		WHERE j.org_id=$1 AND j.action='verify'`, f.org.ID).Scan(&payloads, &events); err != nil || len(payloads) != 2 {
		t.Fatal("runner queue must contain exactly two verify jobs after a retry")
	}
	for _, probe := range probes {
		bbNoLeak(t, probe, record, events, f.logbuf.String())
	}

	check := func(method, path, bearer string, body any, status int) {
		t.Helper()
		if got := f.do(method, path, bearer, body); got.Code != status {
			t.Fatalf("%s verify boundary: status %d, want %d", method, got.Code, status)
		}
	}
	check(http.MethodPost, "/v1/carriers/verify", token, map[string]any{"secret": "db-password"}, http.StatusForbidden)
	for _, probe := range []struct {
		path, token string
		status      int
	}{
		{foreign, token, http.StatusNotFound},
		{path, personal, http.StatusNotFound},
	} {
		check(http.MethodPost, probe.path, probe.token, body, probe.status)
		check(http.MethodGet, probe.path+"/"+requestID, probe.token, nil, probe.status)
	}

	// The ordinary API still checks file carriers. Profile GET must not
	// publish unsupported carriers from a pre-existing, unfiltered request.
	const ordinary = "ordinary-verify"
	legacy := f.do(http.MethodPost, path, f.bearer, map[string]any{"request_id": ordinary})
	if legacy.Code != http.StatusAccepted || len(decodeVerify(t, legacy.Body.Bytes()).Carriers) != 3 {
		t.Fatal("ordinary verify lost its unfiltered behavior")
	}
	if out := request(http.MethodGet, path+"/"+ordinary, token, nil, http.StatusAccepted); len(out.Carriers) != 2 {
		t.Fatal("profile read exposed unsupported carriers from an ordinary request")
	}
	check(http.MethodPost, path, token, map[string]any{"request_id": ordinary}, http.StatusConflict)

	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal("begin runner result transaction")
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, payload := range payloads {
		job, err := runnerproto.DecodeJob(payload)
		if err != nil || job.Action != runnerproto.ActionVerify {
			t.Fatal("decode runner verify job")
		}
		state, known, err := deployment.ApplyVerifyResultTx(f.ctx, tx, f.org.ID, job, runnerproto.Result{OK: true})
		if err != nil || !known || state != deployment.VerifyMatch {
			t.Fatal("record runner verify result")
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal("commit runner results")
	}
	completed := request(http.MethodGet, path+"/"+requestID, token, nil, http.StatusOK)
	if !completed.OK || len(completed.Carriers) != 2 {
		t.Fatal("scoped GET did not return both completed matches")
	}

	if _, err := f.pool.Exec(f.ctx, `DELETE FROM memberships WHERE org_id=$1 AND user_id=$2`, f.org.ID, sponsor.ID); err != nil {
		t.Fatal("remove sponsor membership")
	}
	check(http.MethodPost, path, token, map[string]any{"request_id": "after-revocation"}, http.StatusNotFound)
	check(http.MethodGet, path+"/"+requestID, token, nil, http.StatusNotFound)
}

func TestBBPluginCarrierVerifyLimits(t *testing.T) {
	f := newDeployFixture(t, nil)
	sponsor := f.mustAdmin("verify-sponsor")
	token, _ := bbToken(t, f.routeFixture, sponsor.ID, "org:"+f.org.ID.String())
	path := fmt.Sprintf("/orgs/%s/secrets/%s/carriers/verify", f.org.ID, f.secret.ID)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO carriers(id,org_id,secret_id,version,host,target_kind,target_path,target_field,last_fp,state)
		SELECT gen_random_uuid(),$1,$2,'7','test-host',$3,'/srv/app/' || n,'DB_PASSWORD','kfp1:k1:abcdefghijklmnop','registered'
		FROM generate_series(1,$4::integer) n`, f.org.ID, f.secret.ID, runnerproto.TargetEnvFile, deployment.MaxVerifyCarriers+1); err != nil {
		t.Fatal("seed carriers above limit")
	}
	if got := f.do(http.MethodPost, path, token, nil); got.Code != http.StatusBadRequest {
		t.Fatalf("carrier limit: status %d, want 400", got.Code)
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM carriers WHERE org_id=$1`, f.org.ID); err != nil {
		t.Fatal("clear limit fixture carriers")
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO carrier_verifications
		(id,org_id,request_id,request_hash,secret_id,secret_scope_level,secret_scope_id,expected_version,expected_fingerprint,created_at)
		SELECT gen_random_uuid(),$1,'rate-fixture-' || n,decode(repeat('00',32),'hex'),$2,'org',$1,'7','kfp1:k1:abcdefghijklmnop',clock_timestamp()
		FROM generate_series(1,$3::integer) n`, f.org.ID, f.secret.ID, deployment.MaxVerifiesPerHour); err != nil {
		t.Fatal("seed verifications at rate limit")
	}
	if got := f.do(http.MethodPost, path, token, nil); got.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit: status %d, want 429", got.Code)
	}
}
