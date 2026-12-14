package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func TestBBPluginSessionContext(t *testing.T) {
	f := newAdoptAPIFixture(t)
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{Deployments: f.repo, PublicURL: "https://keep.example.test"})
	u := f.mustAdmin("session-sponsor")
	token, _ := bbToken(t, f.routeFixture, u.ID, "org:"+f.org.ID.String())
	body := func() map[string]any {
		return map[string]any{"secret": f.secret.Name, "runner_id": f.runner.String(), "request_id": uuid.NewString(),
			"target": map[string]any{"kind": "env-file", "path": "/srv/app/credentials", "field": "APP_TOKEN", "uid": 1001, "gid": 1001}}
	}
	c := canary.New()
	for _, ref := range []string{c.Value(1), strings.Repeat("界", 128)} {
		b := body()
		b["context"] = map[string]any{"session_ref": ref}
		got := f.do("POST", "/v1/deployments", token, b)
		var result DeployResult
		if got.Code != http.StatusAccepted || json.Unmarshal(got.Body.Bytes(), &result) != nil || result.Approval == nil {
			t.Fatalf("context deployment did not reach real approval: status=%d", got.Code)
		}
		var saved string
		if err := f.pool.QueryRow(f.ctx, `SELECT requester_session_ref FROM approval_requests WHERE org_id=$1 AND id=$2`, f.org.ID, result.Approval.ID).Scan(&saved); err != nil || saved != ref {
			t.Fatal("client-asserted session reference was not saved")
		}
		a, err := f.repo.GetApproval(f.ctx, f.org.ID, uuid.MustParse(result.Approval.ID))
		if err != nil || a.RequesterSessionRef != ref {
			t.Fatal("saved metadata is unavailable on approval lookup")
		}
		bad := deployment.Request{OrgID: f.org.ID, Scope: a.Scope, SecretID: a.SecretID, VersionID: a.VersionID, RunnerID: a.RunnerID,
			RequestID: uuid.NewString(), Target: a.Target, Actor: a.Requester, SessionRef: strings.Repeat("x", 129)}
		if _, err := f.repo.Submit(f.ctx, bad); !errors.Is(err, deployment.ErrUnavailable) {
			t.Fatal("database admitted overlength requester metadata")
		}
		b["context"] = map[string]any{"session_ref": "another-client-session"}
		retry := f.do("POST", "/v1/deployments", token, b)
		var retried DeployResult
		if retry.Code != http.StatusAccepted || json.Unmarshal(retry.Body.Bytes(), &retried) != nil || retried.Approval == nil || retried.Approval.ID != result.Approval.ID {
			t.Fatal("metadata changed delivery idempotency")
		}
		after, err := f.repo.GetApproval(f.ctx, f.org.ID, a.ID)
		if err != nil || after.RequesterSessionRef != ref || after.BindingHash != a.BindingHash {
			t.Fatal("retry changed frozen metadata or delivery binding")
		}
		if c.In(got.Body.String()) || c.In(f.logbuf.String()) {
			t.Fatal("session reference leaked in response or log")
		}
		for _, values := range got.Header() {
			for _, value := range values {
				if c.In(value) {
					t.Fatal("session reference leaked in header")
				}
			}
		}
		if _, err := f.pool.Exec(f.ctx, `UPDATE approval_requests SET requester_session_ref='changed' WHERE org_id=$1 AND id=$2`, f.org.ID, result.Approval.ID); err == nil {
			t.Fatal("client metadata changed after approval creation")
		}
	}
	for _, context := range []any{map[string]any{}, map[string]any{"session_ref": ""}, map[string]any{"session_ref": strings.Repeat("x", 129)},
		map[string]any{"session_ref": c.Value(2), "identity": "admin"}, map[string]any{"SESSION_REF": "case-is-not-the-contract"}, map[string]any{"session_ref": 1}, map[string]any{"session_ref": nil}, nil, "session", map[string]any{"session_ref": "bad\x00ref"}} {
		b := body()
		b["context"] = context
		if got := f.do("POST", "/v1/deployments", token, b); got.Code != http.StatusBadRequest || c.In(got.Body.String()) {
			t.Fatalf("invalid context did not fail closed: status=%d", got.Code)
		}
	}
	// Context is optional on the ordinary authenticated API path.
	if got := f.do("POST", "/v1/deployments", f.bearer, body()); got.Code != http.StatusAccepted {
		t.Fatalf("ordinary context-free deployment failed: status=%d", got.Code)
	}
	var journal string
	if err := f.pool.QueryRow(f.ctx, `SELECT COALESCE(string_agg(row_to_json(a)::text,''),'') FROM audit_records a WHERE org_id=$1`, f.org.ID).Scan(&journal); err != nil || journal == "" || c.In(journal) || c.In(f.logbuf.String()) {
		t.Fatal("session reference leaked in journal or log")
	}
	if f.count(t, `SELECT count(*) FROM deployment_jobs`) != 0 {
		t.Fatal("request context admitted a delivery")
	}
}

func TestBBPluginSessionMetadataDowngrade(t *testing.T) {
	f := newAdoptAPIFixture(t)
	in := bbDecisionRequest(t, f)
	in.Actor.Via, in.SessionRef = "api", "client-session"
	// An ordinary approval isolates the metadata downgrade guard from BB provenance.
	if _, err := f.repo.SetPolicy(f.ctx, deployment.PolicyChange{OrgID: in.OrgID, Actor: in.Actor, ExpectRevision: -1, Policy: deployment.Policy{}}); err != nil {
		t.Fatal("set approval policy")
	}
	out, err := f.repo.Submit(f.ctx, in)
	if err != nil || out.Status != deployment.NeedsApproval {
		t.Fatal("create ordinary approval with metadata")
	}
	db, err := store.OpenMigrationDB(f.ctx, f.pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal("open migration database")
	}
	defer func() { _ = db.Close() }()
	p, err := store.NewProvider(db)
	if err != nil {
		t.Fatal("create migration provider")
	}
	if _, err = p.DownTo(f.ctx, 85); err == nil {
		t.Fatal("downgrade discarded requester metadata")
	}
	a, err := f.repo.GetApproval(f.ctx, in.OrgID, out.ApprovalID)
	if err != nil || a.RequesterSessionRef != in.SessionRef {
		t.Fatal("failed downgrade changed metadata")
	}
}
