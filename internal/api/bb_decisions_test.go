package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/meshgate"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/gatecard"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

// The only stub is the external tracker; approvals, journal and DB are real.
type bbNotificationCards struct{ specs []gatecard.Spec }

func (c *bbNotificationCards) Create(_ context.Context, sp gatecard.Spec) (string, error) {
	c.specs = append(c.specs, sp)
	return uuid.NewString(), nil
}
func (*bbNotificationCards) Cancel(context.Context, string, string) error { return nil }

func TestBBPluginNotification(t *testing.T) {
	f := newAdoptAPIFixture(t)
	in := bbDecisionRequest(t, f)
	c := canary.New()
	if _, err := f.pool.Exec(f.ctx, `UPDATE secrets SET name=$1 WHERE id=$2`, c.Value(0), f.secret.ID); err != nil {
		t.Fatal("set disposable notification metadata")
	}
	ws := uuid.New()
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO mesh_installations(workspace_id,org_id,mesh_url,installed_by,approvals_via_mesh) VALUES($1,$2,'https://mesh.example.test',$3,false)`, ws, f.org.ID, uuid.MustParse(in.Actor.ID)); err != nil {
		t.Fatal("install disposable tracker")
	}
	cards := &bbNotificationCards{}
	svc := meshgate.New(meshgate.NewPG(f.pool), deployment.GateApprovals{Src: f.repo}, cards, obs.New(f.logbuf)).WithConsoleURL("https://keep.example.test")
	f.repo.WithConfirmer(deployment.GateConfirmer{Svc: svc})
	a := bbPending(t, f, in)
	if len(cards.specs) != 1 || !cards.specs[0].NotificationOnly || cards.specs[0].Body != "Review this request in Keep: https://keep.example.test/console/approvals/"+a.ID.String() {
		t.Fatal("profile notification is not a console pointer")
	}
	if c.In(cards.specs[0].Title + cards.specs[0].Body + f.logbuf.String()) {
		t.Fatal("profile notification or log exposes request metadata")
	}
	if cards.specs[0].Title != "Keep: review a request" {
		t.Fatal("profile notification title is not generic")
	}
	if f.count(t, `SELECT count(*) FROM mesh_gate_requests`) != 0 {
		t.Fatal("notification registered an executable gate")
	}
	if _, err := svc.Open(f.ctx, meshgate.OpenInput{Org: f.org.ID, Workspace: ws, Approval: a.ID}); !errors.Is(err, meshgate.ErrNotExecutable) || len(cards.specs) != 1 {
		t.Fatal("console-only request opened as a Mesh human gate")
	}
	svc.WithConsoleURL("")
	in.RequestID = uuid.NewString()
	if _, err := f.repo.Submit(f.ctx, in); !errors.Is(err, deployment.ErrUnavailable) || len(cards.specs) != 1 || f.count(t, `SELECT count(*) FROM approval_requests`) != 1 {
		t.Fatal("missing console URL created a broken notification or committed an approval")
	}
	// Ordinary Mesh approvals retain the existing descriptive title and gate.
	if _, err := f.pool.Exec(f.ctx, `UPDATE mesh_installations SET approvals_via_mesh=true WHERE workspace_id=$1`, ws); err != nil {
		t.Fatal("enable ordinary Mesh approvals")
	}
	in.RequestID, in.Actor.Via, in.Target.Path = uuid.NewString(), audit.ViaAPI, "/outside-policy/credentials"
	out, err := f.repo.Submit(f.ctx, in)
	if err != nil || out.Status != deployment.NeedsApproval || len(cards.specs) != 2 {
		t.Fatal("ordinary notification control did not request approval")
	}
	if cards.specs[1].NotificationOnly || cards.specs[1].Title != "Keep: confirm deploy of "+c.Value(0) || f.count(t, `SELECT count(*) FROM mesh_gate_requests`) != 1 {
		t.Fatal("ordinary notification lost its descriptive title or gate")
	}
}

func bbDecisionRequest(t *testing.T, f adoptAPIFixture) deployment.Request {
	t.Helper()
	requester := f.mustUser("bb-requester")
	var version uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM secret_versions WHERE secret_id=$1`, f.secret.ID).Scan(&version); err != nil {
		t.Fatal("read disposable version")
	}
	in := deployment.Request{OrgID: f.org.ID, Scope: f.secret.Scope, SecretID: f.secret.ID, VersionID: version, RunnerID: f.runner,
		RequestID: uuid.NewString(), Target: runnerproto.Target{Kind: runnerproto.TargetEnvFile, Path: "/srv/app/credentials", Field: "APP_TOKEN", Mode: 0o600, UID: 1001, GID: 1001},
		Actor: audit.Actor{Type: audit.ActorUser, ID: requester.ID.String(), Via: "bb-plugin"}}
	_, err := f.repo.SetPolicy(f.ctx, deployment.PolicyChange{OrgID: f.org.ID, ExpectRevision: -1,
		Actor:  audit.Actor{Type: audit.ActorUser, ID: requester.ID.String(), Via: audit.ViaAPI},
		Policy: deployment.Policy{Rules: []deployment.Rule{{SecretID: in.SecretID, RunnerID: in.RunnerID.String(), Kind: in.Target.Kind, PathPrefix: "/srv/app"}}}})
	if err != nil {
		t.Fatal("set permitting deployment policy")
	}
	return in
}

func bbPending(t *testing.T, f adoptAPIFixture, in deployment.Request) deployment.Approval {
	t.Helper()
	out, err := f.repo.Submit(f.ctx, in)
	if err != nil || out.Status != deployment.NeedsApproval || out.JobID != uuid.Nil {
		t.Fatalf("profile submission: status=%s error=%v", out.Status, err)
	}
	a, err := f.repo.GetApproval(f.ctx, f.org.ID, out.ApprovalID)
	if err != nil || a.Requester.Via != "bb-plugin" {
		t.Fatal("profile was not persisted with the approval")
	}
	return a
}

func TestBBPluginAlwaysHuman(t *testing.T) {
	f := newAdoptAPIFixture(t)
	in := bbDecisionRequest(t, f)
	bbPending(t, f, in)
	if f.count(t, `SELECT count(*) FROM deployment_jobs`) != 0 {
		t.Fatal("policy admitted a profile delivery")
	}
	// The same permitting rule still admits an ordinary authenticated request.
	in.RequestID, in.Actor.Via = uuid.NewString(), audit.ViaAPI
	out, err := f.repo.Submit(f.ctx, in)
	if err != nil || out.Status != deployment.Queued || out.JobID == uuid.Nil || out.ApprovalID != uuid.Nil {
		t.Fatalf("ordinary policy control: status=%s error=%v", out.Status, err)
	}
}

func TestBBPluginUnsupportedOperations(t *testing.T) {
	f := newAdoptAPIFixture(t)
	in := bbDecisionRequest(t, f)
	ex := deployment.ExecRequest{OrgID: in.OrgID, Scope: in.Scope, SecretID: in.SecretID, VersionID: in.VersionID,
		RunnerID: in.RunnerID, RequestID: uuid.NewString(), Actor: in.Actor, TemplateID: "missing-template"}
	if _, err := f.repo.SubmitExec(f.ctx, ex); !errors.Is(err, deployment.ErrInvalidArgument) {
		t.Fatal("profile entered exec path")
	}
	ex.Actor.Via = audit.ViaAPI
	if _, err := f.repo.SubmitExec(f.ctx, ex); !errors.Is(err, deployment.ErrTemplateUnknown) {
		t.Fatal("ordinary exec channel did not reach template validation")
	}
	ad := deployment.AdoptRequest{OrgID: in.OrgID, Scope: in.Scope, SecretID: in.SecretID, RunnerID: in.RunnerID,
		RequestID: uuid.NewString(), Actor: in.Actor,
		Target: runnerproto.Target{Kind: runnerproto.TargetYAMLScalar, Path: "/srv/app/config.yaml", Field: "service.token", Mode: 0o600}}
	if _, err := f.repo.SubmitAdopt(f.ctx, ad); !errors.Is(err, deployment.ErrInvalidArgument) {
		t.Fatal("profile entered adoption path")
	}
	ad.Actor.Via = audit.ViaAPI
	if _, err := f.repo.SubmitAdopt(f.ctx, ad); err != nil {
		t.Fatalf("ordinary adoption channel was refused: %v", err)
	}
}

func TestBBPluginDowngradeRefusesHistory(t *testing.T) {
	f := newAdoptAPIFixture(t)
	in := bbDecisionRequest(t, f)
	a := bbPending(t, f, in)
	db, err := store.OpenMigrationDB(f.ctx, f.pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal("open disposable migration database")
	}
	defer func() { _ = db.Close() }()
	p, err := store.NewProvider(db)
	if err != nil {
		t.Fatal("create migration provider")
	}
	if _, err := p.DownTo(f.ctx, 85); err == nil {
		t.Fatal("downgrade accepted immutable profile history")
	}
	got, err := f.repo.GetApproval(f.ctx, f.org.ID, a.ID)
	if err != nil || got.Requester.Via != "bb-plugin" || got.BindingHash != a.BindingHash {
		t.Fatal("refused downgrade changed the frozen approval")
	}
}

func TestBBPluginDecisionChannel(t *testing.T) {
	f := newAdoptAPIFixture(t)
	in := bbDecisionRequest(t, f)
	a := bbPending(t, f, in)
	admin := f.mustAdmin("bb-approver")
	decision := deployment.DecideInput{OrgID: f.org.ID, ApprovalID: a.ID, ApproverID: admin.ID, ApproverIsUser: true,
		Approve: true, Reason: "checked exact destination", BindingHash: a.BindingHash}
	for _, via := range []audit.ActorVia{"", audit.ViaAPI, audit.ViaCLI, audit.ViaMCP, audit.ViaMeshPlugin, "bb-plugin"} {
		decision.DecisionVia, decision.ApproverAAL = via, identity.AAL2
		if _, err := f.repo.Decide(f.ctx, decision); !errors.Is(err, deployment.ErrDecisionChannel) {
			t.Fatalf("off-console decision did not return the closed channel refusal: %v", err)
		}
	}
	decision.DecisionVia = audit.ViaConsole
	for _, aal := range []int{0, identity.AAL1, 3} {
		decision.ApproverAAL = aal
		if _, err := f.repo.Decide(f.ctx, decision); !errors.Is(err, deployment.ErrDecisionAAL) {
			t.Fatalf("insufficient console session accepted: %v", err)
		}
	}
	// A correctly linked human and the exact hash do not elevate Mesh's channel.
	if err := (deployment.GateApprovals{Src: f.repo}).Decide(f.ctx, f.org.ID, a.ID, admin.ID, true, a.BindingHash); !errors.Is(err, meshgate.ErrNotExecutable) {
		t.Fatalf("Mesh decision did not fail closed: %v", err)
	}
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{Approvals: f.repo, PublicURL: "https://keep.example.test"})
	c := &consoleFixture{routeFixture: f.routeFixture, approval: a}
	session := c.login(f.mustToken(identity.KindUser, admin.ID, "org:"+f.org.ID.String()))
	leak := canary.New()
	form := c.goodForm(session, "approve")
	form.Set("reason", leak.Value(1))
	rec := c.decide(session, form, nil)
	if rec.Code != http.StatusForbidden || leak.In(rec.Body.String()) || leak.In(rec.Header().Get("Location")) || leak.In(f.logbuf.String()) {
		t.Fatal("authenticated channel refusal failed or leaked input")
	}
	var journal string
	if err := f.pool.QueryRow(f.ctx, `SELECT COALESCE(string_agg(row_to_json(a)::text,''),'') FROM audit_records a WHERE org_id=$1`, f.org.ID).Scan(&journal); err != nil || leak.In(journal) || strings.Contains(journal, session.cookie.Value) {
		t.Fatal("authenticated channel refusal leaked a credential in the journal")
	}
	if rec := c.decide(session, c.goodForm(session, "approve"), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("AAL1 console decision: status=%d", rec.Code)
	}
	if f.count(t, `SELECT count(*) FROM deployment_jobs`) != 0 {
		t.Fatal("a refused decision created delivery")
	}
	// Fixture setup records a completed factor in the real session store.
	handle, raised, err := f.ir.RaiseSession(f.ctx, session.cookie.Value, identity.MethodTOTP)
	if err != nil {
		t.Fatal("raise disposable session")
	}
	session.cookie = &http.Cookie{Name: session.cookie.Name, Value: handle, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	session.csrf = raised.CSRF
	// Each changed request gets its own hash; the approval cannot be reused for it.
	for _, change := range []func(*deployment.Request){
		func(r *deployment.Request) { r.Target.Path = "/srv/app/another" },
		func(r *deployment.Request) { r.RunnerID = uuid.New() },
		func(r *deployment.Request) { r.VersionID = uuid.New() },
	} {
		altered := in
		change(&altered)
		// A retry with the original id is rejected before trusting a changed host/version.
		if _, err := f.repo.Submit(f.ctx, altered); !errors.Is(err, deployment.ErrConflict) {
			t.Fatalf("changed bound request accepted: %v", err)
		}
	}
	form = c.goodForm(session, "approve")
	form.Set("binding", a.BindingHash[:62]+"00")
	if form.Get("binding") == a.BindingHash {
		form.Set("binding", a.BindingHash[:62]+"ff")
	}
	if rec := c.decide(session, form, nil); rec.Code != http.StatusConflict {
		t.Fatalf("changed hash console decision: status=%d", rec.Code)
	}
	if rec := c.decide(session, c.goodForm(session, "approve"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("AAL2 exact console decision: status=%d", rec.Code)
	}
	if f.count(t, `SELECT count(*) FROM deployment_jobs`) != 1 {
		t.Fatal("exact console approval did not create exactly one job")
	}
	var runner, version uuid.UUID
	var payload []byte
	if err := f.pool.QueryRow(f.ctx, `SELECT runner_id,version_id,job_payload FROM deployment_jobs`).Scan(&runner, &version, &payload); err != nil {
		t.Fatal("read approved delivery")
	}
	job, err := runnerproto.DecodeJob(payload)
	if err != nil || runner != in.RunnerID || version != in.VersionID || job.RunnerID != in.RunnerID.String() || job.Target != in.Target {
		t.Fatal("delivery differs from the frozen destination and version")
	}
	if rec := c.decide(session, c.goodForm(session, "approve"), nil); rec.Code != http.StatusConflict || f.count(t, `SELECT count(*) FROM deployment_jobs`) != 1 {
		t.Fatal("approval replay created another delivery")
	}
	// A non-profile request retains its established Mesh approval path.
	in.Actor.Via, in.RequestID = audit.ViaAPI, uuid.NewString()
	if _, err := f.repo.SetPolicy(f.ctx, deployment.PolicyChange{OrgID: f.org.ID, ExpectRevision: -1, Actor: in.Actor, Policy: deployment.Policy{}}); err != nil {
		t.Fatal("set ordinary approval policy")
	}
	out, err := f.repo.Submit(f.ctx, in)
	if err != nil || out.Status != deployment.NeedsApproval {
		t.Fatal("create ordinary pending request")
	}
	ordinary, err := f.repo.GetApproval(f.ctx, f.org.ID, out.ApprovalID)
	if err != nil {
		t.Fatal("read ordinary approval")
	}
	if err := (deployment.GateApprovals{Src: f.repo}).Decide(f.ctx, f.org.ID, ordinary.ID, admin.ID, true, ordinary.BindingHash); err != nil {
		t.Fatalf("ordinary Mesh positive control failed: %v", err)
	}
}
