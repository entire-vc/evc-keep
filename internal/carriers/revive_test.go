package carriers

import (
	"context"
	"errors"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
)

// retireNow retires a carrier the way an approved retire does, without the
// second admin a production retire needs (tested in retire_test.go).
func (f *deployFixture) retireNow(t *testing.T, id uuid.UUID) {
	t.Helper()
	_, err := f.pool.Exec(ctx, `UPDATE carriers SET state='retired',retired_at=clock_timestamp(),updated_at=clock_timestamp() WHERE org_id=$1 AND id=$2`, f.org, id)
	must(t, err)
}

// TestRetiredPlaceComesBackOnlyOnDeploymentAfterRetire: the deployment that
// laid the value before the retire is no proof the place is wanted back, so a
// registration on it is refused and the row stays retired; a deployment made
// after the retire brings back the same carrier with its history.
func TestRetiredPlaceComesBackOnlyOnDeploymentAfterRetire(t *testing.T) {
	f := newDeployFixture(t)
	f.okJob(t)
	c, err := f.svc.Register(ctx, f.org, f.id, "v1", f.md)
	must(t, err)
	if _, err = f.retire(c.ID, "retire-revive", retireAdmin); err != nil {
		t.Fatal(err)
	}
	retired := f.state(t, c.ID)
	if _, err = f.svc.Register(ctx, f.org, f.id, "v1", f.md); !errors.Is(err, ErrDeployment) {
		t.Fatalf("a deployment made before the retire revived the carrier: %v", err)
	}
	if f.state(t, c.ID) != retired {
		t.Fatal("a refused registration changed the retired carrier")
	}
	// Positive control: a deployment after the retire revives the same row.
	f.okJob(t)
	again, err := f.svc.Register(ctx, f.org, f.id, "v1", f.md)
	must(t, err)
	if again.ID != c.ID || again.State != Registered || again.RetiredAt != nil {
		t.Fatalf("a deployment after the retire did not revive the carrier: %+v", again)
	}
}

// TestRetiredProductionPlaceNeedsAnApprovalAfterRetire: an approval of the
// place decided before the retire does not admit it again, even with a
// deployment after the retire; an approval decided after the retire does.
func TestRetiredProductionPlaceNeedsAnApprovalAfterRetire(t *testing.T) {
	f := newDeployFixture(t)
	f.makeProd(t)
	f.addJob(t, jobOpts{runner: f.runner, target: f.target(), approved: true, result: f.okResult()})
	c, err := f.svc.Register(ctx, f.org, f.id, "v1", f.md)
	must(t, err)
	f.retireNow(t, c.ID)
	retired := f.state(t, c.ID)
	f.addJob(t, jobOpts{runner: f.runner, target: f.target(), result: f.okResult()})
	if _, err = f.svc.Register(ctx, f.org, f.id, "v1", f.md); !errors.Is(err, ErrMetadata) {
		t.Fatalf("an approval decided before the retire admitted the production place: %v", err)
	}
	if f.state(t, c.ID) != retired {
		t.Fatal("a refused registration changed the retired carrier")
	}
	// Positive control: an approval decided after the retire admits it.
	f.addJob(t, jobOpts{runner: f.runner, target: f.target(), approved: true, result: f.okResult()})
	again, err := f.svc.Register(ctx, f.org, f.id, "v1", f.md)
	must(t, err)
	if again.ID != c.ID || again.State != Registered || again.RetiredAt != nil {
		t.Fatalf("an approval after the retire did not revive the carrier: %+v", again)
	}
}

// TestProductionDeploymentToARetiredPlaceNeedsANewApproval: before the retire
// the place's approved deployment lets the next one through; after it the
// same approval no longer counts and a deployment waits for a person again.
func TestProductionDeploymentToARetiredPlaceNeedsANewApproval(t *testing.T) {
	f := newDeployFixture(t)
	f.makeProd(t)
	dep := deployment.NewRepo(f.pool, audit.NewJournal(f.pool))
	var versionID, approver uuid.UUID
	must(t, f.pool.QueryRow(ctx, `SELECT id FROM secret_versions WHERE org_id=$1 AND secret_id=$2 AND provider_version='v1'`, f.org, f.id).Scan(&versionID))
	must(t, f.pool.QueryRow(ctx, `SELECT id FROM users WHERE org_id=$1 LIMIT 1`, f.org).Scan(&approver))
	actor := audit.Actor{Type: audit.ActorUser, ID: uuid.NewString(), Via: audit.ViaAPI}
	submit := func(rid string) deployment.Outcome {
		t.Helper()
		out, err := dep.Submit(ctx, deployment.Request{OrgID: f.org, Scope: tenancy.Org(f.org), SecretID: f.id, VersionID: versionID, RunnerID: f.runner, RequestID: rid, Target: f.target(), Actor: actor})
		must(t, err)
		return out
	}
	approve := func(id uuid.UUID) {
		t.Helper()
		_, err := f.pool.Exec(ctx, `UPDATE approval_requests SET status='approved',decided_by=$3,decided_at=clock_timestamp() WHERE org_id=$1 AND id=$2`, f.org, id, approver)
		must(t, err)
	}
	first := submit("deploy-first")
	if first.Status != deployment.NeedsApproval {
		t.Fatalf("first production deployment: %s", first.Status)
	}
	approve(first.ApprovalID)
	// Positive control: the decided approval of the place admits the next one.
	if out := submit("deploy-before-retire"); out.Status != deployment.Queued {
		t.Fatalf("deployment after the approval: %s", out.Status)
	}
	id := uuid.New()
	_, err := f.pool.Exec(ctx, `INSERT INTO carriers(org_id,id,secret_id,version,host,target_kind,target_path,target_field,consumer,healthcheck_ref,last_fp,state,retired_at)
 VALUES($1,$2,$3,'v1',$4,$5,$6,$7,$8,'',$9,'retired',clock_timestamp())`, f.org, id, f.id, f.host, string(f.md.TargetKind), f.md.TargetPath, f.md.TargetField, f.md.Consumer, f.fp)
	must(t, err)
	after := submit("deploy-after-retire")
	if after.Status != deployment.NeedsApproval {
		t.Fatalf("an approval decided before the retire admitted a deployment to the retired place: %s", after.Status)
	}
	approve(after.ApprovalID)
	if out := submit("deploy-approved-again"); out.Status != deployment.Queued {
		t.Fatalf("an approval decided after the retire did not admit the deployment: %s", out.Status)
	}
}

// TestAdoptionRequestedBeforeRetireDoesNotRevive: an attestation job asked
// for before the place was retired is no proof it is wanted back; the result
// is refused and the row stays retired. An attestation asked for after the
// retire adopts the same carrier again.
func TestAdoptionRequestedBeforeRetireDoesNotRevive(t *testing.T) {
	f := receiptFixture(t)
	bg := context.Background()
	id := uuid.New()
	_, err := f.pool.Exec(bg, `INSERT INTO carriers(org_id,id,secret_id,version,host,target_kind,target_path,target_field,last_fp,state,retired_at)
 VALUES($1,$2,$3,'1','disposable-yaml-host','yaml-scalar',$4,$5,'kfp1:key:abcdefghijklmnop','retired',clock_timestamp())`, f.org, id, f.secret, f.job.Target.Path, f.job.Target.Field)
	must(t, err)
	if err = f.apply(t, true); !errors.Is(err, ErrDeployment) {
		t.Fatalf("an attestation asked for before the retire revived the carrier: %v", err)
	}
	if f.count(t, `SELECT count(*) FROM carriers WHERE state='retired' AND retired_at IS NOT NULL`) != 1 || f.count(t, `SELECT count(*) FROM carrier_adoption_receipts`) != 0 {
		t.Fatal("a refused attestation changed the retired carrier or kept its receipt")
	}
	// Positive control: the same attestation, asked for after the retire.
	_, err = f.pool.Exec(bg, `UPDATE carriers SET retired_at=(SELECT created_at-interval '1 second' FROM deployment_jobs WHERE org_id=$1 AND id=$2) WHERE org_id=$1 AND id=$3`, f.org, f.job.JobID, id)
	must(t, err)
	must(t, f.apply(t, true))
	if f.count(t, `SELECT count(*) FROM carriers WHERE state='registered' AND retired_at IS NULL`) != 1 || f.count(t, `SELECT count(*) FROM carriers`) != 1 {
		t.Fatal("an attestation after the retire did not revive the carrier")
	}
}
