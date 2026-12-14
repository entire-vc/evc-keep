package dispatch

import (
	"context"
	"errors"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/registry"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

func TestMaterialExecVersionPair(t *testing.T) {
	prod := registry.ExecVersionPairPolicy{Production: true}
	nonprod := registry.ExecVersionPairPolicy{Nonprod: true}
	for _, mode := range []struct {
		class, environment string
		policy             registry.ExecVersionPairPolicy
	}{
		{"prod", "production", prod},
		{"dev", "staging", nonprod},
	} {
		t.Run(mode.class, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			org, runner := f.peer.OrgID, f.peer.RunnerID
			if _, ok, err := f.service.claimNext(ctx, f.peer); err != nil || !ok {
				t.Fatal("claim the fixture's single-version deployment")
			}
			var secretID, expectedID uuid.UUID
			if err := f.pool.QueryRow(ctx, `SELECT secret_id,version_id FROM deployment_jobs WHERE id=$1`,
				f.jobID).Scan(&secretID, &expectedID); err != nil {
				t.Fatal("read fixture catalog references")
			}
			if _, err := f.pool.Exec(ctx, `UPDATE secrets SET class=$1 WHERE id=$2`, mode.class, secretID); err != nil {
				t.Fatal("set fixture secret class")
			}
			replacementID := uuid.New()
			if _, err := f.pool.Exec(ctx, `INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length)
			 VALUES($1,$2,$3,'2','kfp1:key:bcdefghijklmnopq',12)`, replacementID, org, secretID); err != nil {
				t.Fatal("register replacement version")
			}
			setHost := func(platform, environment string, shared, known bool) {
				t.Helper()
				if _, err := f.pool.Exec(ctx, `UPDATE runners SET attrs_source=CASE WHEN $1 THEN 'enroll_token' END,
				 uid_shared=CASE WHEN $1 THEN $2::boolean END,
				 host_labels=CASE WHEN $1 THEN jsonb_build_object('platform',$3::text,'environment',$4::text) END WHERE id=$5`,
					known, shared, platform, environment, runner); err != nil {
					t.Fatal("set fixture host attributes")
				}
			}
			setHost("linux", mode.environment, false, true)
			repo := deployment.NewRepo(f.pool, audit.NewJournal(f.pool)).WithExecVersionPairPolicy(mode.policy)
			tpl := runnerproto.ExecTemplate{ID: "pair", Argv: []string{"/opt/keep/bin/pair"}, SecretEnv: []string{"PAIR"}, Network: runnerproto.ExecNetwork{Mode: "none"}}
			if err := repo.PutExecTemplate(ctx, org, tpl); err != nil {
				t.Fatal("register pair template")
			}
			out, err := repo.SubmitExec(ctx, deployment.ExecRequest{OrgID: org, Scope: tenancy.Org(org), SecretID: secretID,
				VersionID: expectedID, ReplacementVersionID: replacementID, RunnerID: runner, RequestID: uuid.NewString(),
				Actor: audit.Actor{Type: audit.ActorUser, ID: uuid.NewString(), Via: audit.ViaAPI}, TemplateID: tpl.ID})
			if err != nil || out.Status != deployment.NeedsApproval {
				t.Fatalf("submit pair: %s (%v)", out.Status, err)
			}
			a, err := repo.GetApproval(ctx, org, out.ApprovalID)
			if err != nil {
				t.Fatal("read pair approval")
			}
			approver := uuid.New()
			if _, err = f.pool.Exec(ctx, `INSERT INTO users(id,org_id,email) VALUES($1,$2,'approver@example.invalid')`, approver, org); err != nil {
				t.Fatal("seed approver")
			}
			res, err := repo.Decide(ctx, deployment.DecideInput{OrgID: org, ApprovalID: a.ID, ApproverID: approver,
				ApproverIsUser: true, DecisionVia: audit.ViaConsole, ApproverAAL: 2, Approve: true, BindingHash: a.BindingHash, TargetKey: a.TargetKey})
			if err != nil || res.JobID == uuid.Nil {
				t.Fatalf("approve pair: %v", err)
			}
			jobID := res.JobID.String()
			if _, ok, err := f.service.claimNext(ctx, f.peer); err != nil || !ok {
				t.Fatal("claim approved pair")
			}
			refused := func(policy registry.ExecVersionPairPolicy) {
				t.Helper()
				if _, err := f.service.WithExecVersionPairPolicy(policy).Material(ctx, f.peer, jobID); !errors.Is(err, ErrNotFound) || f.issuer.calls.Load() != 0 {
					t.Fatalf("ineligible runner reached material issuer: %v", err)
				}
			}
			refused(registry.ExecVersionPairPolicy{})
			if mode.class == "prod" {
				refused(nonprod)
			}
			otherEnvironments := []string{"production"}
			if mode.class == "prod" {
				otherEnvironments = []string{"staging", "development"}
			}
			for _, environment := range otherEnvironments {
				t.Run(environment, func(t *testing.T) {
					setHost("linux", environment, false, true)
					refused(prod)
				})
			}
			for _, tc := range []struct {
				name, platform, environment string
				shared, known               bool
			}{
				{"shared", "linux", mode.environment, true, true},
				{"unknown", "linux", mode.environment, false, false},
				{"non-Linux", "darwin", mode.environment, false, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					setHost(tc.platform, tc.environment, tc.shared, tc.known)
					refused(prod)
				})
			}
			setHost("linux", mode.environment, false, true)
			env, err := f.service.WithExecVersionPairPolicy(mode.policy).Material(ctx, f.peer, jobID)
			if err != nil || env.JobID != jobID || f.issuer.calls.Load() != 1 {
				t.Fatalf("eligible runner did not receive exactly one issuance: %v", err)
			}
			if _, err := f.service.Material(ctx, f.peer, jobID); !errors.Is(err, ErrNotFound) || f.issuer.calls.Load() != 1 {
				t.Fatal("version-pair material issued again")
			}
		})
	}
}
