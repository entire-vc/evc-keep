package deployment

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/registry"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

func newExecPairFixture(t *testing.T) (fixture, ExecRequest) {
	t.Helper()
	f := newFixture(t)
	f.repo = NewRepo(f.pool, audit.NewJournal(f.pool))
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate runner key")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE runners SET hpke_public_key=$1,uid_shared=false,host_labels='{"platform":"linux","environment":"staging"}',attrs_source='enroll_token' WHERE org_id=$2 AND id=$3`,
		key.PublicKey().Bytes(), f.org, f.runner); err != nil {
		t.Fatal("enroll runner attributes")
	}
	replacement := mustID(t)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES($1,$2,$3,'v2','kfp1:k1:bcdefghijklmnopq',12)`,
		replacement, f.org, f.secret); err != nil {
		t.Fatal("add replacement metadata")
	}
	tpl := runnerproto.ExecTemplate{ID: "db-pair", Argv: []string{"/opt/bin/pair-check"}, SecretEnv: []string{"PAIR"}, Network: runnerproto.ExecNetwork{Mode: "none"}}
	f.putTemplate(t, tpl)
	f.execPolicy(t, tpl.ID)
	in := f.execRequest(t, tpl.ID, nil)
	in.ReplacementVersionID = replacement
	return f, in
}

func TestExecWithSecretAAL2(t *testing.T) {
	f, in := newExecPairFixture(t)
	f.repo.WithExecVersionPairPolicy(registry.ExecVersionPairPolicy{Nonprod: true})
	boss := f.approver(t)
	submit := func(input ExecRequest) Approval {
		t.Helper()
		out, err := f.repo.SubmitExec(f.ctx, input)
		if err != nil || out.Status != NeedsApproval || out.JobID != uuid.Nil || out.ApprovalID == uuid.Nil {
			t.Fatalf("pair was not held for approval: %v, %s", err, out.Status)
		}
		a, err := f.repo.GetApproval(f.ctx, f.org, out.ApprovalID)
		if err != nil || len(a.BindingHash) != 64 || len(a.TargetKey) != 64 {
			t.Fatal("approval missing exact hashes")
		}
		return a
	}
	a := submit(in)
	tpl := runnerproto.ExecTemplate{ID: "other-pair", Argv: []string{"/opt/bin/pair-check"}, SecretEnv: []string{"PAIR"}, Network: runnerproto.ExecNetwork{Mode: "none"}}
	f.putTemplate(t, tpl)
	other := f.execRequest(t, tpl.ID, nil)
	other.ReplacementVersionID = in.ReplacementVersionID
	b := submit(other)
	if a.TargetKey == b.TargetKey || a.BindingHash == b.BindingHash || f.jobs(t) != 0 {
		t.Fatal("targets did not receive distinct pending approvals with zero jobs")
	}
	base := DecideInput{OrgID: f.org, ApprovalID: a.ID, ApproverID: boss, ApproverIsUser: true, DecisionVia: audit.ViaConsole,
		ApproverAAL: 2, Approve: true, BindingHash: a.BindingHash, TargetKey: a.TargetKey}
	for _, tc := range []struct {
		name   string
		mutate func(*DecideInput)
		want   error
	}{
		{"AAL1", func(in *DecideInput) { in.ApproverAAL = 1 }, ErrDecisionAAL},
		{"non-console", func(in *DecideInput) { in.DecisionVia = audit.ViaAPI }, ErrDecisionChannel},
		{"missing target", func(in *DecideInput) { in.TargetKey = "" }, ErrBindingMismatch},
		{"other target", func(in *DecideInput) { in.TargetKey = b.TargetKey }, ErrBindingMismatch},
		{"other binding", func(in *DecideInput) { in.BindingHash = b.BindingHash }, ErrBindingMismatch},
		{"approval for other target", func(in *DecideInput) { in.ApprovalID = b.ID }, ErrBindingMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			tc.mutate(&in)
			if _, err := f.repo.Decide(f.ctx, in); !errors.Is(err, tc.want) {
				t.Fatalf("decision error %v, want %v", err, tc.want)
			}
			if f.jobs(t) != 0 {
				t.Fatal("failed approval queued a job")
			}
		})
	}
	setEnvironment := func(environment string) {
		t.Helper()
		if _, err := f.pool.Exec(f.ctx, `UPDATE runners SET host_labels=jsonb_set(host_labels,'{environment}',to_jsonb($1::text)) WHERE org_id=$2 AND id=$3`,
			environment, f.org, f.runner); err != nil {
			t.Fatal("set runner fixture environment")
		}
	}
	setEnvironment("production")
	if _, err := f.repo.Decide(f.ctx, base); !errors.Is(err, ErrRefused) || f.jobs(t) != 0 {
		t.Fatal("production-labeled runner accepted a pending pair")
	}
	setEnvironment("staging")
	res, err := f.repo.Decide(f.ctx, base)
	if err != nil || res.JobID == uuid.Nil || f.jobs(t) != 1 {
		t.Fatalf("exact AAL2 approval did not queue one job: %v", err)
	}
	var payload []byte
	if err := f.pool.QueryRow(f.ctx, `SELECT job_payload FROM deployment_jobs WHERE id=$1`, res.JobID).Scan(&payload); err != nil {
		t.Fatal("read approved job")
	}
	job, err := runnerproto.DecodeJob(payload)
	if err != nil || !job.Exec.HasVersionPair() || job.ExpectedVersion != "v1" || job.Exec.ReplacementVersion != "v2" || job.Exec.TemplateID != in.TemplateID {
		t.Fatalf("job did not freeze the approved ordered pair: %v", err)
	}
}

func TestProductionExecPairAdmissionAndRecheck(t *testing.T) {
	f, in := newExecPairFixture(t)
	prod := registry.ExecVersionPairPolicy{Production: true}
	if _, err := f.pool.Exec(f.ctx, `UPDATE secrets SET class='prod' WHERE id=$1`, f.secret); err != nil {
		t.Fatal("set fixture secret class")
	}
	setHost := func(platform, environment string, shared bool, source *string) {
		t.Helper()
		if _, err := f.pool.Exec(f.ctx, `UPDATE runners SET attrs_source=$2::text,
		 uid_shared=CASE WHEN $2::text IS NOT NULL THEN $1::boolean END,
		 host_labels=CASE WHEN $2::text IS NOT NULL THEN jsonb_build_object('platform',$3::text,'environment',$4::text) END WHERE id=$5`,
			shared, source, platform, environment, f.runner); err != nil {
			t.Fatal("set fixture host attributes")
		}
	}
	source := "enroll_token"
	setHost("linux", "production", false, &source)
	f.repo.WithExecVersionPairPolicy(prod)
	out, err := f.repo.SubmitExec(f.ctx, in)
	if err != nil || out.Status != NeedsApproval || f.jobs(t) != 0 {
		t.Fatalf("production pair did not wait for approval: %s (%v)", out.Status, err)
	}
	a, err := f.repo.GetApproval(f.ctx, f.org, out.ApprovalID)
	if err != nil {
		t.Fatal("read production approval")
	}
	decision := DecideInput{OrgID: f.org, ApprovalID: a.ID, ApproverID: f.approver(t), ApproverIsUser: true,
		DecisionVia: audit.ViaConsole, ApproverAAL: 2, Approve: true, BindingHash: a.BindingHash, TargetKey: a.TargetKey}
	for _, tc := range []struct {
		name, platform, environment string
		shared                      bool
		source                      *string
		policy                      registry.ExecVersionPairPolicy
	}{
		{"no opt-in", "linux", "production", false, &source, registry.ExecVersionPairPolicy{}},
		{"nonprod only", "linux", "production", false, &source, registry.ExecVersionPairPolicy{Nonprod: true}},
		{"staging", "linux", "staging", false, &source, prod},
		{"development", "linux", "development", false, &source, prod},
		{"shared", "linux", "production", true, &source, prod},
		{"unknown", "linux", "production", false, nil, prod},
		{"non-Linux", "darwin", "production", false, &source, prod},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setHost(tc.platform, tc.environment, tc.shared, tc.source)
			f.repo.WithExecVersionPairPolicy(tc.policy)
			fresh := in
			fresh.RequestID = mustID(t).String()
			out, err := f.repo.SubmitExec(f.ctx, fresh)
			if tc.policy.Enabled() {
				if err != nil || out.Status != Denied || out.ApprovalID != uuid.Nil {
					t.Fatalf("unsafe pair submit: %s (%v)", out.Status, err)
				}
			} else if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("disabled pair submit: %v", err)
			}
			if _, err := f.repo.Decide(f.ctx, decision); !errors.Is(err, ErrRefused) || f.jobs(t) != 0 {
				t.Fatalf("unsafe pending pair approved: %v", err)
			}
		})
	}
	setHost("linux", "production", false, &source)
	f.repo.WithExecVersionPairPolicy(prod)
	if res, err := f.repo.Decide(f.ctx, decision); err != nil || res.JobID == uuid.Nil || f.jobs(t) != 1 {
		t.Fatalf("production approval did not queue exactly one job: %v", err)
	}
}
