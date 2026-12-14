package carriers_test

// These tests drive a production deployment along its real path: the
// deployment request (deployment.Repo.Submit), a person's decision
// (deployment.Repo.Decide), the runner's report (dispatch Poll, Material,
// Result) and carrier registration. No approval and no job is written by
// hand. The package is external because dispatch imports carriers.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/dispatch"
	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/mtls"
	"github.com/entire-vc/evc-keep/internal/registry"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var bg = context.Background()

type placeSigner struct{}

func (placeSigner) SignJob(_ context.Context, _ pgx.Tx, _ uuid.UUID, j runnerproto.Job) (runnerproto.SignedJob, error) {
	b, err := runnerproto.EncodeJob(j)
	return runnerproto.SignedJob{Payload: b}, err
}

// placeIssuer stands in for the builtin material issuer: the runner side of
// these tests never opens anything, so synthetic ciphertext is enough.
type placeIssuer struct{}

func (placeIssuer) SealMaterial(_ context.Context, s dispatch.Snapshot, _ []byte) (runnerproto.ValueEnvelope, error) {
	return runnerproto.ValueEnvelope{JobID: s.Job.JobID, Sealed: []byte("sealed-value"), SealedFingerprintKey: []byte("sealed-key")}, nil
}

// placeDB is one migrated scratch database for a test and its subtests; each
// fixture on it is an organization of its own.
func placeDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if os.Getenv("KEEP_DATABASE_URL") == "" {
		t.Fatal("KEEP_DATABASE_URL required: carrier tests must run against PostgreSQL")
	}
	dsn := pgscratch.New(t, nil)
	mdb, err := store.OpenMigrationDB(bg, dsn)
	mustOK(t, err)
	defer func() { _ = mdb.Close() }()
	provider, err := store.NewProvider(mdb)
	mustOK(t, err)
	_, err = provider.Up(bg)
	mustOK(t, err)
	pool, err := pgxpool.New(bg, dsn)
	mustOK(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type place struct {
	pool                                   *pgxpool.Pool
	dep                                    *deployment.Repo
	disp                                   *dispatch.Service
	svc                                    *carriers.Service
	org, approver, secret, version, runner uuid.UUID
	host, fp                               string
	md                                     carriers.Metadata
	requests                               int
}

// newPlace seeds an organization with one secret of class, one runner
// enrolled with known host attributes and a deployment rule that admits the
// secret to env files under /srv/app through that runner only.
func newPlace(t *testing.T, pool *pgxpool.Pool, class string) *place {
	t.Helper()
	p := &place{pool: pool, org: uuid.New(), approver: uuid.New(), secret: uuid.New(), version: uuid.New(), host: "app-1.example.test"}
	key, err := fingerprint.GenerateKey("placekey")
	mustOK(t, err)
	defer key.Wipe()
	p.fp, err = fingerprint.Compute(key, secret.New([]byte("synthetic place fixture")))
	mustOK(t, err)
	storeID := uuid.New()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES($1,'place-approval')`, []any{p.org}},
		{`INSERT INTO users(id,org_id,email) VALUES($1,$2,'approver@example.test')`, []any{p.approver, p.org}},
		{`INSERT INTO stores(id,org_id,provider,name,owner_scope_level,owner_scope_id) VALUES($1,$2,'builtin','test','org',$2)`, []any{storeID, p.org}},
		{`INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref) VALUES($1,$2,'org',$2,'DB_PASSWORD',$3,'password',$4,'synthetic-reference')`, []any{p.secret, p.org, class, storeID}},
		{`INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES($1,$2,$3,'1',$4,23)`, []any{p.version, p.org, p.secret, p.fp}},
	} {
		_, err := pool.Exec(bg, q.sql, q.args...)
		mustOK(t, err)
	}
	p.runner = p.addRunner(t)
	_, err = pool.Exec(bg, `INSERT INTO deployment_policies(org_id,rules) VALUES($1,$2)`, p.org,
		`{"rules":[{"secret_id":"`+p.secret.String()+`","runner_id":"`+p.runner.String()+`","kind":"env-file","path_prefix":"/srv/app"}]}`)
	mustOK(t, err)
	journal := audit.NewJournal(pool)
	p.dep = deployment.NewRepo(pool, journal)
	p.disp = dispatch.New(pool, journal, placeSigner{}, placeIssuer{})
	p.svc = carriers.NewService(pool)
	p.md = carriers.Metadata{Host: p.host, TargetKind: runnerproto.TargetEnvFile, TargetPath: "/srv/app/.env", TargetField: "DB_PASSWORD", Consumer: "systemd:app.service"}
	return p
}

// addRunner enrolls a runner on the fixture's host, eligible for production.
func (p *place) addRunner(t *testing.T) uuid.UUID {
	t.Helper()
	return p.addRunnerOn(t, p.host)
}

func (p *place) addRunnerOn(t *testing.T, host string) uuid.UUID {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	mustOK(t, err)
	id := uuid.New()
	shared := false
	mustOK(t, registry.NewRepo(p.pool).CreateEnrolled(bg, p.org, id, host, "1", time.Now().Add(time.Hour),
		registry.Enrollment{HPKEPublicKey: key.PublicKey().Bytes(), HostAttrs: &enrolltoken.HostAttrs{UIDShared: &shared}}))
	return id
}

// target is the fixture's destination with the given file mode and owner;
// the place a person approves includes both.
func (p *place) target(mode uint32, uid int64) runnerproto.Target {
	return runnerproto.Target{Kind: p.md.TargetKind, Path: p.md.TargetPath, Field: p.md.TargetField, Consumer: p.md.Consumer, Mode: mode, UID: uid, GID: uid}
}

func (p *place) makeProd(t *testing.T) {
	t.Helper()
	_, err := p.pool.Exec(bg, `UPDATE secrets SET class='prod' WHERE org_id=$1 AND id=$2`, p.org, p.secret)
	mustOK(t, err)
}

// submit asks for a deployment the way the API does.
func (p *place) submit(t *testing.T, runner uuid.UUID, target runnerproto.Target, want deployment.Status) deployment.Outcome {
	t.Helper()
	p.requests++
	out, err := p.dep.Submit(bg, deployment.Request{OrgID: p.org, Scope: tenancy.Org(p.org), SecretID: p.secret, VersionID: p.version, RunnerID: runner,
		RequestID: fmt.Sprintf("deploy-%d", p.requests), Target: target, Actor: audit.Actor{Type: audit.ActorUser, ID: uuid.NewString(), Via: audit.ViaAPI}})
	mustOK(t, err)
	if out.Status != want {
		t.Fatalf("deployment request %d: status %s, want %s", p.requests, out.Status, want)
	}
	return out
}

// decide records a person's decision on the card the approver saw.
func (p *place) decide(t *testing.T, out deployment.Outcome, approve bool) deployment.DecideResult {
	t.Helper()
	a, err := p.dep.GetApproval(bg, p.org, out.ApprovalID)
	mustOK(t, err)
	res, err := p.dep.Decide(bg, deployment.DecideInput{OrgID: p.org, ApprovalID: out.ApprovalID, ApproverID: p.approver, ApproverIsUser: true, Approve: approve, BindingHash: a.BindingHash})
	mustOK(t, err)
	return res
}

// claim polls as runner and requires that the job it gets is job.
func (p *place) claim(t *testing.T, runner, job uuid.UUID) mtls.Principal {
	t.Helper()
	peer := mtls.Principal{OrgID: p.org, RunnerID: runner, Serial: "1"}
	ctx, cancel := context.WithTimeout(bg, 5*time.Second)
	defer cancel()
	signed, ok, err := p.disp.Poll(ctx, peer)
	if err != nil || !ok {
		t.Fatalf("runner poll: ok=%v err=%v", ok, err)
	}
	got, err := runnerproto.DecodeJob(signed.Payload)
	mustOK(t, err)
	if got.JobID != job.String() {
		t.Fatalf("runner got job %s, want %s", got.JobID, job)
	}
	return peer
}

// deny reports what a host with allow_write: false answers: the job is
// refused before any material is asked for.
func (p *place) deny(t *testing.T, runner, job uuid.UUID) {
	t.Helper()
	peer := p.claim(t, runner, job)
	mustOK(t, p.disp.Result(bg, peer, job.String(), runnerproto.Result{ErrorClass: runnerproto.ErrClassPolicyDenied}))
	p.wantJob(t, job, "failed")
}

// deliver reports a job that laid the version and saw it come up.
func (p *place) deliver(t *testing.T, runner, job uuid.UUID) {
	t.Helper()
	peer := p.claim(t, runner, job)
	_, err := p.disp.Material(bg, peer, job.String())
	mustOK(t, err)
	mustOK(t, p.disp.Result(bg, peer, job.String(), runnerproto.Result{OK: true, Fingerprint: p.fp, Version: "1"}))
	p.wantJob(t, job, "completed")
}

func (p *place) wantJob(t *testing.T, job uuid.UUID, want string) {
	t.Helper()
	var status string
	mustOK(t, p.pool.QueryRow(bg, `SELECT status FROM deployment_jobs WHERE org_id=$1 AND id=$2`, p.org, job).Scan(&status))
	if status != want {
		t.Fatalf("job %s is %s, want %s", job, status, want)
	}
}

func (p *place) register() (carriers.Carrier, error) {
	return p.svc.Register(bg, p.org, p.secret, "1", p.md)
}

// refused requires the refusal the API answers 403 metadata_not_approved.
func (p *place) refused(t *testing.T, why string) {
	t.Helper()
	if _, err := p.register(); !errors.Is(err, carriers.ErrMetadata) {
		t.Fatalf("%s: registration answered %v, want %v", why, err, carriers.ErrMetadata)
	}
}

func (p *place) registers(t *testing.T, why string) carriers.Carrier {
	t.Helper()
	c, err := p.register()
	if err != nil {
		t.Fatalf("%s: registration refused: %v", why, err)
	}
	if c.State != carriers.Registered || c.RetiredAt != nil {
		t.Fatalf("%s: carrier is %s (retired %v)", why, c.State, c.RetiredAt)
	}
	return c
}

// TestApprovedPlaceWhoseJobTheHostRefusedStillRegisters is the scenario of
// threat model §4.12: a person approved the place, the host refused that
// job, a later deployment to the same place was admitted by rule without a
// new approval and completed. The place is approved and laid, so the carrier
// registers; before the fix it was refused forever.
func TestApprovedPlaceWhoseJobTheHostRefusedStillRegisters(t *testing.T) {
	p := newPlace(t, placeDB(t), "prod")
	x := p.target(0o600, 1001)
	first := p.submit(t, p.runner, x, deployment.NeedsApproval)
	approved := p.decide(t, first, true)
	if approved.Status != "approved" || approved.JobID == uuid.Nil {
		t.Fatalf("approval decision: %+v", approved)
	}
	p.deny(t, p.runner, approved.JobID)
	// The approval is of the place: the next deployment there is admitted by
	// rule and asks no one.
	second := p.submit(t, p.runner, x, deployment.Queued)
	if second.ApprovalID != uuid.Nil || second.JobID == uuid.Nil {
		t.Fatalf("second deployment to the approved place: %+v", second)
	}
	p.deliver(t, p.runner, second.JobID)
	c := p.registers(t, "approved place laid by a rule-admitted deployment")
	if c.Version != "1" || c.LastFP != p.fp || c.RunnerID != p.runner {
		t.Fatalf("carrier not taken from the delivered job: %+v", c)
	}
	if ok, err := carriers.NewDeployEvidence(p.pool).Approved(bg, p.org, p.secret, p.md); err != nil || !ok {
		t.Fatalf("approved and delivered place is not approved for registration: %v %v", ok, err)
	}
}

// TestPlaceApprovalCountsOnlyThatPlace: an approval counts for registration
// only for the exact place it was decided on (runner, mode, owner), only once
// decided approved, only after the place's last retire, and only together
// with a completed deployment. Each case ends with its positive control: the
// one missing piece added, the same registration passes.
func TestPlaceApprovalCountsOnlyThatPlace(t *testing.T) {
	pool := placeDB(t)
	x := func(p *place) runnerproto.Target { return p.target(0o600, 1001) }
	// laidBeforeProd lays x through the fixture's runner while the secret is
	// not production yet, then makes it production: a completed job whose
	// place nobody approved, which the production path cannot produce.
	laidBeforeProd := func(t *testing.T) *place {
		p := newPlace(t, pool, "dev")
		out := p.submit(t, p.runner, x(p), deployment.Queued)
		p.deliver(t, p.runner, out.JobID)
		p.makeProd(t)
		p.refused(t, "production place nobody approved")
		return p
	}

	t.Run("approval_of_another_runner", func(t *testing.T) {
		p := laidBeforeProd(t)
		// Another runner of the same host: its place is approved and laid,
		// but the rule admits only the fixture's runner.
		other := p.addRunner(t)
		res := p.decide(t, p.submit(t, other, x(p), deployment.NeedsApproval), true)
		p.deliver(t, other, res.JobID)
		p.refused(t, "approval of another runner's place")
		p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), true)
		p.registers(t, "approval of this runner's place")
	})

	for _, tc := range []struct {
		name string
		mode uint32
		uid  int64
	}{{"approval_of_another_mode", 0o640, 1001}, {"approval_of_another_owner", 0o600, 1002}} {
		t.Run(tc.name, func(t *testing.T) {
			p := laidBeforeProd(t)
			res := p.decide(t, p.submit(t, p.runner, p.target(tc.mode, tc.uid), deployment.NeedsApproval), true)
			p.deny(t, p.runner, res.JobID)
			p.refused(t, "approval of the same path with another "+tc.name)
			p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), true)
			p.registers(t, "approval of the laid place")
		})
	}

	t.Run("approval_decided_before_retire", func(t *testing.T) {
		p := newPlace(t, pool, "prod")
		res := p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), true)
		p.deliver(t, p.runner, res.JobID)
		c := p.registers(t, "approved and laid place")
		// The carrier is taken out of management the way an approved
		// retire leaves it (the retire path is tested in retire_test.go).
		_, err := p.pool.Exec(bg, `UPDATE carriers SET state='retired',retired_at=clock_timestamp(),updated_at=clock_timestamp() WHERE org_id=$1 AND id=$2`, p.org, c.ID)
		mustOK(t, err)
		p.refused(t, "approval decided before the retire")
		res = p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), true)
		p.deliver(t, p.runner, res.JobID)
		if again := p.registers(t, "approval decided after the retire"); again.ID != c.ID {
			t.Fatalf("the place came back as another carrier: %s, was %s", again.ID, c.ID)
		}
	})

	t.Run("retire_of_another_place_keeps_the_approval", func(t *testing.T) {
		p := newPlace(t, pool, "prod")
		res := p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), true)
		p.deliver(t, p.runner, res.JobID)
		// Retires decided after the approval, each of a carrier that differs
		// from this place in exactly one coordinate: only the place's own
		// retire takes its approval back. The other host has a runner of the
		// organization, so the retire is bound to this runner, not to any.
		const otherHost = "app-2.example.test"
		p.addRunnerOn(t, otherHost)
		otherSecret := uuid.New()
		_, err := p.pool.Exec(bg, `INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref)
 SELECT $1,org_id,scope_level,scope_id,'OTHER_PASSWORD',class,type,store_id,'other-synthetic-reference' FROM secrets WHERE org_id=$2 AND id=$3`, otherSecret, p.org, p.secret)
		mustOK(t, err)
		_, err = p.pool.Exec(bg, `INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES($1,$2,$3,'1',$4,23)`,
			uuid.New(), p.org, otherSecret, p.fp)
		mustOK(t, err)
		kind, path, field := string(p.md.TargetKind), p.md.TargetPath, p.md.TargetField
		for _, c := range []struct {
			secret                  uuid.UUID
			host, kind, path, field string
		}{
			{p.secret, otherHost, kind, path, field},
			{otherSecret, p.host, kind, path, field},
			{p.secret, p.host, string(runnerproto.TargetFile), path, field},
			{p.secret, p.host, kind, "/srv/app/other.env", field},
			{p.secret, p.host, kind, path, "OTHER_PASSWORD"},
		} {
			_, err := p.pool.Exec(bg, `INSERT INTO carriers(id,org_id,secret_id,version,host,target_kind,target_path,target_field,last_fp,state,retired_at)
 VALUES($1,$2,$3,'1',$4,$5,$6,$7,$8,'retired',clock_timestamp())`, uuid.New(), p.org, c.secret, c.host, c.kind, c.path, c.field, p.fp)
			mustOK(t, err)
		}
		p.registers(t, "approved place after retires of other places")
		out := p.submit(t, p.runner, x(p), deployment.Queued)
		p.deliver(t, p.runner, out.JobID)
		p.registers(t, "approved place deployed again by rule")
	})

	t.Run("approved_place_without_completed_job", func(t *testing.T) {
		p := newPlace(t, pool, "prod")
		res := p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), true)
		p.deny(t, p.runner, res.JobID)
		p.refused(t, "approved place where nothing was laid")
		out := p.submit(t, p.runner, x(p), deployment.Queued)
		p.deliver(t, p.runner, out.JobID)
		p.registers(t, "approved place, laid")
	})

	t.Run("approval_requested", func(t *testing.T) {
		p := laidBeforeProd(t)
		pending := p.submit(t, p.runner, x(p), deployment.NeedsApproval)
		p.refused(t, "approval of the place still requested")
		p.decide(t, pending, true)
		p.registers(t, "the same approval, approved")
	})

	t.Run("approval_rejected", func(t *testing.T) {
		p := laidBeforeProd(t)
		if res := p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), false); res.Status != "rejected" {
			t.Fatalf("rejection: %+v", res)
		}
		p.refused(t, "approval of the place rejected")
		p.decide(t, p.submit(t, p.runner, x(p), deployment.NeedsApproval), true)
		p.registers(t, "a later approval of the place")
	})
}
