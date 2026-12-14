package deployment

import (
	"errors"
	"testing"

	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

func (f fixture) retireCarrier(t *testing.T, id uuid.UUID) {
	t.Helper()
	if _, err := f.pool.Exec(f.ctx, `UPDATE carriers SET state='retired',retired_at=now() WHERE id=$1`, id); err != nil {
		t.Fatal("retire carrier")
	}
}

// TestVerifySkipsRetiredCarriers: a retired carrier gets no verify item or
// job, and a verify answer that arrives after the retire does not revive it.
func TestVerifySkipsRetiredCarriers(t *testing.T) {
	f := newFixture(t)
	live := f.carrier(t, "test-host", "/srv/live")
	late := f.carrier(t, "test-host", "/srv/late")
	retired := f.carrier(t, "test-host", "/srv/retired")
	f.retireCarrier(t, retired)
	rep, err := f.repo.SubmitVerify(f.ctx, f.verifyRequest(t))
	if err != nil {
		t.Fatal("submit verify failed")
	}
	got := states(rep)
	if _, listed := got[retired]; listed || got[live] != VerifyPending || got[late] != VerifyPending || len(got) != 2 {
		t.Fatalf("verify items: %v", got)
	}
	var jobs int
	if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM carrier_verification_items WHERE org_id=$1 AND carrier_id=$2`, f.org, retired).Scan(&jobs); err != nil || jobs != 0 {
		t.Fatalf("retired carrier has %d verify items (%v)", jobs, err)
	}
	job := f.verifyJob(t, late)
	f.retireCarrier(t, late)
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal("begin")
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, _, err = ApplyVerifyResultTx(f.ctx, tx, f.org, job, runnerproto.Result{ErrorClass: runnerproto.ErrClassTargetWrite}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal("commit")
	}
	if s, _, _ := f.carrierRow(t, late); s != "retired" {
		t.Fatalf("a late verify answer moved a retired carrier to %q", s)
	}
}

// TestDiscoverReportsARetiredCarriersFileAsSprawl: the file of a retired
// carrier is no longer a managed place; holding a known value it is sprawl.
func TestDiscoverReportsARetiredCarriersFileAsSprawl(t *testing.T) {
	f := newFixture(t)
	kept := f.fileCarrier(t, "/srv/kept.env", "DB_PASSWORD")
	retired := f.fileCarrier(t, "/srv/retired.env", "DB_PASSWORD")
	f.retireCarrier(t, retired)
	in := f.discoverRequest(t)
	if _, err := f.repo.SubmitDiscover(f.ctx, in); err != nil {
		t.Fatal(err)
	}
	sum, err := f.applyDiscover(t, f.discoverJob(t, in.RequestID), okReport(
		finding("/srv/kept.env", "DB_PASSWORD", currentFP),
		finding("/srv/retired.env", "DB_PASSWORD", currentFP),
	))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Match != 1 || sum.Sprawl != 1 || sum.UnknownFind != 0 {
		t.Fatalf("summary: %+v", sum)
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE discovery_jobs SET status='completed',issued_at=now(),result='{"ok":true}' WHERE org_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	rep, err := f.repo.DiscoverReport(f.ctx, f.org, in.RequestID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range rep.Items {
		switch it.Path {
		case "/srv/kept.env":
			if it.Verdict != VerdictMatch || it.CarrierID != kept {
				t.Errorf("kept: %+v", it)
			}
		case "/srv/retired.env":
			if it.Verdict != VerdictSprawl || it.CarrierID != uuid.Nil {
				t.Errorf("retired carrier's file: %+v", it)
			}
		default:
			t.Errorf("unexpected line %s", it.Path)
		}
	}
}

// TestDiscoverCapIgnoresRetiredCarriers: retired carriers do not count
// toward the per-host discovery cap; the same rows registered do.
func TestDiscoverCapIgnoresRetiredCarriers(t *testing.T) {
	f := newFixture(t)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO carriers(id,org_id,secret_id,version,host,target_kind,target_path,target_field,last_fp,state)
	 SELECT gen_random_uuid(),$1,$2,'v1','test-host','env-file','/srv/cap-'||g||'.env','DB_PASSWORD',$3,'registered' FROM generate_series(1,$4::int) g`,
		f.org, f.secret, currentFP, MaxDiscoverCarriers+1); err != nil {
		t.Fatalf("insert carriers: %v", err)
	}
	// Positive control: as registered carriers they are over the cap.
	if _, err := f.repo.SubmitDiscover(f.ctx, f.discoverRequest(t)); !errors.Is(err, ErrDiscoverTooManyCarriers) {
		t.Fatalf("registered over the cap: %v", err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE carriers SET state='retired',retired_at=now() WHERE org_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.SubmitDiscover(f.ctx, f.discoverRequest(t)); err != nil {
		t.Fatalf("retired carriers counted toward the cap: %v", err)
	}
}
