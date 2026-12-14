package rotation

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestIncidentStaleEpochAndFailedAuditLeaveIncidentActive(t *testing.T) {
	f := newFx(t)
	run := seedRun(t, f, f.ref.OrgID, f.ref.SecretID, StateFailed, ClassDeployFailed, "1", "2", time.Now())
	if _, err := f.pool.Exec(f.ctx, "UPDATE rotation_runs SET lease_epoch=2 WHERE id=$1", run); err != nil {
		t.Fatal("seed newer rotation lease")
	}
	repo := NewIncidentRepo(f.pool, nil)
	rec := IncidentRecord{Ref: f.ref, RunID: run, Class: ClassDeployFailed}
	if changed, err := repo.RecordOpen(withEpoch(f.ctx, 1), rec); changed || !errors.Is(err, ErrLeaseLost) {
		t.Fatal("stale epoch opened an incident")
	}
	if changed, err := repo.RecordOpen(withEpoch(f.ctx, 2), rec); err != nil || !changed {
		t.Fatal("current epoch could not open an incident")
	}
	if changed, err := repo.RecordResolved(withEpoch(f.ctx, 1), rec); changed || !errors.Is(err, ErrLeaseLost) {
		t.Fatal("stale epoch resolved an incident")
	}
	active, err := repo.ListActive(f.ctx, f.ref.OrgID, &run, 25, 0)
	if err != nil || len(active) != 1 {
		t.Fatal("expected one active incident after stale resolve")
	}
	if changed, err := repo.Decide(f.ctx, f.ref.OrgID, uuid.New(), active[0].ID, true); changed || !errors.Is(err, ErrIncident) {
		t.Fatal("close without audit journal succeeded")
	}
	active, err = repo.ListActive(f.ctx, f.ref.OrgID, &run, 25, 0)
	if err != nil || len(active) != 1 {
		t.Fatal("unaudited close changed the incident state")
	}
	if changed, err := repo.RecordResolved(withEpoch(f.ctx, 2), rec); err != nil || !changed {
		t.Fatal("current epoch could not resolve the incident")
	}
}
