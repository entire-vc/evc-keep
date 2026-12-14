package app

import (
	"context"
	"testing"

	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/google/uuid"
)

// fakeRetireApprovals knows one retire approval; every other id is absent.
type fakeRetireApprovals struct {
	id      uuid.UUID
	decided int
}

func (f *fakeRetireApprovals) GetRetireApproval(_ context.Context, _, id uuid.UUID) (deployment.Approval, error) {
	if id != f.id {
		return deployment.Approval{}, deployment.ErrNotFound
	}
	return deployment.Approval{ID: id, Status: "requested", Retire: true}, nil
}

func (f *fakeRetireApprovals) DecideRetire(_ context.Context, in deployment.DecideInput) (deployment.DecideResult, error) {
	if in.ApprovalID != f.id {
		return deployment.DecideResult{}, deployment.ErrNotFound
	}
	f.decided++
	return deployment.DecideResult{Status: "approved"}, nil
}

// TestGateSourceRoutesRetireApprovals: a Mesh gate card for a retire
// approval is read and decided by the carrier service, not passed on to the
// deployment repository (nil here, so a fall-through would panic).
func TestGateSourceRoutesRetireApprovals(t *testing.T) {
	car := &fakeRetireApprovals{id: uuid.New()}
	g := gateSource{car: car}
	org := uuid.New()
	a, err := g.GetApproval(context.Background(), org, car.id)
	if err != nil || a.ID != car.id || !a.Retire {
		t.Fatalf("retire approval through the gate: %+v %v", a, err)
	}
	res, err := g.Decide(context.Background(), deployment.DecideInput{OrgID: org, ApprovalID: car.id, Approve: true})
	if err != nil || res.Status != "approved" || car.decided != 1 {
		t.Fatalf("retire decision through the gate: %+v %v (decided %d)", res, err, car.decided)
	}
}
