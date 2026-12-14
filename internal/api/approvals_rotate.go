package api

import (
	"context"
	"errors"
	"sort"

	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/google/uuid"
)

// RotationApprovals is what the console needs of rotation approvals; the
// rotation service implements it. They live in the same approval_requests as
// deployment approvals and are decided on the same pages.
type RotationApprovals interface {
	GetRotationApproval(ctx context.Context, org, id uuid.UUID) (deployment.Approval, error)
	ListRotationApprovals(ctx context.Context, org uuid.UUID, limit int) ([]deployment.Approval, error)
	DecideRotation(ctx context.Context, in deployment.DecideInput) (deployment.DecideResult, error)
}

// mergedApprovals is the console's view of both kinds of approval. dep may be
// nil when only rotations are served.
type mergedApprovals struct {
	dep ApprovalService
	rot RotationApprovals
}

func (m mergedApprovals) GetApproval(ctx context.Context, org, id uuid.UUID) (deployment.Approval, error) {
	a, err := m.rot.GetRotationApproval(ctx, org, id)
	if !errors.Is(err, deployment.ErrNotFound) {
		return a, err
	}
	if m.dep == nil {
		return deployment.Approval{}, deployment.ErrNotFound
	}
	return m.dep.GetApproval(ctx, org, id)
}

// ApprovalOrg forwards the console's pre-session lookup to the deployment
// approvals, whose table holds every kind; without them the link falls back
// to the plain sign-in page.
func (m mergedApprovals) ApprovalOrg(ctx context.Context, id uuid.UUID) (uuid.UUID, error) {
	if lookup, ok := m.dep.(approvalOrgs); ok {
		return lookup.ApprovalOrg(ctx, id)
	}
	return uuid.Nil, deployment.ErrNotFound
}

func (m mergedApprovals) ListApprovals(ctx context.Context, org uuid.UUID, limit int) ([]deployment.Approval, error) {
	out, err := m.rot.ListRotationApprovals(ctx, org, limit)
	if err != nil {
		return nil, err
	}
	if m.dep != nil {
		more, err := m.dep.ListApprovals(ctx, org, limit)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	open := func(a deployment.Approval) bool { return a.Status == "requested" }
	sort.SliceStable(out, func(i, j int) bool {
		if open(out[i]) != open(out[j]) {
			return open(out[i])
		}
		return out[i].RequestedAt.After(out[j].RequestedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m mergedApprovals) Decide(ctx context.Context, in deployment.DecideInput) (deployment.DecideResult, error) {
	res, err := m.rot.DecideRotation(ctx, in)
	if !errors.Is(err, deployment.ErrNotFound) {
		return res, err
	}
	if m.dep == nil {
		return deployment.DecideResult{}, deployment.ErrNotFound
	}
	return m.dep.Decide(ctx, in)
}

// withRotationApprovals gives the console the rotation approvals too, when
// the rotation service holds any; otherwise the console is left as it was.
func withRotationApprovals(dep ApprovalService, rotations any) ApprovalService {
	if ra, ok := rotations.(RotationApprovals); ok {
		return mergedApprovals{dep: dep, rot: ra}
	}
	return dep
}

// RetireApprovals is what the console needs of carrier retire approvals; the
// carrier service implements it. They live in the same approval_requests and
// are decided on the same pages by a different human admin.
type RetireApprovals interface {
	GetRetireApproval(ctx context.Context, org, id uuid.UUID) (deployment.Approval, error)
	ListRetireApprovals(ctx context.Context, org uuid.UUID, limit int) ([]deployment.Approval, error)
	DecideRetire(ctx context.Context, in deployment.DecideInput) (deployment.DecideResult, error)
}

// retireApprovals presents retire approvals in the shape mergedApprovals
// merges, so the console reads all three kinds through one chain.
type retireApprovals struct{ r RetireApprovals }

func (a retireApprovals) GetRotationApproval(ctx context.Context, org, id uuid.UUID) (deployment.Approval, error) {
	return a.r.GetRetireApproval(ctx, org, id)
}

func (a retireApprovals) ListRotationApprovals(ctx context.Context, org uuid.UUID, limit int) ([]deployment.Approval, error) {
	return a.r.ListRetireApprovals(ctx, org, limit)
}

func (a retireApprovals) DecideRotation(ctx context.Context, in deployment.DecideInput) (deployment.DecideResult, error) {
	return a.r.DecideRetire(ctx, in)
}

// withRetireApprovals gives the console the carrier retire approvals too,
// when the carrier service holds any; otherwise the console is left as it was.
func withRetireApprovals(dep ApprovalService, carriersSvc any) ApprovalService {
	if ra, ok := carriersSvc.(RetireApprovals); ok {
		return mergedApprovals{dep: dep, rot: retireApprovals{r: ra}}
	}
	return dep
}
