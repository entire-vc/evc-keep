package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrLastOrgAdmin is returned by [Repo.SetOrgAdmin] when removing the admin
// role would leave the organization without an org-scope admin.
var ErrLastOrgAdmin = errors.New("identity: last organization admin")

// ErrNoEnrolledApprover is returned by [Repo.SetOrgAdmin] when the console
// requires a second factor and, after the removal, no user who may approve
// would have a confirmed TOTP: the same state the host command refuses to
// turn the requirement on in.
var ErrNoEnrolledApprover = errors.New("identity: no approver with a confirmed second factor would remain")

// OrgAdminChange is the outcome of [Repo.SetOrgAdmin]: the user's org-scope
// role before and after ("" for no membership) and whether anything was
// written.
type OrgAdminChange struct {
	Previous Role
	Current  Role
	Changed  bool
}

// SetOrgAdmin grants (on) or removes (off) the admin role of user at the
// organization scope of org. It is the storage half of the host command
// keep-server org-admin.
//
// Only a user of org qualifies: an agent, a service or a user of another
// organization is [ErrPrincipalNotFound], and nothing changes. Granting
// replaces the user's member or viewer role at that scope (one role per
// scope); an admin already is a no-op. Removing deletes only an admin
// membership; a user with another role or none is a no-op. Removing is
// refused with [ErrLastOrgAdmin] when no other org-scope admin would remain,
// and, while the console requires a second factor, with
// [ErrNoEnrolledApprover] when none of the remaining approvers (as
// [Repo.Approvers] counts them) is enrolled — enrolled answers that from the
// TOTP vault, which this package does not hold.
//
// A change is journaled (actor: the host command, via cli) in the same
// transaction as the membership; no record, no change. The organization's
// row is locked for the whole transaction, so two removals cannot each see
// the other's admin.
func (r *Repo) SetOrgAdmin(ctx context.Context, org, user uuid.UUID, on bool, actor string,
	enrolled func(context.Context, uuid.UUID) (bool, error)) (OrgAdminChange, error) {
	if !actorName.MatchString(actor) {
		return OrgAdminChange{}, ErrInvalidActor
	}
	if err := r.principalExists(ctx, KindUser, org, user); err != nil {
		return OrgAdminChange{}, err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return OrgAdminChange{}, fmt.Errorf("identity: set org admin: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var require bool
	err = tx.QueryRow(ctx, `SELECT console_require_2fa FROM organizations WHERE id=$1 FOR UPDATE`, org).Scan(&require)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrgAdminChange{}, ErrOrgNotFound
	}
	if err != nil {
		return OrgAdminChange{}, fmt.Errorf("identity: set org admin: database error")
	}
	scope := "org:" + org.String()
	var previous string
	err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE org_id=$1 AND user_id=$2 AND scope=$3 FOR UPDATE`,
		org, user, scope).Scan(&previous)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return OrgAdminChange{}, fmt.Errorf("identity: set org admin: database error")
	}
	change := OrgAdminChange{Previous: Role(previous), Current: Role(previous)}
	switch {
	case on && change.Previous == RoleAdmin, !on && change.Previous != RoleAdmin:
		return change, nil
	case on && previous == "":
		_, err = tx.Exec(ctx, `INSERT INTO memberships(id,org_id,user_id,scope,role) VALUES($1,$2,$3,$4,'admin')`,
			uuid.New(), org, user, scope)
		change.Current = RoleAdmin
	case on:
		_, err = tx.Exec(ctx, `UPDATE memberships SET role='admin' WHERE org_id=$1 AND user_id=$2 AND scope=$3`, org, user, scope)
		change.Current = RoleAdmin
	default:
		_, err = tx.Exec(ctx, `DELETE FROM memberships WHERE org_id=$1 AND user_id=$2 AND scope=$3`, org, user, scope)
		change.Current = ""
	}
	if err != nil {
		return OrgAdminChange{}, fmt.Errorf("identity: set org admin: database error")
	}
	if !on {
		if err := r.orgAdminRemains(ctx, tx, org, scope); err != nil {
			return OrgAdminChange{}, err
		}
		if require {
			if err := enrolledApproverRemains(ctx, tx, org, enrolled); err != nil {
				return OrgAdminChange{}, err
			}
		}
	}
	rec, err := r.journal.AppendTx(ctx, tx, audit.Record{
		RequestID: reqid.FromContext(ctx),
		OrgID:     org.String(),
		Scope:     scope,
		Actor:     audit.Actor{Type: audit.ActorSystem, ID: actor, Via: audit.ViaCLI},
		Intent: audit.Intent{Reason: audit.NewReason(fmt.Sprintf("user_id=%s role=%s previous=%s",
			user, RoleOrNone(change.Current), RoleOrNone(change.Previous)))},
		Action: audit.ActionOrgMembershipChanged,
		Result: audit.Result{Status: audit.StatusOK},
	})
	if err != nil {
		return OrgAdminChange{}, fmt.Errorf("identity: set org admin: journal error")
	}
	if err = tx.Commit(ctx); err != nil {
		return OrgAdminChange{}, fmt.Errorf("identity: set org admin: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	change.Changed = true
	return change, nil
}

// RoleOrNone names role for a receipt or a journal reason: "none" for no
// membership.
func RoleOrNone(role Role) string {
	if role == "" {
		return "none"
	}
	return string(role)
}

func (r *Repo) orgAdminRemains(ctx context.Context, tx pgx.Tx, org uuid.UUID, scope string) error {
	var admins int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM memberships m JOIN users u ON u.org_id=m.org_id AND u.id=m.user_id
 WHERE m.org_id=$1 AND m.scope=$2 AND m.role='admin' AND u.status='active'`,
		org, scope).Scan(&admins); err != nil {
		return fmt.Errorf("identity: set org admin: database error")
	}
	if admins == 0 {
		return ErrLastOrgAdmin
	}
	return nil
}

// enrolledApproverRemains applies the host command's own "require on"
// predicate to the state inside tx: some approver has a confirmed TOTP.
func enrolledApproverRemains(ctx context.Context, tx pgx.Tx, org uuid.UUID, enrolled func(context.Context, uuid.UUID) (bool, error)) error {
	approvers, err := approvers(ctx, tx, org)
	if err != nil {
		return err
	}
	for _, u := range approvers {
		ok, err := enrolled(ctx, u)
		if err != nil {
			return fmt.Errorf("identity: set org admin: second factor state error")
		}
		if ok {
			return nil
		}
	}
	return ErrNoEnrolledApprover
}
