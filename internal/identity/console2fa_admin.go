package identity

import (
	"context"
	"fmt"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RecordTOTPEnrolled journals that p confirmed a console TOTP factor and
// closes p's enrollment window in the same transaction, so the rest of the
// window cannot be used to enrol another. The TOTP vault, not this package,
// holds the factor; the console calls this right after the vault confirmed.
func (r *Repo) RecordTOTPEnrolled(ctx context.Context, p Principal) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("identity: record totp enrolled: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `DELETE FROM console_enroll_windows WHERE org_id=$1 AND user_id=$2`, p.OrgID, p.ID); err != nil {
		return fmt.Errorf("identity: record totp enrolled: database error")
	}
	rec, err := r.journal.AppendTx(ctx, tx, principalRecord(ctx, p, audit.ActionTOTPEnrolled, audit.StatusOK, "factor=totp"))
	if err != nil {
		return fmt.Errorf("identity: record totp enrolled: journal error")
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("identity: record totp enrolled: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	return nil
}

// ResetSecondFactor is the storage half of the host command that resets a
// person's console second factor (R5): every recovery code of the user is
// deleted, an enrollment window of ttl is opened, and the reset is journaled
// (actor: the host command, via cli), all in one transaction. The TOTP
// vault erases the factor itself before this is called.
func (r *Repo) ResetSecondFactor(ctx context.Context, org, user uuid.UUID, ttl time.Duration, actor string) (revokedCodes int64, err error) {
	if !actorName.MatchString(actor) {
		return 0, ErrInvalidActor
	}
	if ttl <= 0 || ttl > MaxEnrollWindow {
		return 0, ErrInvalidWindow
	}
	if err := r.principalExists(ctx, KindUser, org, user); err != nil {
		return 0, err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("identity: reset second factor: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE org_id=$1 AND user_id=$2`, org, user)
	if err != nil {
		return 0, fmt.Errorf("identity: reset second factor: database error")
	}
	now := time.Now().UTC()
	_, err = tx.Exec(ctx, `INSERT INTO console_enroll_windows(org_id,user_id,opened_at,expires_at) VALUES($1,$2,$3,$4)
	 ON CONFLICT (org_id,user_id) DO UPDATE SET opened_at=EXCLUDED.opened_at, expires_at=EXCLUDED.expires_at`,
		org, user, now, now.Add(ttl))
	if err != nil {
		return 0, fmt.Errorf("identity: reset second factor: database error")
	}
	rec, err := r.journal.AppendTx(ctx, tx, audit.Record{
		RequestID: reqid.FromContext(ctx),
		OrgID:     org.String(),
		Scope:     "org:" + org.String(),
		Actor:     audit.Actor{Type: audit.ActorSystem, ID: actor, Via: audit.ViaCLI},
		Intent: audit.Intent{Reason: audit.NewReason(fmt.Sprintf("user_id=%s factor=totp recovery_codes_revoked=%d enroll_window_minutes=%d",
			user, tag.RowsAffected(), int(ttl/time.Minute)))},
		Action: audit.ActionTOTPReset,
		Result: audit.Result{Status: audit.StatusOK},
	})
	if err != nil {
		return 0, fmt.Errorf("identity: reset second factor: journal error")
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("identity: reset second factor: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	return tag.RowsAffected(), nil
}

// Approvers lists the users of org whose role at some scope grants
// [PermApprove]. The host command that turns the console's second factor
// requirement on checks that one of them has a confirmed TOTP.
func (r *Repo) Approvers(ctx context.Context, org uuid.UUID) ([]uuid.UUID, error) {
	return approvers(ctx, r.db, org)
}

// approvers is [Repo.Approvers] over q: the pool, or a transaction that
// already changed a membership ([Repo.SetOrgAdmin]).
func approvers(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, org uuid.UUID) ([]uuid.UUID, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT m.user_id,m.role FROM memberships m
 JOIN users u ON u.org_id=m.org_id AND u.id=m.user_id WHERE m.org_id=$1 AND u.status='active' ORDER BY m.user_id`, org)
	if err != nil {
		return nil, fmt.Errorf("identity: approvers: database error")
	}
	defer rows.Close()
	seen := map[uuid.UUID]bool{}
	var out []uuid.UUID
	for rows.Next() {
		var (
			id   uuid.UUID
			role string
		)
		if err := rows.Scan(&id, &role); err != nil {
			return nil, fmt.Errorf("identity: approvers: database error")
		}
		if PermissionsForRole(Role(role))[PermApprove] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("identity: approvers: database error")
	}
	return out, nil
}
