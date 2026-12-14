package identity

import (
	"context"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/google/uuid"
)

// RevokeSelf resolves the authenticated credential's row, never a client id.
// The second binding to p prevents revoking any other principal's token.
func (r *Repo) RevokeSelf(ctx context.Context, p Principal, token Token) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return ErrDeviceUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM tokens WHERE token_hash=$1 AND org_id=$2 AND principal_id=$3 AND kind=$4
		AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp()) FOR UPDATE`, HashToken(token), p.OrgID, p.ID, p.Kind).Scan(&id)
	if err != nil {
		return ErrTokenUnknown
	}
	if _, err = tx.Exec(ctx, `UPDATE tokens SET revoked_at=clock_timestamp() WHERE id=$1`, id); err != nil {
		return ErrDeviceUnavailable
	}
	revoked, err := r.appendIntegrationRevoked(ctx, tx, id, p, p.ActorVia())
	if err != nil {
		return err
	}
	record := principalRecord(ctx, p, audit.ActionTokenRevoke, audit.StatusOK, "")
	record.Actor.Via = p.ActorVia()
	record.Scope = p.Scope
	rec, err := r.journal.AppendTx(ctx, tx, record)
	if err != nil {
		return ErrDeviceUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrDeviceUnavailable
	}
	if revoked != nil {
		r.journal.LogCommitted(ctx, *revoked)
	}
	r.journal.LogCommitted(ctx, rec)
	return nil
}
