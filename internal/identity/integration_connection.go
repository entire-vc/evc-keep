package identity

import (
	"context"
	"errors"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrConnectionNotFound = errors.New("identity: connection unavailable")
	ErrConnectionGone     = errors.New("identity: connection revoked or expired")
	ErrMappingConflict    = errors.New("identity: mapping confirmation conflict")
	ErrMappingGone        = errors.New("identity: mapping confirmation unavailable")
)

type integrationConnection struct {
	revision, token, sponsor uuid.UUID
	unavailable              bool
}

func lockIntegrationOrg(ctx context.Context, tx pgx.Tx, org uuid.UUID) error {
	var id uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM organizations WHERE id=$1 FOR SHARE`, org).Scan(&id); err != nil {
		return connectionQueryError(err)
	}
	return nil
}

func connectionQueryError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConnectionNotFound
	}
	return ErrDeviceUnavailable
}

// A connection lives and dies with the token issued in the same transaction.
// Holding both locks serializes mapping operations with revocation and
// reconnects, and keeps the selected revision stable through commit.
func lockIntegrationConnection(ctx context.Context, tx pgx.Tx, org, id, onlyToken uuid.UUID, replacing bool) (integrationConnection, error) {
	var c integrationConnection
	query := `SELECT c.revision,c.token_id,c.sponsor_id,
		t.revoked_at IS NOT NULL OR (t.expires_at IS NOT NULL AND t.expires_at<=clock_timestamp())
		FROM integration_connections c JOIN tokens t ON t.id=c.token_id AND t.org_id=c.org_id
		WHERE c.org_id=$1 AND c.id=$2 AND ($3::uuid IS NULL OR c.token_id=$3)`
	if replacing {
		query += ` FOR UPDATE OF c,t`
	} else {
		query += ` FOR SHARE OF c,t`
	}
	if err := tx.QueryRow(ctx, query, org, id, optionalUUID(onlyToken)).Scan(&c.revision, &c.token, &c.sponsor, &c.unavailable); err != nil {
		return integrationConnection{}, connectionQueryError(err)
	}
	return c, nil
}

func optionalUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// The old connection may already have expired or been revoked. Its sponsor
// and org still bind the supersede authority, and only one successor can
// claim it. Revocation of the prior token occurs only on successful issuance.
func reconnectPrior(ctx context.Context, tx pgx.Tx, org, human, prior uuid.UUID, issuing bool) (integrationConnection, error) {
	var sponsor uuid.UUID
	err := tx.QueryRow(ctx, `SELECT sponsor_id FROM integration_connections WHERE org_id=$1 AND id=$2`, org, prior).Scan(&sponsor)
	if errors.Is(err, pgx.ErrNoRows) {
		return integrationConnection{}, ErrDeviceDenied
	}
	if err != nil {
		return integrationConnection{}, ErrDeviceUnavailable
	}
	if human != sponsor {
		role, err := deviceRole(ctx, tx, org, human, "org:"+org.String())
		if err != nil || role != string(RoleAdmin) {
			return integrationConnection{}, ErrDeviceDenied
		}
	}
	c, err := lockIntegrationConnection(ctx, tx, org, prior, uuid.Nil, issuing)
	if err != nil {
		return integrationConnection{}, err
	}
	var superseded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM integration_connections WHERE supersedes_connection_id=$1)`, prior).Scan(&superseded); err != nil {
		return integrationConnection{}, ErrDeviceUnavailable
	}
	if superseded || c.sponsor != sponsor {
		return integrationConnection{}, ErrDeviceDecided
	}
	return c, nil
}

func (r *Repo) appendIntegrationRevoked(ctx context.Context, tx pgx.Tx, tokenID uuid.UUID, actor Principal, via audit.ActorVia) (*audit.Record, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM integration_connections WHERE org_id=$1 AND token_id=$2`, actor.OrgID, tokenID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrDeviceUnavailable
	}
	rec := principalRecord(ctx, actor, audit.ActionIntegrationConnectionRevoked, audit.StatusOK, "connection_id="+id.String())
	rec.Actor.Via = via
	rec.Scope = "org:" + actor.OrgID.String()
	committed, err := r.journal.AppendTx(ctx, tx, rec)
	if err != nil {
		return nil, ErrDeviceUnavailable
	}
	return &committed, nil
}
