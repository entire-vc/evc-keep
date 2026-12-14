package rotation

import (
	"context"
	"errors"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// IncidentCarrier is the console's entire carrier projection.
type IncidentCarrier struct {
	ID     uuid.UUID `json:"id"`
	Host   string    `json:"host"`
	Status string    `json:"status"`
}

type ActiveIncident struct {
	ID           uuid.UUID         `json:"id"`
	RunID        uuid.UUID         `json:"run_id"`
	Kind         Class             `json:"kind"`
	OpenedAt     time.Time         `json:"opened_at"`
	Acknowledged bool              `json:"acknowledged"`
	Carriers     []IncidentCarrier `json:"carriers"`
}

type IncidentRepo struct {
	pool    *pgxpool.Pool
	journal audit.TransactionalJournaler
}

func NewIncidentRepo(pool *pgxpool.Pool, journal audit.TransactionalJournaler) *IncidentRepo {
	return &IncidentRepo{pool: pool, journal: journal}
}

// RecordOpen records an incident once, even if a run resumes before marking
// the incident as opened. A user decision is never undone by such a resume.
func (s *IncidentRepo) RecordOpen(ctx context.Context, r IncidentRecord) (bool, error) {
	ids := make([]uuid.UUID, 0, len(r.Carriers))
	for _, carrier := range r.Carriers {
		if id, err := uuid.Parse(carrier); err == nil {
			ids = append(ids, id)
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, ErrIncident
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockIncidentRun(ctx, tx, r); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO rotation_incidents (org_id,run_id,secret_id,kind,carrier_ids)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT (org_id,run_id,kind) DO NOTHING`,
		r.Ref.OrgID, r.RunID, r.Ref.SecretID, r.Class, ids)
	if err != nil || tx.Commit(ctx) != nil {
		return false, ErrIncident
	}
	return tag.RowsAffected() == 1, nil
}

func lockIncidentRun(ctx context.Context, tx pgx.Tx, r IncidentRecord) error {
	epoch, fenced := Epoch(ctx)
	if !fenced {
		return nil
	}
	var current int64
	err := tx.QueryRow(ctx, `SELECT lease_epoch FROM rotation_runs
		WHERE org_id=$1 AND id=$2 AND secret_id=$3 FOR UPDATE`, r.Ref.OrgID, r.RunID, r.Ref.SecretID).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && current != epoch {
		return ErrLeaseLost
	}
	if err != nil {
		return ErrIncident
	}
	return nil
}

func (s *IncidentRepo) RecordResolved(ctx context.Context, r IncidentRecord) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, ErrIncident
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockIncidentRun(ctx, tx, r); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `UPDATE rotation_incidents SET closed_at=now()
		WHERE org_id=$1 AND run_id=$2 AND kind=$3 AND secret_id=$4 AND closed_at IS NULL`,
		r.Ref.OrgID, r.RunID, r.Class, r.Ref.SecretID)
	if err != nil || tx.Commit(ctx) != nil {
		return false, ErrIncident
	}
	return tag.RowsAffected() == 1, nil
}

func (s *IncidentRepo) ListActive(ctx context.Context, org uuid.UUID, run *uuid.UUID, limit, offset int) ([]ActiveIncident, error) {
	rows, err := s.pool.Query(ctx, `SELECT incident.id, incident.run_id, incident.kind, incident.opened_at,
		incident.acknowledged_at IS NOT NULL, COALESCE(details.carriers, '[]'::jsonb)
		FROM (
		    SELECT * FROM rotation_incidents WHERE org_id=$1 AND closed_at IS NULL
		        AND ($2::uuid IS NULL OR run_id=$2)
		    ORDER BY opened_at DESC, id DESC LIMIT $3 OFFSET $4
		) incident
		LEFT JOIN LATERAL (
		    SELECT jsonb_agg(jsonb_build_object('id', bad.id, 'host', COALESCE(c.host,''),
		        'status', CASE
		            WHEN step.deploy_state='failed' THEN 'deploy failed'
		            WHEN step.verify_state='failed' THEN 'verification failed'
		            WHEN step.deploy_state='pending' OR step.verify_state='pending' THEN 'pending'
		            ELSE 'unconfirmed' END) ORDER BY bad.id) AS carriers
		    FROM (SELECT DISTINCT unnest(incident.carrier_ids) AS id) bad
		    LEFT JOIN carriers c ON c.org_id=incident.org_id AND c.secret_id=incident.secret_id AND c.id=bad.id
		    LEFT JOIN rotation_runs r ON r.id=incident.run_id AND r.org_id=incident.org_id AND r.secret_id=incident.secret_id
		    LEFT JOIN rotation_steps step ON step.run_id=r.id AND step.carrier_id=bad.id::text
		) details ON TRUE
		ORDER BY incident.opened_at DESC, incident.id DESC`, org, run, limit, offset)
	if err != nil {
		return nil, ErrIncident
	}
	defer rows.Close()
	result := make([]ActiveIncident, 0)
	for rows.Next() {
		var item ActiveIncident
		if err := rows.Scan(&item.ID, &item.RunID, &item.Kind, &item.OpenedAt, &item.Acknowledged, &item.Carriers); err != nil {
			return nil, ErrIncident
		}
		result = append(result, item)
	}
	if rows.Err() != nil {
		return nil, ErrIncident
	}
	return result, nil
}

// Decide changes the incident and appends the human decision to the same
// transaction. An already-applied action does not earn another audit record.
func (s *IncidentRepo) Decide(ctx context.Context, org, user, id uuid.UUID, closeIncident bool) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, ErrIncident
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var secretID uuid.UUID
	err = tx.QueryRow(ctx, `UPDATE rotation_incidents
		SET acknowledged_at=CASE WHEN $3 THEN acknowledged_at ELSE now() END,
		    closed_at=CASE WHEN $3 THEN now() ELSE closed_at END
		WHERE org_id=$1 AND id=$2 AND closed_at IS NULL AND ($3 OR acknowledged_at IS NULL)
		RETURNING secret_id`, org, id, closeIncident).Scan(&secretID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || s.journal == nil {
		return false, ErrIncident
	}
	action := audit.ActionRotationIncidentAcknowledged
	if closeIncident {
		action = audit.ActionRotationIncidentClosed
	}
	record, err := s.journal.AppendTx(ctx, tx, audit.Record{
		RequestID: reqid.FromContext(ctx), OrgID: org.String(), Scope: tenancy.Org(org).String(),
		Actor:  audit.Actor{Type: audit.ActorUser, ID: user.String(), Via: audit.ViaConsole},
		Action: action,
		Secret: audit.SecretRef{ID: secretID.String()},
		Target: audit.Target{Kind: "rotation_incident", Path: "/console/incidents/" + id.String()},
		Result: audit.Result{Status: audit.StatusOK},
	})
	if err != nil || tx.Commit(ctx) != nil {
		return false, ErrIncident
	}
	s.journal.LogCommitted(ctx, record)
	return true, nil
}
