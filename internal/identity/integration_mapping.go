package identity

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IntegrationHostMapping is the complete metadata response. Credentials and
// registration attributes are never selected into this type.
type IntegrationHostMapping struct {
	OrgID        uuid.UUID `json:"org_id"`
	ConnectionID uuid.UUID `json:"connection_id"`
	Revision     uuid.UUID `json:"revision"`
	HostID       string    `json:"host_id"`
	RunnerID     uuid.UUID `json:"runner_id"`
	RunnerStatus string    `json:"runner_status"`
	ConfirmedAt  time.Time `json:"confirmed_at"`
}

type IntegrationMappingChoice struct {
	OrgID, ConnectionID, Revision, RunnerID uuid.UUID
	HostID                                  string
}

type IntegrationMappingDecision struct {
	IntegrationMappingChoice
	ID   uuid.UUID
	Hash string
}

type IntegrationMappingRunner struct {
	ID   uuid.UUID
	Host string
}

type IntegrationMappingPreview struct {
	OrgID, ConnectionID, Revision uuid.UUID
	Runners                       []IntegrationMappingRunner
	Mappings                      []IntegrationMappingChoice
	Decision                      *IntegrationMappingDecision
}

func ValidIntegrationHostID(host string) bool {
	return host != "" && utf8.ValidString(host) && utf8.RuneCountInString(host) <= 128 &&
		strings.IndexFunc(host, func(r rune) bool { return r < ' ' || r == 0x7f }) < 0
}

func lockMappingAdmin(ctx context.Context, tx pgx.Tx, session Session) error {
	if !deviceHuman(session) || session.binding == ([32]byte{}) {
		return ErrDeviceDenied
	}
	p := session.Principal
	if err := lockIntegrationOrg(ctx, tx, p.OrgID); err != nil {
		return err
	}
	role, err := deviceRole(ctx, tx, p.OrgID, p.ID, "org:"+p.OrgID.String())
	if err != nil || role != string(RoleAdmin) {
		return ErrDeviceDenied
	}

	// Lock the exact console session and its primary login. OIDC provider and
	// subject state is held stable by the org and user locks above.
	var tokenHash []byte
	err = tx.QueryRow(ctx, `SELECT s.token_hash FROM console_sessions s
		JOIN organizations o ON o.id=s.org_id
		JOIN users u ON u.org_id=s.org_id AND u.id=s.principal_id
		WHERE s.id_hash=$1 AND s.org_id=$2 AND s.principal_id=$3 AND s.kind='u'
		  AND s.aal=2 AND s.csrf=$4 AND s.expires_at>clock_timestamp()
		  AND (s.auth_method='token' OR (s.auth_method='oidc' AND o.console_oidc_enabled
			AND s.oidc_issuer=o.console_oidc_issuer AND s.oidc_client_id=o.console_oidc_client_id
			AND s.oidc_subject_scheme=o.console_oidc_subject_scheme AND s.oidc_subject_ref=u.external_ref))
		FOR SHARE OF s`, session.binding[:], p.OrgID, p.ID, session.CSRF).Scan(&tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDeviceDenied
	}
	if err != nil {
		return ErrDeviceUnavailable
	}
	if tokenHash == nil {
		return nil
	}
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM tokens WHERE token_hash=$1 AND org_id=$2 AND principal_id=$3 AND kind='u'
		AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp()) FOR SHARE`,
		tokenHash, p.OrgID, p.ID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDeviceDenied
	}
	if err != nil {
		return ErrDeviceUnavailable
	}
	return nil
}

func lockMappingRunner(ctx context.Context, tx pgx.Tx, org, runner uuid.UUID) error {
	var revoked bool
	err := tx.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM runners WHERE org_id=$1 AND id=$2 FOR SHARE`, org, runner).Scan(&revoked)
	if err != nil {
		return connectionQueryError(err)
	}
	if revoked {
		return ErrMappingConflict
	}
	return nil
}

func mappingConfirmationHash(session Session, decision IntegrationMappingDecision) []byte {
	// Marshal a fixed-order tuple, with no credential or secret values.
	binding, _ := json.Marshal(struct {
		ID      uuid.UUID
		Session [32]byte
		Admin   uuid.UUID
		Choice  IntegrationMappingChoice
	}{decision.ID, session.binding, session.Principal.ID, decision.IntegrationMappingChoice})
	return deviceHash(string(binding))
}

func (r *Repo) PreviewIntegrationMapping(ctx context.Context, session Session, connection uuid.UUID, host string, runner uuid.UUID) (IntegrationMappingPreview, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return IntegrationMappingPreview{}, ErrDeviceUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockMappingAdmin(ctx, tx, session); err != nil {
		return IntegrationMappingPreview{}, err
	}
	org := session.Principal.OrgID
	c, err := lockIntegrationConnection(ctx, tx, org, connection, uuid.Nil, false)
	if err != nil {
		return IntegrationMappingPreview{}, err
	}
	if c.unavailable {
		return IntegrationMappingPreview{}, ErrConnectionGone
	}
	out := IntegrationMappingPreview{OrgID: org, ConnectionID: connection, Revision: c.revision}
	if err := loadMappingChoices(ctx, tx, &out); err != nil {
		return IntegrationMappingPreview{}, ErrDeviceUnavailable
	}
	if host != "" {
		if !ValidIntegrationHostID(host) {
			return IntegrationMappingPreview{}, ErrMappingConflict
		}
		if err := lockMappingRunner(ctx, tx, org, runner); err != nil {
			return IntegrationMappingPreview{}, err
		}
		decision := IntegrationMappingDecision{
			ID: uuid.New(),
			IntegrationMappingChoice: IntegrationMappingChoice{
				OrgID: org, ConnectionID: connection, Revision: c.revision, HostID: host, RunnerID: runner,
			},
		}
		hash := mappingConfirmationHash(session, decision)
		if _, err := tx.Exec(ctx, `DELETE FROM integration_mapping_challenges
			WHERE session_id=$1 AND expires_at<=clock_timestamp()`, session.binding[:]); err != nil {
			return IntegrationMappingPreview{}, ErrDeviceUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO integration_mapping_challenges
			(id,session_id,admin_principal_id,org_id,connection_id,revision,host_id,runner_id,confirmation_hash,expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp()+interval '300 seconds')`,
			decision.ID, session.binding[:], session.Principal.ID, org, connection, c.revision, host, runner, hash); err != nil {
			return IntegrationMappingPreview{}, ErrDeviceUnavailable
		}
		decision.Hash = hex.EncodeToString(hash)
		out.Decision = &decision
	}
	if err := tx.Commit(ctx); err != nil {
		return IntegrationMappingPreview{}, ErrDeviceUnavailable
	}
	return out, nil
}

func loadMappingChoices(ctx context.Context, tx pgx.Tx, out *IntegrationMappingPreview) error {
	rows, err := tx.Query(ctx, `SELECT id,host FROM runners WHERE org_id=$1 AND revoked_at IS NULL ORDER BY host,id`, out.OrgID)
	if err != nil {
		return err
	}
	out.Runners, err = pgx.CollectRows(rows, pgx.RowToStructByPos[IntegrationMappingRunner])
	if err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT m.org_id,m.connection_id,m.revision,m.runner_id,m.host_id
		FROM integration_host_mappings m JOIN runners r ON r.org_id=m.org_id AND r.id=m.runner_id
		WHERE m.org_id=$1 AND m.connection_id=$2 AND m.revision=$3 AND r.revoked_at IS NULL ORDER BY m.host_id`,
		out.OrgID, out.ConnectionID, out.Revision)
	if err != nil {
		return err
	}
	out.Mappings, err = pgx.CollectRows(rows, pgx.RowToStructByPos[IntegrationMappingChoice])
	return err
}

func (r *Repo) ConfirmIntegrationMapping(ctx context.Context, session Session, pathID uuid.UUID, d IntegrationMappingDecision) error {
	if pathID != d.ConnectionID || session.Principal.OrgID != d.OrgID || !ValidIntegrationHostID(d.HostID) {
		return ErrMappingConflict
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return ErrDeviceUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockMappingAdmin(ctx, tx, session); err != nil {
		return err
	}
	c, err := lockIntegrationConnection(ctx, tx, d.OrgID, pathID, uuid.Nil, false)
	if err != nil {
		return err
	}
	if c.unavailable {
		return ErrConnectionGone
	}
	if c.revision != d.Revision {
		return ErrMappingConflict
	}
	if err := verifyMappingChallenge(ctx, tx, session, d); err != nil {
		return err
	}
	if err := lockMappingRunner(ctx, tx, d.OrgID, d.RunnerID); err != nil {
		return err
	}

	var confirmed time.Time
	err = tx.QueryRow(ctx, `UPDATE integration_mapping_challenges ch SET consumed_at=clock_timestamp()
		FROM console_sessions s LEFT JOIN tokens login ON login.token_hash=s.token_hash
		CROSS JOIN tokens connection_token
		WHERE ch.id=$1 AND ch.session_id=s.id_hash AND ch.consumed_at IS NULL AND ch.expires_at>clock_timestamp()
		  AND s.expires_at>clock_timestamp() AND (s.token_hash IS NULL OR login.expires_at IS NULL OR login.expires_at>clock_timestamp())
		  AND connection_token.id=$2 AND (connection_token.expires_at IS NULL OR connection_token.expires_at>clock_timestamp())
		RETURNING ch.consumed_at`, d.ID, c.token).Scan(&confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrMappingGone
	}
	if err != nil {
		return ErrDeviceUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO integration_host_mappings
		(org_id,connection_id,revision,host_id,runner_id,confirmed_at) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (connection_id,revision,host_id) DO UPDATE SET runner_id=excluded.runner_id,confirmed_at=excluded.confirmed_at`,
		d.OrgID, pathID, d.Revision, d.HostID, d.RunnerID, confirmed)
	if err != nil {
		return ErrDeviceUnavailable
	}
	rec := principalRecord(ctx, session.Principal, audit.ActionIntegrationMappingConfirmed, audit.StatusOK,
		"connection_id="+pathID.String()+" runner_id="+d.RunnerID.String())
	rec.Scope = "org:" + d.OrgID.String()
	rec, err = r.journal.AppendTx(ctx, tx, rec)
	if err != nil || tx.Commit(ctx) != nil {
		return ErrDeviceUnavailable
	}
	r.journal.LogCommitted(ctx, rec)
	return nil
}

func verifyMappingChallenge(ctx context.Context, tx pgx.Tx, session Session, decision IntegrationMappingDecision) error {
	var stored IntegrationMappingChoice
	var sessionID, hash []byte
	var admin uuid.UUID
	var expired, used bool
	err := tx.QueryRow(ctx, `SELECT org_id,connection_id,revision,host_id,runner_id,session_id,
		admin_principal_id,confirmation_hash,expires_at<=clock_timestamp(),consumed_at IS NOT NULL
		FROM integration_mapping_challenges WHERE id=$1 FOR UPDATE`, decision.ID).
		Scan(&stored.OrgID, &stored.ConnectionID, &stored.Revision, &stored.HostID, &stored.RunnerID, &sessionID,
			&admin, &hash, &expired, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrMappingGone
	}
	if err != nil {
		return ErrDeviceUnavailable
	}
	if expired {
		return ErrMappingGone
	}
	// The form and the persisted tuple must both match the original challenge.
	// Comparing the canonical hex encoding also rejects case changes.
	if used || stored != decision.IntegrationMappingChoice || admin != session.Principal.ID ||
		!bytes.Equal(sessionID, session.binding[:]) ||
		subtle.ConstantTimeCompare(hash, mappingConfirmationHash(session, decision)) != 1 ||
		subtle.ConstantTimeCompare([]byte(decision.Hash), []byte(hex.EncodeToString(hash))) != 1 {
		return ErrMappingConflict
	}
	return nil
}

// ReadIntegrationMapping requires the exact org scope and live metadata
// rights in the same transaction as the lookup. Profile tokens can only
// read their own connection, even if the sponsor administers the org.
func (r *Repo) ReadIntegrationMapping(ctx context.Context, p Principal, d IntegrationMappingChoice) (IntegrationHostMapping, error) {
	if p.OrgID != d.OrgID || p.Scope != "org:"+p.OrgID.String() || p.TokenID == uuid.Nil {
		return IntegrationHostMapping{}, ErrConnectionNotFound
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return IntegrationHostMapping{}, ErrDeviceUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockMappingReader(ctx, tx, p); err != nil {
		return IntegrationHostMapping{}, err
	}
	onlyToken := uuid.Nil
	if p.IntegrationProfile != "" {
		onlyToken = p.TokenID
	}
	c, err := lockIntegrationConnection(ctx, tx, p.OrgID, d.ConnectionID, onlyToken, false)
	if err != nil {
		return IntegrationHostMapping{}, err
	}
	if c.unavailable {
		return IntegrationHostMapping{}, ErrConnectionGone
	}
	if c.revision != d.Revision {
		return IntegrationHostMapping{}, ErrMappingConflict
	}
	out := IntegrationHostMapping{OrgID: p.OrgID, ConnectionID: d.ConnectionID, Revision: c.revision, HostID: d.HostID,
		RunnerStatus: "offline"} // Runner inventory does not record a heartbeat.
	err = tx.QueryRow(ctx, `SELECT m.runner_id,m.confirmed_at
		FROM integration_host_mappings m JOIN runners r ON r.org_id=m.org_id AND r.id=m.runner_id
		WHERE m.org_id=$1 AND m.connection_id=$2 AND m.revision=$3 AND m.host_id=$4
			AND r.revoked_at IS NULL FOR SHARE OF r`, p.OrgID, d.ConnectionID, c.revision, d.HostID).
		Scan(&out.RunnerID, &out.ConfirmedAt)
	if err != nil {
		return IntegrationHostMapping{}, connectionQueryError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return IntegrationHostMapping{}, ErrDeviceUnavailable
	}
	return out, nil
}

func lockMappingReader(ctx context.Context, tx pgx.Tx, p Principal) error {
	user := p.ID
	switch p.Kind {
	case KindUser:
	case KindAgent:
		err := tx.QueryRow(ctx, `SELECT sponsor_user_id FROM agents WHERE org_id=$1 AND id=$2
			AND status='active' AND integration_profile=$3 FOR SHARE`, p.OrgID, p.ID, p.IntegrationProfile).Scan(&user)
		if err != nil {
			return connectionQueryError(err)
		}
	default:
		return ErrConnectionNotFound
	}
	// read_metadata is a default agent permission and is bounded by the
	// sponsor's exact role. deviceRole applies the same check for humans.
	if _, err := deviceRole(ctx, tx, p.OrgID, user, p.Scope); err != nil {
		return ErrConnectionNotFound
	}
	var revoked, expired bool
	err := tx.QueryRow(ctx, `SELECT revoked_at IS NOT NULL, expires_at IS NOT NULL AND expires_at<=clock_timestamp()
		FROM tokens WHERE id=$1 AND org_id=$2 AND principal_id=$3 AND kind=$4 AND scope=$5
			AND integration_profile=$6 FOR SHARE`, p.TokenID, p.OrgID, p.ID, p.Kind, p.Scope, p.IntegrationProfile).Scan(&revoked, &expired)
	if errors.Is(err, pgx.ErrNoRows) || expired {
		return ErrUnauthenticated
	}
	if err != nil {
		return ErrDeviceUnavailable
	}
	if revoked {
		return ErrConnectionGone
	}
	return nil
}
