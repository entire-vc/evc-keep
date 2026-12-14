package carriers

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// classProd is the catalog class whose carrier retire waits for a second
// human admin, the rule deploy, adopt and rotate apply to a prod secret.
const classProd = "prod"

// maxReasonRunes mirrors the journal's bound on intent.reason.
const maxReasonRunes = 200

// Journal is the part of the R-AUD-1 journal a retire writes through.
// *audit.Journal implements it.
type Journal interface {
	AppendTx(context.Context, pgx.Tx, audit.Record) (audit.Record, error)
	LogCommitted(context.Context, audit.Record)
}

// RetireRequest names one carrier of one secret and who retires it. Only a
// human user may: any other actor is ErrNotFound, the same answer as an
// absent carrier, so the action does not exist for an agent. Org and actor
// come from the authenticated principal, never from a request body.
type RetireRequest struct {
	OrgID, SecretID, CarrierID uuid.UUID
	RequestID                  string
	Actor                      audit.Actor
}

// RetireResult is the carrier and its state after the call: Retired.
type RetireResult struct {
	CarrierID uuid.UUID
	State     State
}

// Retirer takes carriers out of management. Rows are never deleted: verify
// items, discovery observations and adoption receipts keep pointing at them.
type Retirer struct {
	pool    *pgxpool.Pool
	journal Journal
	confirm deployment.Confirmer
}

// NewRetirer builds a Retirer journaling through journal.
func NewRetirer(pool *pgxpool.Pool, journal Journal) *Retirer {
	return &Retirer{pool: pool, journal: journal}
}

// WithConfirmer asks c for a confirmation card, inside the transaction, for
// every retire approval stored from now on.
func (r *Retirer) WithConfirmer(c deployment.Confirmer) *Retirer {
	r.confirm = c
	return r
}

// bind hashes length-prefixed fields, so no two field lists share a hash.
func bind(domain string, values ...string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	var n [8]byte
	for _, v := range values {
		binary.BigEndian.PutUint64(n[:], uint64(len(v))) //nolint:gosec // len is nonnegative
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(v))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// place is the immutable part of a carrier row: what an approver is shown.
type place struct {
	host, kind, path, field string
}

func retireBinding(org, secret, carrier uuid.UUID, p place, requestID string, a audit.Actor) [32]byte {
	return bind("keep/carrier/retire/request/v1", org.String(), secret.String(), carrier.String(), p.host, p.kind, p.path, p.field,
		requestID, string(a.Type), a.ID, a.SponsorID, string(a.Via))
}

func retireTargetKey(org, carrier uuid.UUID) [32]byte {
	return bind("keep/carrier/retire/target/v1", org.String(), carrier.String())
}

type secretRow struct {
	name, class string
	scope       tenancy.Scope
}

func retireRecord(org uuid.UUID, requestID string, s secretRow, secretID uuid.UUID, p place, actor audit.Actor) audit.Record {
	return audit.Record{OrgID: org.String(), RequestID: requestID, Scope: s.scope.String(), Actor: actor,
		Action: audit.ActionCarrierRetire, Secret: audit.SecretRef{ID: secretID.String(), Name: s.name},
		Target: audit.Target{Host: p.host, Kind: p.kind, Path: p.path}, Policy: audit.Policy{Decision: audit.DecisionAllow},
		Result: audit.Result{Status: audit.StatusOK}}
}

// Retire takes the carrier out of management. Retiring a retired carrier
// answers Retired again and writes nothing. A prod secret's carrier is
// retired only by a second human admin's approval: the first call stores the
// frozen request and answers ErrApprovalRequired; a retry with the same
// request id answers Retired once approved, ErrApprovalRequired while
// waiting and ErrApprovalRefused once rejected or expired.
func (r *Retirer) Retire(ctx context.Context, in RetireRequest) (RetireResult, error) {
	if r == nil || r.pool == nil || r.journal == nil {
		return RetireResult{}, ErrInternal
	}
	if in.OrgID == uuid.Nil || in.SecretID == uuid.Nil || in.CarrierID == uuid.Nil || !reqid.Valid(in.RequestID) {
		return RetireResult{}, ErrNotFound
	}
	if in.Actor.Type != audit.ActorUser || in.Actor.ID == "" || in.Actor.SponsorID != "" {
		return RetireResult{}, ErrNotFound
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return RetireResult{}, ErrInternal
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Organization first: the lock order of every approval writer.
	var org uuid.UUID
	if err = tx.QueryRow(ctx, `SELECT id FROM organizations WHERE id=$1 FOR UPDATE`, in.OrgID).Scan(&org); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RetireResult{}, ErrNotFound
		}
		return RetireResult{}, ErrInternal
	}
	sec, err := loadSecretRow(ctx, tx, in.OrgID, in.SecretID)
	if err != nil {
		return RetireResult{}, err
	}
	p, state, err := lockCarrier(ctx, tx, in.OrgID, in.SecretID, in.CarrierID)
	if err != nil {
		return RetireResult{}, err
	}
	done := RetireResult{CarrierID: in.CarrierID, State: Retired}
	if state == Retired {
		return done, nil
	}
	if sec.class == classProd {
		return RetireResult{}, r.requestApproval(ctx, tx, in, sec, p)
	}
	if err = retireRow(ctx, tx, in.OrgID, in.CarrierID); err != nil {
		return RetireResult{}, err
	}
	written, err := r.journal.AppendTx(ctx, tx, retireRecord(in.OrgID, in.RequestID, sec, in.SecretID, p, in.Actor))
	if err != nil {
		return RetireResult{}, ErrInternal
	}
	if err = tx.Commit(ctx); err != nil {
		return RetireResult{}, ErrInternal
	}
	r.journal.LogCommitted(ctx, written)
	return done, nil
}

func loadSecretRow(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (secretRow, error) {
	var s secretRow
	var level string
	err := tx.QueryRow(ctx, `SELECT name,class,scope_level,scope_id FROM secrets WHERE org_id=$1 AND id=$2`, org, id).Scan(&s.name, &s.class, &level, &s.scope.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return secretRow{}, ErrNotFound
	}
	if err != nil {
		return secretRow{}, ErrInternal
	}
	s.scope.Level = tenancy.Level(level)
	return s, nil
}

// lockCarrier reads the carrier of this secret FOR UPDATE. A carrier of
// another secret or organization is ErrNotFound, like an absent one.
func lockCarrier(ctx context.Context, tx pgx.Tx, org, secret, id uuid.UUID) (place, State, error) {
	var p place
	var state State
	err := tx.QueryRow(ctx, `SELECT host,target_kind,target_path,target_field,state FROM carriers WHERE org_id=$1 AND id=$2 AND secret_id=$3 FOR UPDATE`,
		org, id, secret).Scan(&p.host, &p.kind, &p.path, &p.field, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return place{}, "", ErrNotFound
	}
	if err != nil {
		return place{}, "", ErrInternal
	}
	return p, state, nil
}

func retireRow(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) error {
	tag, err := tx.Exec(ctx, `UPDATE carriers SET state='retired',retired_at=clock_timestamp(),updated_at=clock_timestamp() WHERE org_id=$1 AND id=$2 AND state<>'retired'`, org, id)
	if err != nil {
		return ErrInternal
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

// requestApproval answers a prod retire. A request id already stored answers
// by its approval; otherwise an open approval of the carrier is reused, and
// only then is a new frozen request stored and journaled. Every path that
// does not retire returns an error, so the caller never reports success.
func (r *Retirer) requestApproval(ctx context.Context, tx pgx.Tx, in RetireRequest, sec secretRow, p place) error {
	var (
		carrier            uuid.UUID
		status, rtype, rid string
		expired            bool
	)
	err := tx.QueryRow(ctx, `SELECT retire_carrier_id,status,requester_type,requester_id,expires_at<clock_timestamp()
	 FROM approval_requests WHERE org_id=$1 AND retire_request_id=$2`, in.OrgID, in.RequestID).Scan(&carrier, &status, &rtype, &rid, &expired)
	switch {
	case err == nil:
		if carrier != in.CarrierID || rtype != string(in.Actor.Type) || rid != in.Actor.ID {
			return ErrConflict
		}
		switch {
		case status == "requested" && !expired:
			return ErrApprovalRequired
		case status == "approved":
			// Approved and retired, then revived by a new deployment or
			// adoption: this request id is spent.
			return ErrConflict
		default:
			return ErrApprovalRefused
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return ErrInternal
	}
	var waiting bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM approval_requests WHERE org_id=$1 AND retire_carrier_id=$2 AND status='requested' AND expires_at>=clock_timestamp())`,
		in.OrgID, in.CarrierID).Scan(&waiting); err != nil {
		return ErrInternal
	}
	if waiting {
		return ErrApprovalRequired
	}
	approval, err := uuid.NewV7()
	if err != nil {
		return ErrInternal
	}
	hash, key := retireBinding(in.OrgID, in.SecretID, in.CarrierID, p, in.RequestID, in.Actor), retireTargetKey(in.OrgID, in.CarrierID)
	var expires time.Time
	if err = tx.QueryRow(ctx, `INSERT INTO approval_requests(id,org_id,retire_carrier_id,retire_secret_id,retire_request_id,binding_hash,target_key,requester_type,requester_id,requester_sponsor_id,requester_via,requested_at,expires_at)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,t,t+$12::bigint*interval '1 second' FROM (SELECT clock_timestamp() AS t) c RETURNING expires_at`,
		approval, in.OrgID, in.CarrierID, in.SecretID, in.RequestID, hash[:], key[:], string(in.Actor.Type), in.Actor.ID, in.Actor.SponsorID, string(in.Actor.Via),
		int64(deployment.ApprovalTTL/time.Second)).Scan(&expires); err != nil {
		return ErrInternal
	}
	rec := retireRecord(in.OrgID, in.RequestID, sec, in.SecretID, p, in.Actor)
	rec.Policy.Decision, rec.Result.Status, rec.Approval.ID = audit.DecisionApprovalRequired, audit.StatusPending, approval.String()
	first, err := r.journal.AppendTx(ctx, tx, rec)
	if err != nil {
		return ErrInternal
	}
	rec.Action = audit.ActionApprovalRequested
	rec.Policy.RuleID = "approval-binding:" + hex.EncodeToString(hash[:])
	second, err := r.journal.AppendTx(ctx, tx, rec)
	if err != nil {
		return ErrInternal
	}
	var undo func(context.Context)
	if r.confirm != nil {
		// Last before the commit: a card that cannot be made rolls everything back.
		if undo, err = r.confirm.Confirm(ctx, tx, deployment.Confirmation{OrgID: in.OrgID, ApprovalID: approval, Kind: "retire", SecretName: sec.name,
			SecretClass: sec.class, RequestID: in.RequestID, BindingHash: hash, ExpiresAt: expires}); err != nil {
			return ErrInternal
		}
	}
	if err = tx.Commit(ctx); err != nil {
		if undo != nil {
			undo(ctx)
		}
		return ErrInternal
	}
	r.journal.LogCommitted(ctx, first)
	r.journal.LogCommitted(ctx, second)
	return ErrApprovalRequired
}

const retireApprovalSelect = `SELECT a.id,a.status,a.requested_at,a.expires_at,a.decided_at,a.decided_by,a.decision_reason,a.binding_hash,
	a.requester_type,a.requester_id,a.requester_sponsor_id,a.requester_via,
	a.retire_request_id,a.retire_secret_id,a.retire_carrier_id,s.name,s.class,s.scope_level,s.scope_id,
	c.host,c.target_kind,c.target_path,c.target_field,a.expires_at < clock_timestamp()
	FROM approval_requests a
	JOIN secrets s ON s.org_id=a.org_id AND s.id=a.retire_secret_id
	JOIN carriers c ON c.org_id=a.org_id AND c.id=a.retire_carrier_id`

func scanRetireApproval(row pgx.Row) (deployment.Approval, error) {
	var a deployment.Approval
	var decidedAt *time.Time
	var decidedBy *uuid.UUID
	var hash []byte
	var level, rtype, rvia, kind string
	var expired bool
	err := row.Scan(&a.ID, &a.Status, &a.RequestedAt, &a.ExpiresAt, &decidedAt, &decidedBy, &a.Reason, &hash,
		&rtype, &a.Requester.ID, &a.Requester.SponsorID, &rvia, &a.RequestID, &a.SecretID, &a.CarrierID, &a.SecretName, &a.SecretClass, &level, &a.Scope.ID,
		&a.Host, &kind, &a.Target.Path, &a.Target.Field, &expired)
	if err != nil {
		return deployment.Approval{}, err
	}
	if decidedAt != nil {
		a.DecidedAt = decidedAt.UTC()
	}
	if decidedBy != nil {
		a.DecidedBy = *decidedBy
	}
	a.Target.Kind = runnerproto.TargetKind(kind)
	a.Requester.Type, a.Requester.Via = audit.ActorType(rtype), audit.ActorVia(rvia)
	a.Scope.Level = tenancy.Level(level)
	a.BindingHash = hex.EncodeToString(hash)
	a.RequestedAt, a.ExpiresAt = a.RequestedAt.UTC(), a.ExpiresAt.UTC()
	a.Retire = true
	if expired && a.Status == "requested" {
		a.Status = "expired"
	}
	return a, nil
}

// GetRetireApproval reads one retire approval of org. Any other id, another
// organization's included, is deployment.ErrNotFound.
func (r *Retirer) GetRetireApproval(ctx context.Context, org, id uuid.UUID) (deployment.Approval, error) {
	if r == nil || r.pool == nil {
		return deployment.Approval{}, deployment.ErrUnavailable
	}
	a, err := scanRetireApproval(r.pool.QueryRow(ctx, retireApprovalSelect+` WHERE a.org_id=$1 AND a.id=$2`, org, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return deployment.Approval{}, deployment.ErrNotFound
	}
	if err != nil {
		return deployment.Approval{}, deployment.ErrUnavailable
	}
	return a, nil
}

// ListRetireApprovals returns the newest retire approvals of org.
func (r *Retirer) ListRetireApprovals(ctx context.Context, org uuid.UUID, limit int) ([]deployment.Approval, error) {
	if r == nil || r.pool == nil {
		return nil, deployment.ErrUnavailable
	}
	if limit < 1 || limit > 200 {
		limit = 200
	}
	rows, err := r.pool.Query(ctx, retireApprovalSelect+` WHERE a.org_id=$1 ORDER BY a.requested_at DESC LIMIT $2`, org, limit)
	if err != nil {
		return nil, deployment.ErrUnavailable
	}
	defer rows.Close()
	var out []deployment.Approval
	for rows.Next() {
		a, err := scanRetireApproval(rows)
		if err != nil {
			return nil, deployment.ErrUnavailable
		}
		out = append(out, a)
	}
	if rows.Err() != nil {
		return nil, deployment.ErrUnavailable
	}
	return out, nil
}

// DecideRetire records a human decision on a retire approval. Approving
// retires the carrier in the same transaction; the hash shown to the
// approver, the stored one and the one recomputed from the stored request
// and the carrier's place must agree. The requester never decides their own
// request. An id that is not a retire approval of org is
// deployment.ErrNotFound.
func (r *Retirer) DecideRetire(ctx context.Context, in deployment.DecideInput) (deployment.DecideResult, error) {
	if !in.ApproverIsUser {
		return deployment.DecideResult{}, deployment.ErrNotHuman
	}
	if in.OrgID == uuid.Nil || in.ApprovalID == uuid.Nil || in.ApproverID == uuid.Nil || utf8.RuneCountInString(in.Reason) > maxReasonRunes || !utf8.ValidString(in.Reason) {
		return deployment.DecideResult{}, deployment.ErrInvalidArgument
	}
	shown, err := hex.DecodeString(in.BindingHash)
	if err != nil || len(shown) != 32 {
		return deployment.DecideResult{}, deployment.ErrBindingMismatch
	}
	if r == nil || r.pool == nil || r.journal == nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT 1 FROM organizations WHERE id=$1 FOR UPDATE`, in.OrgID); err != nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	var (
		secretID, carrierID        uuid.UUID
		status, requestID          string
		rtype, rid, rsponsor, rvia string
		stored                     []byte
		expired                    bool
	)
	err = tx.QueryRow(ctx, `SELECT a.retire_secret_id,a.retire_carrier_id,a.retire_request_id,a.status,a.binding_hash,
		a.requester_type,a.requester_id,a.requester_sponsor_id,a.requester_via,a.expires_at < clock_timestamp()
		FROM approval_requests a WHERE a.org_id=$1 AND a.id=$2 AND a.retire_carrier_id IS NOT NULL FOR UPDATE OF a`, in.OrgID, in.ApprovalID).Scan(
		&secretID, &carrierID, &requestID, &status, &stored, &rtype, &rid, &rsponsor, &rvia, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return deployment.DecideResult{}, deployment.ErrNotFound
	}
	if err != nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	if status != "requested" {
		return deployment.DecideResult{}, deployment.ErrAlreadyDecided
	}
	if expired {
		return deployment.DecideResult{}, deployment.ErrExpired
	}
	if rtype == string(audit.ActorUser) && rid == in.ApproverID.String() {
		return deployment.DecideResult{}, deployment.ErrSelfApproval
	}
	sec, err := loadSecretRow(ctx, tx, in.OrgID, secretID)
	if err != nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	p, state, err := lockCarrier(ctx, tx, in.OrgID, secretID, carrierID)
	if err != nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	requester := audit.Actor{Type: audit.ActorType(rtype), ID: rid, SponsorID: rsponsor, Via: audit.ActorVia(rvia)}
	recomputed := retireBinding(in.OrgID, secretID, carrierID, p, requestID, requester)
	if subtle.ConstantTimeCompare(stored, shown) != 1 || subtle.ConstantTimeCompare(stored, recomputed[:]) != 1 {
		return deployment.DecideResult{}, deployment.ErrBindingMismatch
	}
	res := deployment.DecideResult{Status: "rejected"}
	var retired []audit.Record
	approver := audit.Actor{Type: audit.ActorUser, ID: in.ApproverID.String(), Via: audit.ViaConsole}
	if in.Approve {
		res.Status = "approved"
		if state != Retired {
			if err = retireRow(ctx, tx, in.OrgID, carrierID); err != nil {
				return deployment.DecideResult{}, deployment.ErrUnavailable
			}
			rec := retireRecord(in.OrgID, requestID, sec, secretID, p, requester)
			rec.Approval = audit.Approval{ID: in.ApprovalID.String(), ApproverID: in.ApproverID.String()}
			retired = append(retired, rec)
		}
	}
	var decidedAt time.Time
	if err = tx.QueryRow(ctx, `UPDATE approval_requests SET status=$3,decided_by=$4,decided_at=clock_timestamp(),decision_reason=$5
	 WHERE org_id=$1 AND id=$2 RETURNING decided_at`, in.OrgID, in.ApprovalID, res.Status, in.ApproverID, in.Reason).Scan(&decidedAt); err != nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	decided := audit.Record{OrgID: in.OrgID.String(), RequestID: requestID, Scope: sec.scope.String(), Actor: approver,
		Action: audit.ActionApprovalDecided, Secret: audit.SecretRef{ID: secretID.String(), Name: sec.name},
		Target: audit.Target{Host: p.host, Kind: "retire", Path: p.path}, Intent: audit.Intent{Reason: in.Reason},
		Policy:   audit.Policy{Decision: audit.DecisionAllow, RuleID: "approval-binding:" + hex.EncodeToString(stored)},
		Approval: audit.Approval{ID: in.ApprovalID.String(), ApproverID: in.ApproverID.String(), DecidedAt: decidedAt.UTC().Truncate(time.Microsecond)},
		Result:   audit.Result{Status: audit.StatusOK}}
	if !in.Approve {
		decided.Policy.Decision = audit.DecisionDeny
		decided.Result = audit.Result{Status: audit.StatusFailed, ErrorClass: audit.ErrClassPermissionDenied}
	}
	var written []audit.Record
	for _, rec := range append([]audit.Record{decided}, retired...) {
		w, err := r.journal.AppendTx(ctx, tx, rec)
		if err != nil {
			return deployment.DecideResult{}, deployment.ErrUnavailable
		}
		written = append(written, w)
	}
	if err = tx.Commit(ctx); err != nil {
		return deployment.DecideResult{}, deployment.ErrUnavailable
	}
	for _, w := range written {
		r.journal.LogCommitted(ctx, w)
	}
	return res, nil
}
