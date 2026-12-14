package deployment

import (
	"context"
	"encoding/json"

	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A place is one destination of one secret through one runner: the exact
// target, mode and owner included. A person approves a production place,
// not a request (threat model §4.12): once approved, any later deployment
// there is admitted by rule, and the carrier of the place registers on any
// completed deployment there, whichever request the approval was decided on.

// Querier is what PlaceApproved reads through: the caller's transaction or
// a pool.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PlaceKey is the key a deployment request to target stores and a person's
// approval of that place carries.
func PlaceKey(org, secret, runner uuid.UUID, target runnerproto.Target) ([32]byte, error) {
	targetJSON, err := json.Marshal(target)
	if err != nil {
		return [32]byte{}, ErrInvalidArgument
	}
	return placeKey(org, secret, runner, targetJSON), nil
}

func placeKey(org, secret, runner uuid.UUID, targetJSON []byte) [32]byte {
	return bindHash("keep/deploy/target/v1", org.String(), secret.String(), runner.String(), string(targetJSON))
}

// Place names a production place for PlaceApproved: Key is its PlaceKey, and
// Kind, Path and Field locate the carrier whose retire takes the approval
// back.
type Place struct {
	Org, Secret, Runner uuid.UUID
	Key                 []byte
	Kind                runnerproto.TargetKind
	Path, Field         string
}

// PlaceApproved reports whether a person approved the place: an approval of
// a request with the place's key, decided approved after the place's carrier
// was last retired. A retire was a person's decision too, and only a later
// one undoes it. Pending, rejected and expired approvals never count; nor
// does an approval of any other place (another runner, mode or owner).
// Submit asks this to admit a deployment, carrier registration to admit a
// carrier, so the two cannot disagree.
func PlaceApproved(ctx context.Context, q Querier, p Place) (bool, error) {
	var approved bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM approval_requests a WHERE a.org_id=$1 AND a.target_key=$2 AND a.status='approved'
 AND a.decided_at > (SELECT COALESCE(max(c.retired_at),'-infinity'::timestamptz) FROM carriers c JOIN runners r ON r.org_id=c.org_id AND r.host=c.host
   WHERE c.org_id=$1 AND c.secret_id=$3 AND r.id=$4 AND c.target_kind=$5 AND c.target_path=$6 AND c.target_field=$7))`,
		p.Org, p.Key, p.Secret, p.Runner, string(p.Kind), p.Path, p.Field).Scan(&approved)
	if err != nil {
		return false, ErrUnavailable
	}
	return approved, nil
}
