package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrConsoleOrgAdmin    = errors.New("identity: organization admin required")
	ErrInvalidOrgMember   = errors.New("identity: invalid organization member settings")
	ErrSubjectRefInUse    = errors.New("identity: subject reference already assigned")
	ErrNoEnrolledOrgAdmin = errors.New("identity: no active organization admin with a confirmed TOTP")
)

// OrgMember contains only the account and its exact organization-scope role.
type OrgMember struct {
	UserID      uuid.UUID `json:"user_id"`
	Email       string    `json:"email"`
	Role        Role      `json:"role"`
	ExternalRef string    `json:"external_ref"`
	Status      string    `json:"status"`
}

type OrgMemberSettings struct {
	UserID      uuid.UUID `json:"user_id"`
	Role        Role      `json:"role"`
	ExternalRef *string   `json:"external_ref"`
	Status      string    `json:"status"`
}

const orgMembersSelect = `SELECT u.id,u.email,COALESCE(m.role,''),COALESCE(u.external_ref,''),
 CASE WHEN u.status='active' THEN 'active' ELSE 'blocked' END
 FROM users u LEFT JOIN memberships m ON m.org_id=u.org_id AND m.user_id=u.id AND m.scope='org:'||u.org_id::text
 WHERE u.org_id=$1`

// ConsoleOrgMembers returns a bounded page in a stable order.
func (r *Repo) ConsoleOrgMembers(ctx context.Context, org uuid.UUID, search string, limit, offset int) ([]OrgMember, error) {
	rows, err := r.db.Query(ctx, orgMembersSelect+` AND ($2='' OR strpos(lower(u.email),lower($2))>0
 OR strpos(lower(COALESCE(u.external_ref,'')),lower($2))>0 OR u.id::text=$2)
 ORDER BY u.email,u.id LIMIT $3 OFFSET $4`, org, search, limit, offset)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[OrgMember])
}

// SetConsoleOrgMember changes a user's role, status and reference under the
// same organization lock as the host commands and journals the change.
func (r *Repo) SetConsoleOrgMember(ctx context.Context, admin Principal, in OrgMemberSettings,
	enrolled func(context.Context, uuid.UUID) (bool, error)) error {
	if in.UserID == uuid.Nil || (in.Role != "" && rolePermissions[in.Role] == nil) ||
		(in.Status != "active" && in.Status != "blocked") || (in.ExternalRef != nil && !validMemberRef(*in.ExternalRef)) {
		return ErrInvalidOrgMember
	}
	org := admin.OrgID
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var require bool
	if err := tx.QueryRow(ctx, `SELECT console_require_2fa FROM organizations WHERE id=$1 FOR UPDATE`, org).Scan(&require); err != nil {
		return err
	}
	if err := RequireConsoleOrgAdminTx(ctx, tx, admin); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, orgMembersSelect+` AND u.id=$2 FOR UPDATE OF u`, org, in.UserID)
	if err != nil {
		return err
	}
	before, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[OrgMember])
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPrincipalNotFound
	}
	if err != nil {
		return err
	}
	ref := before.ExternalRef
	if in.ExternalRef != nil {
		ref = *in.ExternalRef
	}
	if before.Role != in.Role && in.Role == "" {
		return ErrInvalidOrgMember
	}
	if before.Role == in.Role && before.Status == in.Status && before.ExternalRef == ref {
		return nil
	}
	scope := "org:" + org.String()
	if before.Role != in.Role {
		if _, err := tx.Exec(ctx, `INSERT INTO memberships(id,org_id,user_id,scope,role) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT (user_id,scope) DO UPDATE SET role=EXCLUDED.role`, uuid.New(), org, in.UserID, scope, in.Role); err != nil {
			return err
		}
	}
	if before.Status != in.Status || before.ExternalRef != ref {
		_, err := tx.Exec(ctx, `UPDATE users SET external_ref=NULLIF($3,''),status=CASE WHEN $4 THEN 'removed' ELSE 'active' END,
 removed_at=CASE WHEN $4 THEN COALESCE(removed_at,now()) ELSE NULL END WHERE org_id=$1 AND id=$2`,
			org, in.UserID, ref, in.Status == "blocked")
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.ConstraintName == "users_org_external_ref_key" {
				return ErrSubjectRefInUse
			}
			return err
		}
		// Revive neither old sessions after unblocking nor an OIDC session
		// from an earlier binding if the old reference is assigned again.
		if _, err = tx.Exec(ctx, `DELETE FROM console_sessions WHERE org_id=$1 AND principal_id=$2 AND kind='u'
 AND ($3 OR auth_method='oidc')`, org, in.UserID, in.Status == "blocked"); err != nil {
			return err
		}
	}
	if before.Role == RoleAdmin && before.Status == "active" && (in.Role != RoleAdmin || in.Status == "blocked") {
		if err := r.orgAdminRemains(ctx, tx, org, scope); err != nil {
			return err
		}
		if require {
			if err := enrolledOrgAdminRemains(ctx, tx, org, enrolled); err != nil {
				return err
			}
		}
	}
	rec, err := r.journal.AppendTx(ctx, tx, principalRecord(ctx, admin, audit.ActionOrgMembershipChanged, audit.StatusOK,
		fmt.Sprintf("user_id=%s role=%s previous=%s status=%s previous_status=%s external_ref_changed=%t",
			in.UserID, RoleOrNone(in.Role), RoleOrNone(before.Role), in.Status, before.Status, before.ExternalRef != ref)))
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	r.journal.LogCommitted(ctx, rec)
	return nil
}

// RequireConsoleOrgAdminTx rechecks the acting administrator under the
// organization lock and holds the user and membership until commit.
func RequireConsoleOrgAdminTx(ctx context.Context, tx pgx.Tx, admin Principal) error {
	if admin.Kind != KindUser || admin.Scope != "org:"+admin.OrgID.String() {
		return ErrConsoleOrgAdmin
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT u.id FROM users u JOIN memberships m ON m.org_id=u.org_id AND m.user_id=u.id
 WHERE u.org_id=$1 AND u.id=$2 AND u.status='active' AND m.scope=$3 AND m.role='admin' FOR SHARE OF u,m`,
		admin.OrgID, admin.ID, admin.Scope).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConsoleOrgAdmin
	}
	return err
}

func enrolledOrgAdminRemains(ctx context.Context, tx pgx.Tx, org uuid.UUID,
	enrolled func(context.Context, uuid.UUID) (bool, error)) error {
	rows, err := tx.Query(ctx, `SELECT u.id FROM users u JOIN memberships m ON m.org_id=u.org_id AND m.user_id=u.id
 WHERE u.org_id=$1 AND u.status='active' AND m.scope=$2 AND m.role='admin'`, org, "org:"+org.String())
	if err != nil {
		return err
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, user := range users {
		ok, err := enrolled(ctx, user)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return ErrNoEnrolledOrgAdmin
}
