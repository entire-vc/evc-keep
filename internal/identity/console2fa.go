package identity

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrOrgNotFound is returned when an organization id names no organization.
var ErrOrgNotFound = errors.New("identity: organization not found")

// ErrInvalidActor is returned by [Repo.SetRequire2FA] for an actor name that
// is not a short identifier. Static text: the name is not echoed.
var ErrInvalidActor = errors.New("identity: invalid actor name")

// ErrInvalidWindow is returned by [Repo.OpenEnrollWindow] for a ttl outside
// (0, MaxEnrollWindow].
var ErrInvalidWindow = errors.New("identity: invalid enrollment window")

// MaxEnrollWindow bounds an enrollment window.
const MaxEnrollWindow = 24 * time.Hour

var actorName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)

// Require2FA reports whether the console requires a second factor for every
// user of org. Off unless the host command turned it on.
func (r *Repo) Require2FA(ctx context.Context, org uuid.UUID) (bool, error) {
	var on bool
	err := r.db.QueryRow(ctx, `SELECT console_require_2fa FROM organizations WHERE id=$1`, org).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrOrgNotFound
	}
	if err != nil {
		return false, fmt.Errorf("identity: require 2fa: database error")
	}
	return on, nil
}

// SetRequire2FA turns the organization's console 2FA requirement on or off
// and journals the change (actor: the host command, via cli). The policy of
// when "on" may be set (a user with approve rights and a confirmed TOTP
// exists) belongs to the host command, which sees the TOTP state.
func (r *Repo) SetRequire2FA(ctx context.Context, org uuid.UUID, on bool, actor string) error {
	if !actorName.MatchString(actor) {
		return ErrInvalidActor
	}
	return r.setRequire2FA(ctx, org, on, audit.Actor{Type: audit.ActorSystem, ID: actor, Via: audit.ViaCLI}, nil)
}

// SetConsoleRequire2FA applies the policy from an organization admin session.
// Enabling it requires a confirmed TOTP on an active organization admin.
func (r *Repo) SetConsoleRequire2FA(ctx context.Context, admin Principal, on bool,
	enrolled func(context.Context, uuid.UUID) (bool, error)) error {
	return r.setRequire2FA(ctx, admin.OrgID, on, audit.Actor{Type: audit.ActorUser, ID: admin.ID.String(), Via: audit.ViaConsole},
		func(tx pgx.Tx) error {
			if err := RequireConsoleOrgAdminTx(ctx, tx, admin); err != nil {
				return err
			}
			if on {
				return enrolledOrgAdminRemains(ctx, tx, admin.OrgID, enrolled)
			}
			return nil
		})
}

func (r *Repo) setRequire2FA(ctx context.Context, org uuid.UUID, on bool, actor audit.Actor, guard func(pgx.Tx) error) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("identity: set require 2fa: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var previous bool
	err = tx.QueryRow(ctx, `SELECT console_require_2fa FROM organizations WHERE id=$1 FOR UPDATE`, org).Scan(&previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOrgNotFound
	}
	if err != nil {
		return fmt.Errorf("identity: set require 2fa: database error")
	}
	if guard != nil {
		if err := guard(tx); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE organizations SET console_require_2fa=$2 WHERE id=$1`, org, on); err != nil {
		return fmt.Errorf("identity: set require 2fa: database error")
	}
	rec, err := r.journal.AppendTx(ctx, tx, audit.Record{
		RequestID: reqid.FromContext(ctx),
		OrgID:     org.String(),
		Scope:     "org:" + org.String(),
		Actor:     actor,
		Intent:    audit.Intent{Reason: fmt.Sprintf("console_require_2fa=%s previous=%s", onOff(on), onOff(previous))},
		Action:    audit.ActionConsoleRequire2FAChanged,
		Result:    audit.Result{Status: audit.StatusOK},
	})
	if err != nil {
		return fmt.Errorf("identity: set require 2fa: journal error")
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("identity: set require 2fa: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	return nil
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// OpenEnrollWindow lets the user enrol a second factor for ttl although the
// organization requires one (after the host administrator reset it). A
// window already open is replaced by the new one.
func (r *Repo) OpenEnrollWindow(ctx context.Context, org, user uuid.UUID, ttl time.Duration) error {
	if ttl <= 0 || ttl > MaxEnrollWindow {
		return ErrInvalidWindow
	}
	if err := r.principalExists(ctx, KindUser, org, user); err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err := r.db.Exec(ctx, `INSERT INTO console_enroll_windows(org_id,user_id,opened_at,expires_at) VALUES($1,$2,$3,$4)
	 ON CONFLICT (org_id,user_id) DO UPDATE SET opened_at=EXCLUDED.opened_at, expires_at=EXCLUDED.expires_at`,
		org, user, now, now.Add(ttl))
	if err != nil {
		return fmt.Errorf("identity: open enroll window: database error")
	}
	return nil
}

// EnrollWindowOpen reports whether the user has an enrollment window that
// has not yet expired.
func (r *Repo) EnrollWindowOpen(ctx context.Context, org, user uuid.UUID) (bool, error) {
	var open bool
	err := r.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM console_enroll_windows
	 WHERE org_id=$1 AND user_id=$2 AND expires_at > $3)`, org, user, time.Now().UTC()).Scan(&open)
	if err != nil {
		return false, fmt.Errorf("identity: enroll window: database error")
	}
	return open, nil
}

// CloseEnrollWindow ends the user's enrollment window, e.g. once a factor
// is confirmed, so the rest of the hour cannot be used to enrol another.
func (r *Repo) CloseEnrollWindow(ctx context.Context, org, user uuid.UUID) error {
	if _, err := r.db.Exec(ctx, `DELETE FROM console_enroll_windows WHERE org_id=$1 AND user_id=$2`, org, user); err != nil {
		return fmt.Errorf("identity: close enroll window: database error")
	}
	return nil
}
