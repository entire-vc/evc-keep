package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrInvalidConsoleOIDC = errors.New("identity: invalid console OIDC configuration")

// ConsoleOIDC is an organization's public client configuration. No client
// secret is used. TokenLogin defaults to true until explicitly configured.
type ConsoleOIDC struct {
	Issuer, ClientID, SubjectScheme string
	Enabled, TokenLogin             bool
}

func (c ConsoleOIDC) Validate() error {
	// A canonical UUID validates either subject scheme without giving this
	// configuration code a dependency on a particular identity provider.
	_, err := SubjectRef(c.SubjectScheme, c.Issuer, "aabbccdd-1234-4567-89ab-123456789abc")
	if err != nil || !strings.HasPrefix(c.Issuer, "https://") || len(c.Issuer) > 2048 ||
		c.ClientID == "" || len(c.ClientID) > 255 || !utf8.ValidString(c.ClientID) || strings.ContainsFunc(c.ClientID, unicode.IsControl) ||
		(!c.Enabled && !c.TokenLogin) {
		return ErrInvalidConsoleOIDC
	}
	return nil
}

const consoleOIDCSelect = `SELECT COALESCE(console_oidc_issuer,''),COALESCE(console_oidc_client_id,''),
 console_oidc_subject_scheme,console_oidc_enabled,console_token_login FROM organizations WHERE id=$1`

func scanConsoleOIDC(row pgx.Row) (ConsoleOIDC, error) {
	var c ConsoleOIDC
	err := row.Scan(&c.Issuer, &c.ClientID, &c.SubjectScheme, &c.Enabled, &c.TokenLogin)
	if errors.Is(err, pgx.ErrNoRows) {
		return ConsoleOIDC{}, ErrOrgNotFound
	}
	if err != nil {
		return ConsoleOIDC{}, errors.New("identity: console OIDC: database error")
	}
	return c, nil
}

func (r *Repo) ConsoleOIDC(ctx context.Context, org uuid.UUID) (ConsoleOIDC, error) {
	return scanConsoleOIDC(r.db.QueryRow(ctx, consoleOIDCSelect, org))
}

// SetConsoleOIDC updates configuration and its journal together. Mesh mode
// requires an existing installation in this organization at the same issuer.
// Changing issuer deliberately does not migrate or try other subject refs.
func (r *Repo) SetConsoleOIDC(ctx context.Context, org uuid.UUID, c ConsoleOIDC, actor string) error {
	if !actorName.MatchString(actor) {
		return ErrInvalidActor
	}
	return r.setConsoleOIDC(ctx, org, c, audit.Actor{Type: audit.ActorSystem, ID: actor, Via: audit.ViaCLI}, nil)
}

// SetConsoleOIDCAsAdmin applies public client configuration from the console.
func (r *Repo) SetConsoleOIDCAsAdmin(ctx context.Context, admin Principal, c ConsoleOIDC) error {
	return r.setConsoleOIDC(ctx, admin.OrgID, c, audit.Actor{Type: audit.ActorUser, ID: admin.ID.String(), Via: audit.ViaConsole},
		func(tx pgx.Tx) error { return RequireConsoleOrgAdminTx(ctx, tx, admin) })
}

func (r *Repo) setConsoleOIDC(ctx context.Context, org uuid.UUID, c ConsoleOIDC, actor audit.Actor, guard func(pgx.Tx) error) error {
	if err := c.Validate(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return errors.New("identity: console OIDC: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	previous, err := scanConsoleOIDC(tx.QueryRow(ctx, consoleOIDCSelect+" FOR UPDATE", org))
	if err != nil {
		return err
	}
	if guard != nil {
		if err := guard(tx); err != nil {
			return err
		}
	}
	if c.SubjectScheme == SubjectSchemeMesh {
		var found bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mesh_installations WHERE org_id=$1 AND rtrim(mesh_url,'/')=$2)`,
			org, strings.TrimRight(c.Issuer, "/")).Scan(&found); err != nil {
			return errors.New("identity: console OIDC: database error")
		}
		if !found {
			return ErrInvalidConsoleOIDC
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE organizations SET console_oidc_issuer=$2,console_oidc_client_id=$3,
 console_oidc_subject_scheme=$4,console_oidc_enabled=$5,console_token_login=$6 WHERE id=$1`,
		org, c.Issuer, c.ClientID, c.SubjectScheme, c.Enabled, c.TokenLogin); err != nil {
		return errors.New("identity: console OIDC: database error")
	}
	rec, err := r.journal.AppendTx(ctx, tx, audit.Record{
		RequestID: reqid.FromContext(ctx), OrgID: org.String(), Scope: "org:" + org.String(),
		Actor: actor,
		Intent: audit.Intent{Reason: fmt.Sprintf("enabled=%s token_login=%s subject_scheme=%s previous_subject_scheme=%s issuer_changed=%t client_id_changed=%t",
			onOff(c.Enabled), onOff(c.TokenLogin), c.SubjectScheme, previous.SubjectScheme, c.Issuer != previous.Issuer, c.ClientID != previous.ClientID)},
		Action: audit.ActionConsoleOIDCChanged, Result: audit.Result{Status: audit.StatusOK},
	})
	if err != nil {
		return errors.New("identity: console OIDC: journal error")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("identity: console OIDC: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	return nil
}
