package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type consoleCredentials struct {
	pool    *pgxpool.Pool
	journal audit.TransactionalJournaler
	tokens  *enrolltoken.Repo
}

func (c *consoleRoutes) credentialFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, identity.ErrPrincipalNotFound), errors.Is(err, identity.ErrTokenUnknown):
		c.orgFail(w, r, http.StatusNotFound, "Not found.")
	case errors.Is(err, identity.ErrConsoleOrgAdmin):
		c.orgFail(w, r, http.StatusForbidden, "Organization administrator access is required.")
	case errors.Is(err, enrolltoken.ErrInvalidHost), errors.Is(err, enrolltoken.ErrInvalidHostAttrs),
		errors.Is(err, enrolltoken.ErrInvalidPolicyHash):
		c.orgFail(w, r, http.StatusBadRequest, "Check the host, labels and policy SHA-256.")
	default:
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
	}
}

// credentialMutation publishes audit metadata only after the transaction
// commits. Failed audit writes roll back all changes, including the token.
func (c *consoleRoutes) credentialMutation(w http.ResponseWriter, r *http.Request, v consoleVisit,
	change func(context.Context, pgx.Tx) (audit.Record, *audit.Record, error)) bool {
	if c.credentials.pool == nil || c.credentials.journal == nil {
		c.credentialFailure(w, r, nil)
		return false
	}
	ctx := r.Context()
	tx, err := c.credentials.pool.Begin(ctx)
	if err != nil {
		c.credentialFailure(w, r, err)
		return false
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := identity.RequireConsoleOrgAdminTx(ctx, tx, v.Principal); err != nil {
		c.credentialFailure(w, r, err)
		return false
	}
	record, related, err := change(ctx, tx)
	if err != nil {
		c.credentialFailure(w, r, err)
		return false
	}
	record.RequestID = reqid.FromContext(ctx)
	record.OrgID, record.Scope = v.Principal.OrgID.String(), v.Principal.Scope
	record.Actor = audit.Actor{Type: audit.ActorUser, ID: v.Principal.ID.String(), Via: audit.ViaConsole}
	record.Result = audit.Result{Status: audit.StatusOK}
	committed, err := c.credentials.journal.AppendTx(ctx, tx, record)
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		c.credentialFailure(w, r, err)
		return false
	}
	if related != nil {
		c.credentials.journal.LogCommitted(ctx, *related)
	}
	c.credentials.journal.LogCommitted(ctx, committed)
	return true
}

type consoleCredentialView struct {
	CSRF, Title, Back, Command string
	Expires                    string
}

type consoleTokenHTML interface {
	WriteTokenHTML(io.Writer) error
}

// credentialResponse is the only HTML sink for these token values. It writes
// escaped token text between two fixed template fragments, without putting the
// plaintext into a URL, a template argument, or an error value.
func (c *consoleRoutes) credentialResponse(w http.ResponseWriter, r *http.Request, view consoleCredentialView,
	token consoleTokenHTML, wireJSON func() ([]byte, error)) {
	var body []byte
	var err error
	media := "application/json"
	if orgJSON(r) {
		body, err = wireJSON()
	} else {
		media = "text/html; charset=utf-8"
		var html bytes.Buffer
		if err = consoleTemplates.ExecuteTemplate(&html, "credential-prefix", view); err == nil {
			html.WriteString(`<textarea id="issued-credential" class="mono-input" rows="2" readonly spellcheck="false" autocomplete="off">`)
			err = token.WriteTokenHTML(&html)
			html.WriteString("</textarea>")
		}
		if err == nil {
			err = consoleTemplates.ExecuteTemplate(&html, "credential-suffix", view)
		}
		body = html.Bytes()
	}
	if err != nil {
		c.orgFail(w, r, http.StatusInternalServerError, "Could not display the freshly issued token.")
		return
	}
	w.Header().Set("Content-Type", media)
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(body)
}
