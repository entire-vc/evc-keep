package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SessionTTL bounds a console session; the token it was opened with can end it sooner.
const SessionTTL = 8 * time.Hour

// ErrNoSession is the one answer for an unknown, expired or ended session.
var ErrNoSession = fmt.Errorf("%w: no session", ErrUnauthenticated)

// sessionPrefix starts every console session handle.
const sessionPrefix = "ks_"

// Session assurance levels: AAL1 after the first factor (a token), AAL2
// after a second one (TOTP or a recovery code).
const (
	AAL1 = 1
	AAL2 = 2
)

// Second-factor methods [Repo.RaiseSession] accepts; the method is written to
// the journal.
const (
	MethodTOTP     = "totp"
	MethodRecovery = "recovery"
)

// ErrInvalidMethod is returned by [Repo.RaiseSession] for a method outside
// [MethodTOTP] and [MethodRecovery]. Static text: the method is not echoed.
var ErrInvalidMethod = errors.New("identity: invalid second-factor method")

// Session is a signed-in console visit: who, the per-session CSRF token and
// the assurance level (AAL1 or AAL2).
type Session struct {
	Principal Principal
	CSRF      string
	AAL       int
	Method    string
	binding   [32]byte // internal hash of the bound console cookie
}

// OpenSession exchanges a valid token for a console session. The returned
// handle is the cookie value; only its SHA-256 is stored, so a database read
// cannot replay it. The CSRF token is random and kept next to the session.
func (r *Repo) OpenSession(ctx context.Context, token Token) (handle string, s Session, err error) {
	return r.openTokenSession(ctx, token, false)
}

// OpenConsoleTokenSession applies the host's console token-login policy.
// Federation uses OpenSession after independently verifying its own login.
func (r *Repo) OpenConsoleTokenSession(ctx context.Context, token Token) (string, Session, error) {
	return r.openTokenSession(ctx, token, true)
}

func (r *Repo) openTokenSession(ctx context.Context, token Token, consolePolicy bool) (handle string, s Session, err error) {
	p, err := r.Authenticate(ctx, token)
	if err != nil {
		return "", Session{}, err
	}
	raw := make([]byte, tokenBytes)
	csrf := make([]byte, tokenBytes)
	if _, err = rand.Read(raw); err != nil {
		return "", Session{}, fmt.Errorf("identity: open session: %w", err)
	}
	if _, err = rand.Read(csrf); err != nil {
		return "", Session{}, fmt.Errorf("identity: open session: %w", err)
	}
	handle = sessionPrefix + lower(b32.EncodeToString(raw))
	idHash := sha256.Sum256([]byte(handle))
	s = Session{Principal: p, Method: "token", CSRF: lower(b32.EncodeToString(csrf)), AAL: AAL1, binding: idHash}
	now := time.Now().UTC()
	tag, err := r.db.Exec(ctx, `INSERT INTO console_sessions(id_hash,org_id,kind,principal_id,token_hash,csrf,created_at,expires_at,aal)
	 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9 FROM organizations WHERE id=$2 AND (NOT $10 OR console_token_login)`,
		idHash[:], p.OrgID, string(p.Kind), p.ID, HashToken(token), s.CSRF, now, now.Add(SessionTTL), AAL1, consolePolicy)
	if err != nil {
		return "", Session{}, fmt.Errorf("identity: open session: database error")
	}
	if tag.RowsAffected() != 1 {
		return "", Session{}, ErrUnauthenticated
	}
	return handle, s, nil
}

// LookupSession resolves a cookie handle. The session is valid only while its
// own expiry has not passed and its principal still exists. Token sessions
// require an unrevoked, unexpired token; OIDC sessions require the same enabled
// organization provider and active user's exact issuer-bound reference.
func (r *Repo) LookupSession(ctx context.Context, handle string) (Session, error) {
	if len(handle) < 8 || len(handle) > 128 {
		return Session{}, ErrNoSession
	}
	idHash := sha256.Sum256([]byte(handle))
	var (
		kind, method                string
		org, principal              uuid.UUID
		csrf, scope                 string
		sessionExpires              time.Time
		tokenRevoked, tokenExpireAt *time.Time
		aal                         int
	)
	err := r.db.QueryRow(ctx, `SELECT s.org_id,s.kind,s.principal_id,s.csrf,s.expires_at,
 COALESCE(t.scope,'org:'||s.org_id::text),t.revoked_at,t.expires_at,s.aal,s.auth_method
 FROM console_sessions s JOIN organizations o ON o.id=s.org_id
 LEFT JOIN tokens t ON s.auth_method='token' AND t.token_hash=s.token_hash
 LEFT JOIN users u ON s.auth_method='oidc' AND u.id=s.principal_id AND u.org_id=s.org_id
 WHERE s.id_hash=$1 AND (
 (s.auth_method='token' AND t.org_id=s.org_id AND t.kind=s.kind AND t.principal_id=s.principal_id)
 OR (s.auth_method='oidc' AND s.kind='u' AND o.console_oidc_enabled
 AND s.oidc_issuer=o.console_oidc_issuer AND s.oidc_client_id=o.console_oidc_client_id
 AND s.oidc_subject_scheme=o.console_oidc_subject_scheme AND u.external_ref=s.oidc_subject_ref AND u.status='active'))`, idHash[:]).
		Scan(&org, &kind, &principal, &csrf, &sessionExpires, &scope, &tokenRevoked, &tokenExpireAt, &aal, &method)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, fmt.Errorf("identity: lookup session: database error")
	}
	now := time.Now()
	if !sessionExpires.After(now) || tokenRevoked != nil || (tokenExpireAt != nil && !tokenExpireAt.After(now)) {
		return Session{}, ErrNoSession
	}
	p, err := r.livePrincipal(ctx, Kind(kind), org, principal, scope)
	if err != nil {
		return Session{}, err
	}
	return Session{Principal: p, CSRF: csrf, AAL: aal, Method: method, binding: idHash}, nil
}

// CloseSession ends the session named by handle. Unknown handles are not an error.
func (r *Repo) CloseSession(ctx context.Context, handle string) error {
	idHash := sha256.Sum256([]byte(handle))
	if _, err := r.db.Exec(ctx, `DELETE FROM console_sessions WHERE id_hash=$1`, idHash[:]); err != nil {
		return fmt.Errorf("identity: close session: database error")
	}
	return nil
}

// RaiseSession records that the holder of handle passed a second factor:
// the session is replaced by one at AAL2 with a new handle and a new CSRF
// token, and the old handle stops resolving ([ErrNoSession]). The session
// keeps its original expiry: a second factor does not extend it. method is
// [MethodTOTP] or [MethodRecovery] and goes to the journal.
//
// RaiseSession does not check the factor itself: the caller verifies the
// TOTP code or redeems the recovery code first. A handle that does not
// resolve (unknown, expired, its token revoked, or already raised) gives
// [ErrNoSession]; of two concurrent raises of one handle, one wins.
func (r *Repo) RaiseSession(ctx context.Context, handle, method string) (newHandle string, s Session, err error) {
	if method != MethodTOTP && method != MethodRecovery {
		return "", Session{}, ErrInvalidMethod
	}
	if s, err = r.LookupSession(ctx, handle); err != nil {
		return "", Session{}, err
	}
	raw := make([]byte, tokenBytes)
	csrf := make([]byte, tokenBytes)
	if _, err = rand.Read(raw); err != nil {
		return "", Session{}, fmt.Errorf("identity: raise session: %w", err)
	}
	if _, err = rand.Read(csrf); err != nil {
		return "", Session{}, fmt.Errorf("identity: raise session: %w", err)
	}
	newHandle = sessionPrefix + lower(b32.EncodeToString(raw))
	s.CSRF = lower(b32.EncodeToString(csrf))
	s.AAL = AAL2
	oldHash := sha256.Sum256([]byte(handle))
	newHash := sha256.Sum256([]byte(newHandle))

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return "", Session{}, fmt.Errorf("identity: raise session: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var (
		tokenHash                   []byte
		expires                     time.Time
		methodName                  string
		issuer, client, scheme, ref *string
	)
	err = tx.QueryRow(ctx, `SELECT token_hash,expires_at,auth_method,oidc_issuer,oidc_client_id,oidc_subject_scheme,oidc_subject_ref FROM console_sessions
	 WHERE id_hash=$1 AND org_id=$2 AND kind=$3 AND principal_id=$4 FOR UPDATE`,
		oldHash[:], s.Principal.OrgID, string(s.Principal.Kind), s.Principal.ID).Scan(&tokenHash, &expires, &methodName, &issuer, &client, &scheme, &ref)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", Session{}, ErrNoSession
	}
	if err != nil {
		return "", Session{}, fmt.Errorf("identity: raise session: database error")
	}
	if err = closeSessionTx(ctx, tx, oldHash[:], s.Principal.OrgID); err != nil {
		return "", Session{}, err
	}
	now := time.Now().UTC()
	if !expires.After(now) {
		return "", Session{}, ErrNoSession
	}
	_, err = tx.Exec(ctx, `INSERT INTO console_sessions(auth_method,oidc_issuer,oidc_client_id,oidc_subject_scheme,oidc_subject_ref,
 id_hash,org_id,kind,principal_id,token_hash,csrf,created_at,expires_at,aal)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, methodName, issuer, client, scheme, ref,
		newHash[:], s.Principal.OrgID, string(s.Principal.Kind), s.Principal.ID,
		tokenHash, s.CSRF, now, expires, AAL2)
	if err != nil {
		return "", Session{}, fmt.Errorf("identity: raise session: database error")
	}
	rec, err := r.journal.AppendTx(ctx, tx, principalRecord(ctx, s.Principal, audit.ActionSessionAALRaised, audit.StatusOK,
		fmt.Sprintf("method=%s aal=%d", method, AAL2)))
	if err != nil {
		return "", Session{}, fmt.Errorf("identity: raise session: journal error")
	}
	if err = tx.Commit(ctx); err != nil {
		return "", Session{}, fmt.Errorf("identity: raise session: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	s.binding = newHash
	return newHandle, s, nil
}

// closeSessionTx deletes the session row named by idHash inside tx. It is
// what makes a raised session's old handle stop resolving.
func closeSessionTx(ctx context.Context, tx pgx.Tx, idHash []byte, org uuid.UUID) error {
	tag, err := tx.Exec(ctx, `DELETE FROM console_sessions WHERE id_hash=$1 AND org_id=$2`, idHash, org)
	if err != nil {
		return fmt.Errorf("identity: close session: database error")
	}
	if tag.RowsAffected() != 1 {
		return ErrNoSession
	}
	return nil
}

// principalRecord is a journal record of an action a console principal took.
// The reason is built from fixed names and numbers only.
func principalRecord(ctx context.Context, p Principal, action audit.Action, status audit.ResultStatus, reason string) audit.Record {
	actor := audit.Actor{Type: audit.ActorUser, ID: p.ID.String(), Via: audit.ViaConsole}
	switch p.Kind {
	case KindAgent:
		actor.Type = audit.ActorAgent
		if p.SponsorUserID != nil {
			actor.SponsorID = p.SponsorUserID.String()
		}
	case KindService:
		actor.Type = audit.ActorService
	}
	rec := audit.Record{
		RequestID: reqid.FromContext(ctx),
		OrgID:     p.OrgID.String(),
		Scope:     "org:" + p.OrgID.String(),
		Actor:     actor,
		Intent:    audit.Intent{Reason: audit.NewReason(reason)},
		Action:    action,
		Result:    audit.Result{Status: status},
	}
	if status == audit.StatusFailed {
		rec.Result.ErrorClass = audit.ErrClassPermissionDenied
	}
	return rec
}
