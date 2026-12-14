package oidc

import (
	"context"
	"errors"
	"net/url"

	"github.com/entire-vc/evc-keep/internal/identity"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Users finds the Keep user a verified subject belongs to.
type Users struct{ db *pgxpool.Pool }

// NewUsers wraps an open pool.
func NewUsers(db *pgxpool.Pool) *Users { return &Users{db: db} }

// ByExternalRef returns the active user of org whose external_ref is ref.
// No such user, a removed one, or one of another organization are the same
// answer: ErrUnknownSubject. Nobody is created here.
func (u *Users) ByExternalRef(ctx context.Context, org uuid.UUID, ref string) (uuid.UUID, error) {
	var id uuid.UUID
	err := u.db.QueryRow(ctx, `SELECT id FROM users WHERE org_id = $1 AND external_ref = $2 AND status = 'active'`, org, ref).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrUnknownSubject
	}
	if err != nil {
		return uuid.Nil, ErrLookup
	}
	return id, nil
}

// MethodOIDC names how a console session was opened.
const MethodOIDC = identity.MethodOIDC

// Login is a signed-in person: the organization and the Keep user. The
// caller opens an AAL1 console session with Method; a second factor raises
// it as for a token login.
type Login struct {
	OrgID      uuid.UUID
	UserID     uuid.UUID
	Method     string
	provider   Provider
	subjectRef string
}

// OpenSession preserves the verified provider and subject binding when the
// identity repository creates the AAL1 session. An unverified Login cannot
// open a session; only RP.Login fills its private binding fields.
func (l Login) OpenSession(ctx context.Context, repo *identity.Repo) (string, identity.Session, error) {
	if l.Method != MethodOIDC || l.subjectRef == "" || l.provider.valid() != nil {
		return "", identity.Session{}, identity.ErrNoSession
	}
	return repo.OpenOIDCSession(ctx, l.OrgID, l.UserID, identity.ConsoleOIDC{
		Issuer: l.provider.Issuer, ClientID: l.provider.ClientID, SubjectScheme: l.provider.SubjectScheme, Enabled: true,
	}, l.subjectRef)
}

// Login completes the login and maps its subject to a user of the
// organization the login was started for. Exactly one issuer-bound reference
// is looked up; an e-mail claim is never read and there is no fallback.
func (rp *RP) Login(ctx context.Context, users *Users, binding string, query url.Values) (Login, error) {
	id, err := rp.Complete(ctx, binding, query)
	if err != nil {
		return Login{}, err
	}
	ref, err := identity.SubjectRef(id.SubjectScheme, id.Issuer, id.Subject)
	if err != nil {
		return Login{}, ErrUnknownSubject
	}
	uid, err := users.ByExternalRef(ctx, id.OrgID, ref)
	if err != nil {
		return Login{}, err
	}
	return Login{OrgID: id.OrgID, UserID: uid, Method: MethodOIDC,
		provider: Provider{Issuer: id.Issuer, ClientID: id.ClientID, SubjectScheme: id.SubjectScheme}, subjectRef: ref}, nil
}
