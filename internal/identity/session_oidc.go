package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
)

const MethodOIDC = "oidc"

// OpenOIDCSession is called only after the relying party has verified a login
// and computed ref from the verified issuer and subject. The insert rechecks
// both the host configuration and the active user's exact reference, so a
// change between verification and session creation cannot bind another user.
func (r *Repo) OpenOIDCSession(ctx context.Context, org, user uuid.UUID, provider ConsoleOIDC, ref string) (string, Session, error) {
	if provider.Validate() != nil || !provider.Enabled || org == uuid.Nil || user == uuid.Nil || ref == "" {
		return "", Session{}, ErrNoSession
	}
	raw, csrf := make([]byte, tokenBytes), make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", Session{}, errors.New("identity: OIDC session: entropy unavailable")
	}
	if _, err := rand.Read(csrf); err != nil {
		return "", Session{}, errors.New("identity: OIDC session: entropy unavailable")
	}
	handle := sessionPrefix + lower(b32.EncodeToString(raw))
	hash := sha256.Sum256([]byte(handle))
	s := Session{Principal: Principal{OrgID: org, ID: user, Kind: KindUser, Scope: "org:" + org.String()},
		Method: MethodOIDC, CSRF: lower(b32.EncodeToString(csrf)), AAL: AAL1, binding: hash}
	now := time.Now().UTC()
	tag, err := r.db.Exec(ctx, `INSERT INTO console_sessions(id_hash,org_id,kind,principal_id,csrf,created_at,expires_at,aal,
 auth_method,oidc_issuer,oidc_client_id,oidc_subject_scheme,oidc_subject_ref)
 SELECT $1,o.id,'u',u.id,$4,$5,$6,1,'oidc',$7,$8,$9,$10
 FROM organizations o JOIN users u ON u.org_id=o.id
 WHERE o.id=$2 AND u.id=$3 AND u.status='active' AND u.external_ref=$10
 AND o.console_oidc_enabled AND o.console_oidc_issuer=$7 AND o.console_oidc_client_id=$8 AND o.console_oidc_subject_scheme=$9`,
		hash[:], org, user, s.CSRF, now, now.Add(SessionTTL), provider.Issuer, provider.ClientID, provider.SubjectScheme, ref)
	if err != nil {
		return "", Session{}, errors.New("identity: OIDC session: database error")
	}
	if tag.RowsAffected() != 1 {
		return "", Session{}, ErrNoSession
	}
	return handle, s, nil
}
