package identity

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IntegrationProfile is a server-issued restriction, never a client option.
// The empty profile preserves existing third-party credentials.
type IntegrationProfile string

const ProfileBBPlugin IntegrationProfile = "bb-plugin"

var ErrIntegrationProfile = errors.New("identity: invalid integration profile")

func (p IntegrationProfile) valid() bool { return p == "" || p == ProfileBBPlugin }

// AllowsCarrierTarget reports whether the integration profile may access the carrier kind.
func (p IntegrationProfile) AllowsCarrierTarget(kind string) bool {
	return p == "" || p == ProfileBBPlugin && (kind == "env-file" || kind == "mcp-config")
}

// ActorVia derives provenance only from authenticated identity.
func (p Principal) ActorVia() audit.ActorVia {
	if p.IntegrationProfile == ProfileBBPlugin {
		return audit.ViaBBPlugin
	}
	return audit.ViaAPI
}

// ProfileForPrincipal implements the shared profile contract. Re-read the
// authenticated token binding so an arbitrary Principal literal cannot opt in.
func (r *Repo) ProfileForPrincipal(ctx context.Context, p Principal) (string, error) {
	if p.TokenID == uuid.Nil && p.IntegrationProfile == "" {
		return "", nil
	}
	var profile IntegrationProfile
	err := r.db.QueryRow(ctx, `SELECT integration_profile FROM tokens
		WHERE id=$1 AND org_id=$2 AND principal_id=$3 AND kind=$4 AND scope=$5
		AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now())`,
		p.TokenID, p.OrgID, p.ID, string(p.Kind), p.Scope).Scan(&profile)
	if err != nil {
		return "", ErrIntegrationProfile
	}
	if !profile.valid() || profile != p.IntegrationProfile || (profile != "" && p.Kind != KindAgent) {
		return "", ErrIntegrationProfile
	}
	if p.Kind == KindAgent {
		stored, err := r.agentProfile(ctx, p.OrgID, p.ID)
		if err != nil || stored != profile {
			return "", ErrIntegrationProfile
		}
	}
	return string(profile), nil
}

func (r *Repo) agentProfile(ctx context.Context, org, id uuid.UUID) (IntegrationProfile, error) {
	var profile IntegrationProfile
	err := r.db.QueryRow(ctx, `SELECT integration_profile FROM agents WHERE org_id=$1 AND id=$2`, org, id).Scan(&profile)
	if err != nil {
		return "", err
	}
	if !profile.valid() {
		return "", ErrIntegrationProfile
	}
	return profile, nil
}

func (r *Repo) checkIssueProfile(ctx context.Context, p IssueParams) error {
	if !p.IntegrationProfile.valid() || (p.IntegrationProfile != "" && p.Kind != KindAgent) {
		return ErrIntegrationProfile
	}
	if p.Kind != KindAgent {
		return nil
	}
	profile, err := r.agentProfile(ctx, p.OrgID, p.PrincipalID)
	if err != nil {
		return err
	}
	if profile != p.IntegrationProfile {
		return ErrIntegrationProfile
	}
	if profile == ProfileBBPlugin && (p.ExpiresAt == nil || !p.ExpiresAt.After(time.Now()) || p.ExpiresAt.After(time.Now().Add(90*24*time.Hour))) {
		return ErrIntegrationProfile
	}
	return nil
}

// IssueBBPluginTx joins the Device Flow consume transaction; it never commits.
// Only a fresh integration agent can be marked, so legacy tokens cannot change.
func (r *Repo) IssueBBPluginTx(ctx context.Context, tx pgx.Tx, p IssueParams) (IssueResult, error) {
	if tx == nil || p.Kind != KindAgent || (p.IntegrationProfile != "" && p.IntegrationProfile != ProfileBBPlugin) {
		return IssueResult{}, ErrIntegrationProfile
	}
	var sponsor uuid.UUID
	var name string
	var profile IntegrationProfile
	err := tx.QueryRow(ctx, `SELECT sponsor_user_id, name, integration_profile FROM agents
		WHERE org_id=$1 AND id=$2 FOR UPDATE`, p.OrgID, p.PrincipalID).Scan(&sponsor, &name, &profile)
	if err != nil || !strings.HasPrefix(name, "bb-plugin:") || len(name) <= len("bb-plugin:") {
		return IssueResult{}, ErrIntegrationProfile
	}
	if profile != "" {
		return IssueResult{}, ErrIntegrationProfile
	}
	if !validIntegrationScope(p.Scope, p.OrgID, sponsor) {
		return IssueResult{}, ErrIntegrationProfile
	}
	issuer := &Repo{db: tx, journal: r.journal}
	if p.Scope != "user:"+sponsor.String() {
		role, ok, err := issuer.UserRole(ctx, p.OrgID, sponsor, p.Scope)
		if err != nil {
			return IssueResult{}, err
		}
		if !ok || !PermissionsForRole(role)[PermReadMetadata] {
			return IssueResult{}, ErrIntegrationProfile
		}
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tokens WHERE org_id=$1 AND principal_id=$2 AND kind='a')`, p.OrgID, p.PrincipalID).Scan(&exists); err != nil {
		return IssueResult{}, err
	}
	if exists {
		return IssueResult{}, ErrIntegrationProfile
	}
	if _, err := tx.Exec(ctx, `UPDATE agents SET integration_profile='bb-plugin' WHERE org_id=$1 AND id=$2`, p.OrgID, p.PrincipalID); err != nil {
		return IssueResult{}, err
	}
	p.IntegrationProfile = ProfileBBPlugin
	expires := time.Now().UTC().Add(90 * 24 * time.Hour)
	p.ExpiresAt = &expires
	return issuer.Issue(ctx, p)
}

func validIntegrationScope(scope string, org, sponsor uuid.UUID) bool {
	level, raw, ok := strings.Cut(scope, ":")
	id, err := uuid.Parse(raw)
	if !ok || err != nil || raw != id.String() {
		return false
	}
	switch level {
	case "org":
		return id == org
	case "user":
		return id == sponsor
	case "ws", "proj":
		return true // Membership is checked in the same transaction.
	default:
		return false
	}
}

func restrictProfilePermissions(profile IntegrationProfile, perms map[Permission]bool) map[Permission]bool {
	if profile == "" {
		return perms
	}
	out := map[Permission]bool{}
	if profile == ProfileBBPlugin {
		for _, permission := range []Permission{PermReadMetadata, PermDeploy} {
			if perms[permission] {
				out[permission] = true
			}
		}
	}
	return out
}
