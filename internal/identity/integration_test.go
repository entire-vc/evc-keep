package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestBBPluginProfileIssuance(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	r := NewRepo(db)
	org := seedOrg(t, db)
	sponsor := seedUser(t, db, org)
	scope := "org:" + org.String()
	seedMembership(t, db, org, sponsor, scope, RoleAdmin)
	legacy := seedAgent(t, db, org, sponsor)
	old, err := r.Issue(ctx, IssueParams{OrgID: org, Kind: KindAgent, PrincipalID: legacy, Scope: scope})
	if err != nil {
		t.Fatal("legacy issuance positive control")
	}
	fresh := func(name string) uuid.UUID {
		t.Helper()
		id := seedAgent(t, db, org, sponsor)
		if _, err := db.Exec(ctx, `UPDATE agents SET name=$2 WHERE id=$1`, id, name); err != nil {
			t.Fatal("name integration agent")
		}
		return id
	}
	issue := func(p IssueParams, commit bool) (IssueResult, error) {
		t.Helper()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal("begin issuance")
		}
		defer func() { _ = tx.Rollback(ctx) }()
		result, err := r.IssueBBPluginTx(ctx, tx, p)
		if err == nil && commit {
			if tx.Commit(ctx) != nil {
				t.Fatal("caller could not commit")
			}
		}
		return result, err
	}
	otherOrgScope, otherUserScope := "org:"+uuid.NewString(), "user:"+uuid.NewString()
	for _, scope := range []string{otherOrgScope, otherUserScope, "org:invalid", "unknown:" + org.String()} {
		seedMembership(t, db, org, sponsor, scope, RoleAdmin)
	}
	for name, p := range map[string]IssueParams{
		"name":            {OrgID: org, Kind: KindAgent, PrincipalID: fresh("ordinary"), Scope: scope},
		"empty-label":     {OrgID: org, Kind: KindAgent, PrincipalID: fresh("bb-plugin:"), Scope: scope},
		"kind":            {OrgID: org, Kind: KindUser, PrincipalID: sponsor, Scope: scope},
		"unknown-profile": {OrgID: org, Kind: KindAgent, PrincipalID: fresh("bb-plugin:test"), Scope: scope, IntegrationProfile: "unknown"},
		"other-org":       {OrgID: org, Kind: KindAgent, PrincipalID: fresh("bb-plugin:test"), Scope: otherOrgScope},
		"other-user":      {OrgID: org, Kind: KindAgent, PrincipalID: fresh("bb-plugin:test"), Scope: otherUserScope},
		"invalid-scope":   {OrgID: org, Kind: KindAgent, PrincipalID: fresh("bb-plugin:test"), Scope: "org:invalid"},
		"unknown-scope":   {OrgID: org, Kind: KindAgent, PrincipalID: fresh("bb-plugin:test"), Scope: "unknown:" + org.String()},
		"no-sponsor-role": {OrgID: org, Kind: KindAgent, PrincipalID: fresh("bb-plugin:test"), Scope: "proj:" + uuid.NewString()},
		"legacy-token":    {OrgID: org, Kind: KindAgent, PrincipalID: legacy, Scope: scope},
	} {
		t.Run(name, func(t *testing.T) {
			// The legacy-token case must reach the existing-token check.
			if name == "legacy-token" {
				if _, err := db.Exec(ctx, `UPDATE agents SET name='bb-plugin:legacy' WHERE id=$1`, legacy); err != nil {
					t.Fatal("rename legacy fixture")
				}
			}
			if _, err := issue(p, true); !errors.Is(err, ErrIntegrationProfile) {
				t.Fatal("unsafe profile issuance accepted")
			}
		})
	}
	id := fresh("bb-plugin:test")
	p := IssueParams{OrgID: org, Kind: KindAgent, PrincipalID: id, Scope: scope}
	rolled, err := issue(p, false)
	if err != nil {
		t.Fatalf("transaction issuance: %v", err)
	}
	if _, err = r.Authenticate(ctx, rolled.Token); err == nil {
		t.Fatal("issuer committed caller transaction")
	}
	result, err := issue(p, true)
	if err != nil {
		t.Fatalf("profile issuance: %v", err)
	}
	if result.ExpiresAt == nil || time.Until(*result.ExpiresAt) < 89*24*time.Hour || time.Until(*result.ExpiresAt) > 90*24*time.Hour {
		t.Fatal("profile TTL is not 90 days")
	}
	if _, err := issue(p, false); !errors.Is(err, ErrIntegrationProfile) {
		t.Fatal("already-profiled agent received another credential")
	}
	profiled := fresh("bb-plugin:already-profiled")
	if _, err := db.Exec(ctx, `UPDATE agents SET integration_profile='bb-plugin' WHERE id=$1`, profiled); err != nil {
		t.Fatal("prepare profiled principal without tokens")
	}
	if _, err := issue(IssueParams{OrgID: org, Kind: KindAgent, PrincipalID: profiled, Scope: scope}, false); !errors.Is(err, ErrIntegrationProfile) {
		t.Fatal("profiled principal without tokens accepted as fresh")
	}
	principal, err := r.Authenticate(ctx, result.Token)
	if err != nil || principal.TokenID != result.TokenID || principal.IntegrationProfile != ProfileBBPlugin {
		t.Fatal("profile claims lost")
	}
	if profile, err := r.ProfileForPrincipal(ctx, principal); err != nil || profile != "bb-plugin" {
		t.Fatal("shared contract rejected authenticated principal")
	}
	forged := principal
	forged.IntegrationProfile = ""
	if _, err := r.ProfileForPrincipal(ctx, forged); err == nil {
		t.Fatal("forged profile claim accepted")
	}
	forged = principal
	forged.TokenID = uuid.New()
	if _, err := r.ProfileForPrincipal(ctx, forged); err == nil {
		t.Fatal("unbound principal accepted")
	}
	for _, expiry := range []*time.Time{nil, ptrBBTime(time.Now().Add(-time.Hour)), ptrBBTime(time.Now().Add(91 * 24 * time.Hour))} {
		p.IntegrationProfile = ProfileBBPlugin
		p.ExpiresAt = expiry
		if _, err := r.Issue(ctx, p); !errors.Is(err, ErrIntegrationProfile) {
			t.Fatal("unbounded profile credential issued")
		}
	}
	p.IntegrationProfile = ""
	p.ExpiresAt = nil
	if _, err := r.Issue(ctx, p); !errors.Is(err, ErrIntegrationProfile) {
		t.Fatal("profile agent issued unrestricted token")
	}
	if err := r.Revoke(ctx, principal, result.TokenID); err != nil {
		t.Fatal("revoke profile")
	}
	if _, err := r.ProfileForPrincipal(ctx, principal); err == nil {
		t.Fatal("revoked profile accepted by shared contract")
	}
	if _, err := db.Exec(ctx, `UPDATE tokens SET revoked_at=NULL WHERE id=$1`, result.TokenID); err != nil {
		t.Fatal("restore binding fixture")
	}
	if _, err := db.Exec(ctx, `UPDATE tokens SET integration_profile='' WHERE id=$1`, result.TokenID); err != nil {
		t.Fatal("corrupt token binding")
	}
	if _, err := r.Authenticate(ctx, result.Token); err == nil {
		t.Fatal("mismatched profile token authenticated")
	}
	if _, err := r.Authenticate(ctx, old.Token); err != nil {
		t.Fatal("legacy token changed")
	}
	if profile, err := r.ProfileForPrincipal(ctx, Principal{}); err != nil || profile != "" {
		t.Fatal("legacy console principal changed")
	}
	if _, err := r.IssueBBPluginTx(ctx, nil, p); err == nil {
		t.Fatal("nil transaction accepted")
	}
}

func ptrBBTime(v time.Time) *time.Time { return &v }
