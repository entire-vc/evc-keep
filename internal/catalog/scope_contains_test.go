package catalog

import (
	"testing"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
)

func TestScopeContainsHierarchy(t *testing.T) {
	f := newFixture(t)
	ws1 := f.mustWorkspace("ws1")
	ws2 := f.mustWorkspace("ws2")
	proj1a := f.mustProject(ws1, "proj1a")
	proj2 := f.mustProject(ws2, "proj2")
	alice := f.mustUser("alice")
	bob := f.mustUser("bob")

	otherOrg, err := f.rp.CreateOrganization(f.ctx, t.Name()+"-other", "")
	if err != nil {
		t.Fatalf("create other org: %v", err)
	}
	otherWS, err := f.rp.CreateWorkspace(f.ctx, otherOrg.ID, "other-ws")
	if err != nil {
		t.Fatalf("create other ws: %v", err)
	}
	otherProj, err := f.rp.CreateProject(f.ctx, otherOrg.ID, otherWS.ID, "other-proj")
	if err != nil {
		t.Fatalf("create other proj: %v", err)
	}
	otherUser, err := f.rp.CreateUser(f.ctx, otherOrg.ID, "other@example.test")
	if err != nil {
		t.Fatalf("create other user: %v", err)
	}

	orgScope := tenancy.Org(f.org.ID)
	ws1Scope := tenancy.Scope{Level: tenancy.LevelWorkspace, ID: ws1.ID}
	ws2Scope := tenancy.Scope{Level: tenancy.LevelWorkspace, ID: ws2.ID}
	proj1aScope := tenancy.Scope{Level: tenancy.LevelProject, ID: proj1a.ID}
	proj2Scope := tenancy.Scope{Level: tenancy.LevelProject, ID: proj2.ID}
	aliceScope := tenancy.Scope{Level: tenancy.LevelUser, ID: alice.ID}
	bobScope := tenancy.Scope{Level: tenancy.LevelUser, ID: bob.ID}
	foreignOrgScope := tenancy.Org(otherOrg.ID)
	foreignWSScope := tenancy.Scope{Level: tenancy.LevelWorkspace, ID: otherWS.ID}
	foreignProjScope := tenancy.Scope{Level: tenancy.LevelProject, ID: otherProj.ID}
	foreignUserScope := tenancy.Scope{Level: tenancy.LevelUser, ID: otherUser.ID}

	cases := []struct {
		name       string
		tokenScope string
		target     tenancy.Scope
		want       bool
	}{
		{"unscoped_org", "", orgScope, true},
		{"unscoped_ws", "", ws1Scope, true},
		{"unscoped_proj", "", proj1aScope, true},
		{"unscoped_user", "", aliceScope, true},
		{"org_allows_org", orgScope.String(), orgScope, true},
		{"org_allows_ws", orgScope.String(), ws1Scope, true},
		{"org_allows_proj", orgScope.String(), proj1aScope, true},
		{"org_allows_user", orgScope.String(), aliceScope, true},
		{"org_denies_foreign_org", orgScope.String(), foreignOrgScope, false},
		{"org_denies_foreign_ws", orgScope.String(), foreignWSScope, false},
		{"org_denies_foreign_proj", orgScope.String(), foreignProjScope, false},
		{"org_denies_foreign_user", orgScope.String(), foreignUserScope, false},
		{"foreign_org_token_denied", foreignOrgScope.String(), orgScope, false},
		{"foreign_org_token_denied_ws", foreignOrgScope.String(), ws1Scope, false},
		{"ws_allows_self", ws1Scope.String(), ws1Scope, true},
		{"ws_allows_child_proj", ws1Scope.String(), proj1aScope, true},
		{"ws_denies_org", ws1Scope.String(), orgScope, false},
		{"ws_denies_other_ws", ws1Scope.String(), ws2Scope, false},
		{"ws_denies_other_ws_proj", ws1Scope.String(), proj2Scope, false},
		{"ws_denies_user", ws1Scope.String(), aliceScope, false},
		{"ws_denies_foreign_proj", ws1Scope.String(), foreignProjScope, false},
		{"foreign_ws_token_denied_self", foreignWSScope.String(), foreignWSScope, false},
		{"proj_allows_self", proj1aScope.String(), proj1aScope, true},
		{"proj_denies_other_proj", proj1aScope.String(), proj2Scope, false},
		{"proj_denies_ws", proj1aScope.String(), ws1Scope, false},
		{"proj_denies_org", proj1aScope.String(), orgScope, false},
		{"proj_denies_user", proj1aScope.String(), aliceScope, false},
		{"user_allows_self", aliceScope.String(), aliceScope, true},
		{"user_denies_other_user", aliceScope.String(), bobScope, false},
		{"user_denies_org", aliceScope.String(), orgScope, false},
		{"poller_token_denied", "poller:" + f.org.ID.String(), orgScope, false},
		{"malformed_token_denied", "not-a-scope", orgScope, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ScopeContains(f.ctx, f.ir, f.org.ID, tc.tokenScope, tc.target)
			if err != nil {
				t.Fatalf("ScopeContains(%q, %v): unexpected err: %v", tc.tokenScope, tc.target, err)
			}
			if got != tc.want {
				t.Fatalf("ScopeContains(%q, %v) = %v, want %v", tc.tokenScope, tc.target, got, tc.want)
			}
		})
	}

	// MetaAuthorized enforces both ScopeContains and PermissionsAt.
	f.mustBind(proj1aScope, f.mustStore("builtin-proj", proj1aScope))
	sec := f.mustRef(proj1aScope, "PROJ_KEY", "dev")
	f.setMembership(alice, orgScope, identity.RoleAdmin)
	f.setMembership(alice, ws1Scope, identity.RoleAdmin)
	f.setMembership(alice, proj1aScope, identity.RoleAdmin)
	f.setMembership(alice, proj2Scope, identity.RoleAdmin)

	tc := tenancy.Context{Org: f.org.ID, Principal: tenancy.Principal{Kind: tenancy.PrincipalUser, ID: alice.ID}}
	if got, err := MetaAuthorized(f.ctx, f.cat, f.ir, tc, orgScope.String(), sec.ID, identity.PermReadMetadata); err != nil || got.ID != sec.ID {
		t.Fatalf("org token MetaAuthorized on proj secret failed: got=%v err=%v", got.ID, err)
	}
	if got, err := MetaAuthorized(f.ctx, f.cat, f.ir, tc, ws1Scope.String(), sec.ID, identity.PermReadMetadata); err != nil || got.ID != sec.ID {
		t.Fatalf("ws token MetaAuthorized on child proj secret failed: got=%v err=%v", got.ID, err)
	}
	if _, err := MetaAuthorized(f.ctx, f.cat, f.ir, tc, proj2Scope.String(), sec.ID, identity.PermReadMetadata); err == nil {
		t.Fatal("proj2 token accessed proj1a secret unexpectedly")
	}
	if _, err := MetaAuthorized(f.ctx, f.cat, f.ir, tc, uuid.NewString(), sec.ID, identity.PermReadMetadata); err == nil {
		t.Fatal("malformed token scope accessed secret unexpectedly")
	}
}
