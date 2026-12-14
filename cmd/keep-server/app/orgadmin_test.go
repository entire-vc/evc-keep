package app

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

const orgAdminAction = "org.membership.changed"

func runOrgAdminCmd(ctx context.Context, st console2FAStore, args []string, out, errb *bytes.Buffer) int {
	return orgAdmin(ctx, st, args, out, errb)
}

func (w *twoFAWorld) orgAdmin(user uuid.UUID, set string) (int, string, string) {
	w.t.Helper()
	return w.run(runOrgAdminCmd, "--org", w.org.String(), "--user", user.String(), "--set", set)
}

// orgState is everything a refusal must leave as it was: every membership
// row of the organization, every journal record of it, and the 2FA setting.
func orgState(w *twoFAWorld, org uuid.UUID) string {
	w.t.Helper()
	var members, journal string
	var records int
	must(w.t, w.pool.QueryRow(w.ctx, `SELECT coalesce(string_agg(id::text||'/'||user_id::text||'/'||scope||'/'||role, ',' ORDER BY id), '')
		FROM memberships WHERE org_id=$1`, org).Scan(&members))
	must(w.t, w.pool.QueryRow(w.ctx, `SELECT count(*), coalesce(max(org_seq)::text, '') FROM audit_records WHERE org_id=$1`,
		org.String()).Scan(&records, &journal))
	var require bool
	must(w.t, w.pool.QueryRow(w.ctx, `SELECT console_require_2fa FROM organizations WHERE id=$1`, org).Scan(&require))
	return fmt.Sprintf("members=%s journal=%d/%s require_2fa=%t", members, records, journal, require)
}

func (w *twoFAWorld) orgRole(user uuid.UUID) string {
	w.t.Helper()
	role, ok, err := w.st.ir.UserRole(w.ctx, w.org, user, "org:"+w.org.String())
	must(w.t, err)
	if !ok {
		return "none"
	}
	return string(role)
}

// addPlainUser adds a user of the organization with no membership.
func (w *twoFAWorld) addPlainUser() uuid.UUID {
	w.t.Helper()
	id := uuid.New()
	_, err := w.pool.Exec(w.ctx, `INSERT INTO users(id,org_id,email) VALUES($1,$2,$3)`, id, w.org, id.String()+"@acme.test")
	must(w.t, err)
	return id
}

// lastMembershipRecord is the newest org.membership.changed record: actor
// and reason.
func (w *twoFAWorld) lastMembershipRecord() (actorType, actorID, via, reason string) {
	w.t.Helper()
	must(w.t, w.pool.QueryRow(w.ctx, `SELECT actor_type, actor_id, actor_via, intent_reason FROM audit_records
		WHERE org_id=$1 AND action=$2 ORDER BY org_seq DESC LIMIT 1`, w.org.String(), orgAdminAction).Scan(&actorType, &actorID, &via, &reason))
	return
}

func (w *twoFAWorld) wantChanged(user uuid.UUID, role, previous string) {
	w.t.Helper()
	typ, id, via, reason := w.lastMembershipRecord()
	if typ != "system" || id != orgAdminActor || via != "cli" {
		w.t.Fatalf("journal actor = %s/%s/%s, want system/%s/cli", typ, id, via, orgAdminActor)
	}
	if want := "user_id=" + user.String() + " role=" + role + " previous=" + previous; reason != want {
		w.t.Fatalf("journal reason = %q, want %q", reason, want)
	}
}

func (w *twoFAWorld) wantRefused(code int, stdout, stderr, class, message string) {
	w.t.Helper()
	if code != 1 || stdout != "" || !strings.Contains(stderr, "org-admin failed: error_class="+class+": ") || !strings.Contains(stderr, message) {
		w.t.Fatalf("want refusal %s %q, got exit %d stdout %q stderr %q", class, message, code, stdout, stderr)
	}
}

func TestOrgAdmin_Grant(t *testing.T) {
	w := newTwoFAWorld(t)
	u := w.addPlainUser()
	before := w.journalCount(orgAdminAction)
	code, out, errb := w.orgAdmin(u, "on")
	if code != 0 || errb != "" {
		t.Fatalf("grant: exit %d stderr %q", code, errb)
	}
	if want := "org_id=" + w.org.String() + " user_id=" + u.String() + " org_role=admin previous=none\n"; out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	if got := w.orgRole(u); got != "admin" {
		t.Fatalf("role after grant = %s", got)
	}
	if got := w.journalCount(orgAdminAction); got != before+1 {
		t.Fatalf("journal records %d → %d, want one more", before, got)
	}
	w.wantChanged(u, "admin", "none")
	approvers, err := w.st.ir.Approvers(w.ctx, w.org)
	must(t, err)
	found := false
	for _, a := range approvers {
		found = found || a == u
	}
	if !found {
		t.Fatal("the granted admin is not counted by the console-2fa guard")
	}
}

func TestOrgAdmin_RepeatGrantIsNoop(t *testing.T) {
	w := newTwoFAWorld(t)
	u := w.addPlainUser()
	if code, _, errb := w.orgAdmin(u, "on"); code != 0 {
		t.Fatalf("first grant: exit %d %s", code, errb)
	}
	before := orgState(w, w.org)
	code, out, errb := w.orgAdmin(u, "on")
	if code != 0 || errb != "" {
		t.Fatalf("repeat grant: exit %d stderr %q", code, errb)
	}
	if !strings.HasSuffix(out, " org_role=admin previous=admin\n") {
		t.Fatalf("repeat stdout = %q", out)
	}
	if after := orgState(w, w.org); after != before {
		t.Fatalf("repeat grant changed state:\n before %s\n after  %s", before, after)
	}
}

func TestOrgAdmin_MemberBecomesAdmin(t *testing.T) {
	for _, role := range []identity.Role{identity.RoleMember, identity.RoleViewer} {
		t.Run(string(role), func(t *testing.T) {
			w := newTwoFAWorld(t)
			u := w.addUser(role)
			code, out, errb := w.orgAdmin(u, "on")
			if code != 0 || !strings.HasSuffix(out, " org_role=admin previous="+string(role)+"\n") {
				t.Fatalf("grant: exit %d stdout %q stderr %q", code, out, errb)
			}
			var rows int
			must(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM memberships WHERE org_id=$1 AND user_id=$2`, w.org, u).Scan(&rows))
			if rows != 1 || w.orgRole(u) != "admin" {
				t.Fatalf("after grant: %d rows, role %s; want one admin row", rows, w.orgRole(u))
			}
			w.wantChanged(u, "admin", string(role))
		})
	}
}

func TestOrgAdmin_Revoke(t *testing.T) {
	w := newTwoFAWorld(t)
	u := w.addUser(identity.RoleAdmin)
	before := w.journalCount(orgAdminAction)
	code, out, errb := w.orgAdmin(u, "off")
	if code != 0 || errb != "" {
		t.Fatalf("revoke: exit %d stderr %q", code, errb)
	}
	if want := "org_id=" + w.org.String() + " user_id=" + u.String() + " org_role=none previous=admin\n"; out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	if got := w.orgRole(u); got != "none" {
		t.Fatalf("role after revoke = %s", got)
	}
	if got := w.journalCount(orgAdminAction); got != before+1 {
		t.Fatalf("journal records %d → %d, want one more", before, got)
	}
	w.wantChanged(u, "none", "admin")
	if w.orgRole(w.admin) != "admin" {
		t.Fatal("revoke touched another admin")
	}
	// Removing a role the user does not hold changes nothing.
	m := w.addUser(identity.RoleMember)
	state := orgState(w, w.org)
	if code, out, _ := w.orgAdmin(m, "off"); code != 0 || !strings.HasSuffix(out, " org_role=member previous=member\n") {
		t.Fatalf("off for a member: exit %d stdout %q", code, out)
	}
	if after := orgState(w, w.org); after != state {
		t.Fatalf("off for a member changed state:\n before %s\n after  %s", state, after)
	}
}

func TestOrgAdmin_LastAdminRefused(t *testing.T) {
	w := newTwoFAWorld(t)
	if w.require() {
		t.Fatal("fixture: the 2FA requirement must be off so only the last-admin check can refuse")
	}
	before := orgState(w, w.org)
	code, out, errb := w.orgAdmin(w.admin, "off")
	w.wantRefused(code, out, errb, "not_ready", "last admin")
	if after := orgState(w, w.org); after != before {
		t.Fatalf("refusal changed state:\n before %s\n after  %s", before, after)
	}
	// Positive control: with a second admin the same removal goes through.
	w.addUser(identity.RoleAdmin)
	if code, _, errb := w.orgAdmin(w.admin, "off"); code != 0 {
		t.Fatalf("removal with another admin left: exit %d %s", code, errb)
	}
}

func TestOrgAdmin_Require2FAWithoutEnrolledApproverRefused(t *testing.T) {
	w := newTwoFAWorld(t)
	other := w.addUser(identity.RoleAdmin)
	w.enrollVault(other)
	if code, _, errb := w.run(runRequire, "--org", w.org.String(), "--require", "on"); code != 0 {
		t.Fatalf("fixture: require on: exit %d %s", code, errb)
	}
	// The bootstrap admin stays an admin, so the last-admin check cannot be
	// what refuses; only the enrolled approver would go.
	before := orgState(w, w.org)
	code, out, errb := w.orgAdmin(other, "off")
	w.wantRefused(code, out, errb, "not_ready", "no remaining user who may approve has a confirmed TOTP")
	if after := orgState(w, w.org); after != before {
		t.Fatalf("refusal changed state:\n before %s\n after  %s", before, after)
	}
	// Positive control: once the remaining admin is enrolled the removal goes through.
	w.enrollVault(w.admin)
	if code, _, errb := w.orgAdmin(other, "off"); code != 0 {
		t.Fatalf("removal with an enrolled admin left: exit %d %s", code, errb)
	}
}

func TestOrgAdmin_AgentAndServiceRefused(t *testing.T) {
	w := newTwoFAWorld(t)
	agent, service := uuid.New(), uuid.New()
	_, err := w.pool.Exec(w.ctx, `INSERT INTO agents(id,org_id,sponsor_user_id,name) VALUES($1,$2,$3,'ci-agent')`, agent, w.org, w.admin)
	must(t, err)
	_, err = w.pool.Exec(w.ctx, `INSERT INTO services(id,org_id,owner_scope,name) VALUES($1,$2,$3,'ci-service')`, service, w.org, "org:"+w.org.String())
	must(t, err)
	for _, id := range []uuid.UUID{agent, service} {
		for _, set := range []string{"on", "off"} {
			before := orgState(w, w.org)
			code, out, errb := w.orgAdmin(id, set)
			w.wantRefused(code, out, errb, "not_found", "no user with this id in the organization")
			if after := orgState(w, w.org); after != before {
				t.Fatalf("refusal (%s) changed state:\n before %s\n after  %s", set, before, after)
			}
		}
	}
}

func TestOrgAdmin_OtherOrgUserRefused(t *testing.T) {
	w := newTwoFAWorld(t)
	otherOrg, stranger := uuid.New(), uuid.New()
	_, err := w.pool.Exec(w.ctx, `INSERT INTO organizations(id,name) VALUES($1,'other')`, otherOrg)
	must(t, err)
	_, err = w.pool.Exec(w.ctx, `INSERT INTO users(id,org_id,email) VALUES($1,$2,'s@other.test')`, stranger, otherOrg)
	must(t, err)
	_, err = w.pool.Exec(w.ctx, `INSERT INTO memberships(id,org_id,user_id,scope,role) VALUES($1,$2,$3,$4,'admin')`,
		uuid.New(), otherOrg, stranger, "org:"+otherOrg.String())
	must(t, err)
	for _, set := range []string{"on", "off"} {
		before, beforeOther := orgState(w, w.org), orgState(w, otherOrg)
		code, out, errb := w.orgAdmin(stranger, set)
		w.wantRefused(code, out, errb, "not_found", "no user with this id in the organization")
		if after, afterOther := orgState(w, w.org), orgState(w, otherOrg); after != before || afterOther != beforeOther {
			t.Fatalf("refusal (%s) changed state:\n before %s / %s\n after  %s / %s", set, before, beforeOther, after, afterOther)
		}
	}
}

func TestOrgAdmin_Usage(t *testing.T) {
	w := newTwoFAWorld(t)
	u := uuid.New().String()
	for _, args := range [][]string{
		{},
		{"--org", w.org.String(), "--user", u},
		{"--org", w.org.String(), "--user", u, "--set", "yes"},
		{"--org", "nope", "--user", u, "--set", "on"},
		{"--org", w.org.String(), "--user", uuid.Nil.String(), "--set", "on"},
		{"--org", w.org.String(), "--user", u, "--set", "on", "extra"},
	} {
		code, out, errb := w.run(runOrgAdminCmd, args...)
		if code != 2 || out != "" || strings.TrimSpace(errb) != orgAdminUsage {
			t.Fatalf("args %v: exit %d stdout %q stderr %q", args, code, out, errb)
		}
	}
}

// TestOrgAdmin_GrantFeedsRequire2FAGuard: the role this command grants is the
// one console-2fa --require on counts — it passes once the new admin has a
// confirmed TOTP and refuses while the new admin has none.
func TestOrgAdmin_GrantFeedsRequire2FAGuard(t *testing.T) {
	w := newTwoFAWorld(t)
	require := func() int {
		code, _, _ := w.run(runRequire, "--org", w.org.String(), "--require", "on")
		return code
	}
	plain := w.addPlainUser()
	if code, _, errb := w.orgAdmin(plain, "on"); code != 0 {
		t.Fatalf("grant without TOTP: exit %d %s", code, errb)
	}
	if require() == 0 || w.require() {
		t.Fatal("require on passed with no enrolled admin")
	}
	owner := w.addPlainUser()
	w.enrollVault(owner)
	if require() == 0 || w.require() {
		t.Fatal("require on passed for an enrolled user who is not an admin yet")
	}
	if code, _, errb := w.orgAdmin(owner, "on"); code != 0 {
		t.Fatalf("grant: exit %d %s", code, errb)
	}
	if require() != 0 || !w.require() {
		t.Fatal("require on refused although the granted admin has a confirmed TOTP")
	}
}
