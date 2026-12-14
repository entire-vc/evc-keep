package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/google/uuid"
)

func TestResetSecondFactorKillsCodesOpensWindowAndJournals(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)
	other := seedUser(t, db, org)
	set, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatal("issue")
	}
	codes := RevealRecoveryCodes(set)
	otherSet, err := repo.IssueRecoveryCodes(ctx, org, other)
	if err != nil {
		t.Fatal("issue other")
	}

	n, err := repo.ResetSecondFactor(ctx, org, user, time.Hour, "keep-server-console-2fa-reset")
	if err != nil || n != 10 {
		t.Fatalf("reset: revoked %d, err %v", n, err)
	}
	if ok, err := repo.UseRecoveryCode(ctx, org, user, codes[0]); ok || err != nil {
		t.Fatalf("a code survived the reset: %v %v", ok, err)
	}
	if ok, err := repo.UseRecoveryCode(ctx, org, other, RevealRecoveryCodes(otherSet)[0]); !ok || err != nil {
		t.Fatalf("the reset of one user killed another's codes: %v %v", ok, err)
	}
	if open, err := repo.EnrollWindowOpen(ctx, org, user); !open || err != nil {
		t.Fatalf("window after reset: %v %v", open, err)
	}
	if open, _ := repo.EnrollWindowOpen(ctx, org, other); open {
		t.Fatal("the reset opened a window for another user")
	}
	if journalCount(t, repo, org, string(audit.ActionTOTPReset), "ok", "user_id="+user.String()+" factor=totp recovery_codes_revoked=10 enroll_window_minutes=60") != 1 {
		t.Fatal("reset not journaled with the user, the count and the window")
	}
	var actor, via, actorType string
	if err := db.QueryRow(ctx, `SELECT actor_id, actor_via, actor_type FROM audit_records WHERE org_id=$1 AND action=$2`, org.String(), string(audit.ActionTOTPReset)).Scan(&actor, &via, &actorType); err != nil {
		t.Fatal(err)
	}
	if actor != "keep-server-console-2fa-reset" || via != "cli" || actorType != "system" {
		t.Fatalf("reset journaled as %s %s via %s", actorType, actor, via)
	}

	for name, call := range map[string]func() error{
		"bad actor": func() error { _, err := repo.ResetSecondFactor(ctx, org, user, time.Hour, "bad actor\n"); return err },
		"zero ttl":  func() error { _, err := repo.ResetSecondFactor(ctx, org, user, 0, "x"); return err },
		"long ttl": func() error {
			_, err := repo.ResetSecondFactor(ctx, org, user, MaxEnrollWindow+time.Second, "x")
			return err
		},
		"unknown user": func() error { _, err := repo.ResetSecondFactor(ctx, org, uuid.New(), time.Hour, "x"); return err },
		"other org":    func() error { _, err := repo.ResetSecondFactor(ctx, seedOrg(t, db), user, time.Hour, "x"); return err },
	} {
		want := map[string]error{"bad actor": ErrInvalidActor, "zero ttl": ErrInvalidWindow, "long ttl": ErrInvalidWindow}[name]
		if want == nil {
			want = ErrPrincipalNotFound
		}
		if err := call(); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
	if journalCount(t, repo, org, string(audit.ActionTOTPReset), "ok", "%") != 1 {
		t.Fatal("a refused reset was journaled")
	}
}

func TestRecordTOTPEnrolledClosesWindowAndJournals(t *testing.T) {
	repo, _, p, _ := openSessionFixture(t, KindUser)
	ctx := context.Background()
	if err := repo.OpenEnrollWindow(ctx, p.OrgID, p.ID, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordTOTPEnrolled(ctx, p); err != nil {
		t.Fatalf("record: %v", err)
	}
	if open, _ := repo.EnrollWindowOpen(ctx, p.OrgID, p.ID); open {
		t.Fatal("the window stayed open after enrollment")
	}
	if journalCount(t, repo, p.OrgID, string(audit.ActionTOTPEnrolled), "ok", "factor=totp") != 1 {
		t.Fatal("enrollment not journaled")
	}
}

func TestApproversAreUsersWithApproveRight(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	member := func(role Role, scope string) uuid.UUID {
		u := seedUser(t, db, org)
		if _, err := db.Exec(ctx, `INSERT INTO memberships(id,org_id,user_id,scope,role) VALUES($1,$2,$3,$4,$5)`, uuid.New(), org, u, scope, string(role)); err != nil {
			t.Fatal(err)
		}
		return u
	}
	var approvers []uuid.UUID
	for _, r := range []Role{RoleViewer, RoleMember, RoleAdmin} {
		u := member(r, "org:"+org.String())
		if PermissionsForRole(r)[PermApprove] {
			approvers = append(approvers, u)
		}
	}
	if len(approvers) == 0 {
		t.Fatal("no role grants approve; the test proves nothing")
	}
	seedUser(t, db, org) // no membership at all
	otherOrg := seedOrg(t, db)
	if _, err := db.Exec(ctx, `INSERT INTO memberships(id,org_id,user_id,scope,role) VALUES($1,$2,$3,$4,'admin')`, uuid.New(), otherOrg, seedUser(t, db, otherOrg), "org:"+otherOrg.String()); err != nil {
		t.Fatal(err)
	}
	got, err := repo.Approvers(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	want := map[uuid.UUID]bool{}
	for _, u := range approvers {
		want[u] = true
	}
	if len(got) != len(want) {
		t.Fatalf("approvers: got %d, want %d", len(got), len(want))
	}
	for _, u := range got {
		if !want[u] {
			t.Fatalf("%s is not an approver", u)
		}
	}
}
