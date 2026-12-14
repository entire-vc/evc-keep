package identity

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func journalCount(t *testing.T, repo *Repo, org uuid.UUID, action, status, reasonLike string) int {
	t.Helper()
	var n int
	if err := repo.db.QueryRow(context.Background(), `SELECT count(*) FROM audit_records
	 WHERE org_id=$1 AND action=$2 AND result_status=$3 AND intent_reason LIKE $4`,
		org.String(), action, status, reasonLike).Scan(&n); err != nil {
		t.Fatalf("read journal: %v", err)
	}
	return n
}

func TestOpenSessionIsAAL1(t *testing.T) {
	repo, token, _, _ := openSessionFixture(t, KindUser)
	handle, s, err := repo.OpenSession(context.Background(), token)
	if err != nil || s.AAL != AAL1 {
		t.Fatalf("open session: aal %d, err %v", s.AAL, err)
	}
	got, err := repo.LookupSession(context.Background(), handle)
	if err != nil || got.AAL != AAL1 {
		t.Fatalf("lookup: aal %d, err %v", got.AAL, err)
	}
}

// Raising replaces the session: a new handle and CSRF at AAL2, the old
// handle gives ErrNoSession from then on (lookup and a second raise), the
// expiry is kept, and the method is journaled.
func TestRaiseSessionRotatesHandleAndClosesOld(t *testing.T) {
	for _, method := range []string{MethodTOTP, MethodRecovery} {
		t.Run(method, func(t *testing.T) {
			repo, token, p, _ := openSessionFixture(t, KindUser)
			ctx := context.Background()
			handle, s1, err := repo.OpenSession(ctx, token)
			if err != nil {
				t.Fatal("open")
			}
			var expBefore time.Time
			if err := repo.db.QueryRow(ctx, `SELECT expires_at FROM console_sessions WHERE principal_id=$1`, p.ID).Scan(&expBefore); err != nil {
				t.Fatalf("read expiry: %v", err)
			}
			newHandle, s2, err := repo.RaiseSession(ctx, handle, method)
			if err != nil {
				t.Fatalf("raise: %v", err)
			}
			if newHandle == handle || !strings.HasPrefix(newHandle, sessionPrefix) || len(newHandle) != len(handle) {
				t.Fatal("raise did not issue a new handle of the same shape")
			}
			if s2.AAL != AAL2 || s2.CSRF == s1.CSRF || s2.Principal.ID != p.ID {
				t.Fatalf("raised session: aal %d, csrf rotated %v, same principal %v", s2.AAL, s2.CSRF != s1.CSRF, s2.Principal.ID == p.ID)
			}
			if _, err := repo.LookupSession(ctx, handle); !errors.Is(err, ErrNoSession) {
				t.Fatalf("old handle still resolves after the raise: %v", err)
			}
			if _, _, err := repo.RaiseSession(ctx, handle, method); !errors.Is(err, ErrNoSession) {
				t.Fatalf("old handle raised a second time: %v", err)
			}
			got, err := repo.LookupSession(ctx, newHandle)
			if err != nil || got.AAL != AAL2 || got.CSRF != s2.CSRF {
				t.Fatalf("new handle: aal %d, csrf match %v, err %v", got.AAL, got.CSRF == s2.CSRF, err)
			}
			var rows int
			var expAfter time.Time
			if err := repo.db.QueryRow(ctx, `SELECT count(*), max(expires_at) FROM console_sessions WHERE principal_id=$1`, p.ID).Scan(&rows, &expAfter); err != nil {
				t.Fatalf("read sessions: %v", err)
			}
			if rows != 1 {
				t.Fatalf("%d session rows after the raise, want 1", rows)
			}
			if !expAfter.Equal(expBefore) {
				t.Fatalf("raise moved the expiry from %v to %v", expBefore, expAfter)
			}
			if n := journalCount(t, repo, p.OrgID, "identity.session_aal_raised", "ok", "method="+method+" aal=2"); n != 1 {
				t.Fatalf("%d journal records of the raise with method %s, want 1", n, method)
			}
		})
	}
}

// Raising two sessions of one principal gives two unrelated handles and CSRF
// tokens: both are fresh random values, not derived from anything shared,
// and neither repeats the token of the session it replaced.
func TestRaiseSessionIssuesFreshHandleAndCSRF(t *testing.T) {
	repo, token, _, _ := openSessionFixture(t, KindUser)
	ctx := context.Background()
	var handles, csrfs []string
	for i := 0; i < 2; i++ {
		handle, s1, err := repo.OpenSession(ctx, token)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		newHandle, s2, err := repo.RaiseSession(ctx, handle, MethodTOTP)
		if err != nil {
			t.Fatalf("raise %d: %v", i, err)
		}
		if s2.CSRF == s1.CSRF || newHandle == handle {
			t.Fatalf("raise %d kept the replaced session's handle or CSRF", i)
		}
		handles = append(handles, newHandle)
		csrfs = append(csrfs, s2.CSRF)
	}
	if handles[0] == handles[1] {
		t.Fatal("two raises issued the same handle")
	}
	if csrfs[0] == csrfs[1] {
		t.Fatal("two raises issued the same CSRF token")
	}
}

// An unknown method is refused before anything changes: the session stays
// at AAL1 under its old handle.
func TestRaiseSessionRefusesUnknownMethod(t *testing.T) {
	repo, token, _, _ := openSessionFixture(t, KindUser)
	ctx := context.Background()
	handle, _, err := repo.OpenSession(ctx, token)
	if err != nil {
		t.Fatal("open")
	}
	for _, m := range []string{"", "sms", "TOTP", "totp "} {
		if _, _, err := repo.RaiseSession(ctx, handle, m); !errors.Is(err, ErrInvalidMethod) {
			t.Fatalf("method %q: %v", m, err)
		}
	}
	s, err := repo.LookupSession(ctx, handle)
	if err != nil || s.AAL != AAL1 {
		t.Fatalf("session changed by refused raises: aal %d, err %v", s.AAL, err)
	}
}

// A session whose token was revoked cannot be raised.
func TestRaiseSessionRefusesSessionOfRevokedToken(t *testing.T) {
	repo, token, p, _ := openSessionFixture(t, KindUser)
	ctx := context.Background()
	handle, _, err := repo.OpenSession(ctx, token)
	if err != nil {
		t.Fatal("open")
	}
	if _, err := repo.db.Exec(ctx, `UPDATE tokens SET revoked_at=now() WHERE principal_id=$1`, p.ID); err != nil {
		t.Fatal("revoke")
	}
	if _, _, err := repo.RaiseSession(ctx, handle, MethodTOTP); !errors.Is(err, ErrNoSession) {
		t.Fatalf("raised a session of a revoked token: %v", err)
	}
}

// Of concurrent raises of one handle exactly one succeeds.
func TestRaiseSessionConcurrentRaisesOneWins(t *testing.T) {
	repo, token, p, _ := openSessionFixture(t, KindUser)
	ctx := context.Background()
	handle, _, err := repo.OpenSession(ctx, token)
	if err != nil {
		t.Fatal("open")
	}
	const n = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := repo.RaiseSession(ctx, handle, MethodTOTP); err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	var rows int
	if err := repo.db.QueryRow(ctx, `SELECT count(*) FROM console_sessions WHERE principal_id=$1`, p.ID).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if won != 1 || rows != 1 {
		t.Fatalf("%d raises won and %d sessions remain, want 1 and 1", won, rows)
	}
}

var recoveryCodeShape = regexp.MustCompile(`^[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}$`)

// Ten distinct codes of 80 bits; each redeems once, a second time is false,
// typing variants (upper case, no dashes, spaces) are the same code, and
// another user's or organization's codes do not redeem.
func TestRecoveryCodesAreSingleUse(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)
	other := seedUser(t, db, org)
	otherOrg := seedOrg(t, db)

	rc, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatal("issue")
	}
	codes := RevealRecoveryCodes(rc)
	if len(codes) != RecoveryCodeCount || rc.Len() != RecoveryCodeCount {
		t.Fatalf("got %d codes", len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if !recoveryCodeShape.MatchString(c) || seen[c] {
			t.Fatalf("code not of the 16-character base32 shape or repeated (%d chars)", len(c))
		}
		seen[c] = true
	}
	if ok, err := repo.UseRecoveryCode(ctx, org, other, codes[0]); ok || err != nil {
		t.Fatalf("another user's code redeemed: %v %v", ok, err)
	}
	if ok, err := repo.UseRecoveryCode(ctx, otherOrg, user, codes[0]); ok || err != nil {
		t.Fatalf("a code redeemed under another organization: %v %v", ok, err)
	}
	if ok, err := repo.UseRecoveryCode(ctx, org, user, codes[0]); !ok || err != nil {
		t.Fatalf("fresh code refused: %v %v", ok, err)
	}
	if ok, err := repo.UseRecoveryCode(ctx, org, user, codes[0]); ok || err != nil {
		t.Fatalf("code redeemed a second time: %v %v", ok, err)
	}
	variant := strings.ToUpper(strings.ReplaceAll(codes[1], "-", " "))
	if ok, err := repo.UseRecoveryCode(ctx, org, user, variant); !ok || err != nil {
		t.Fatalf("typed variant of a fresh code refused: %v %v", ok, err)
	}
	if ok, _ := repo.UseRecoveryCode(ctx, org, user, codes[1]); ok {
		t.Fatal("code redeemed again in its canonical form after its variant")
	}
	for _, bad := range []string{"", "x", codes[2] + "a"} {
		if ok, err := repo.UseRecoveryCode(ctx, org, user, bad); ok || err != nil {
			t.Fatalf("malformed code: %v %v", ok, err)
		}
	}
	for _, bad := range []string{strings.Repeat("a", 16) + "!", strings.Repeat("1", 16)} {
		if ok, err := repo.UseRecoveryCode(ctx, org, other, bad); ok || err != nil {
			t.Fatalf("malformed code for other user: %v %v", ok, err)
		}
	}
	var used int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE org_id=$1 AND user_id=$2 AND used_at IS NOT NULL`, org, user).Scan(&used); err != nil || used != 2 {
		t.Fatalf("%d codes marked used, want 2 (%v)", used, err)
	}
	if n := journalCount(t, repo, org, "identity.recovery_code_used", "ok", "%"); n != 2 {
		t.Fatalf("%d successful redemptions journaled, want 2", n)
	}
	if n := journalCount(t, repo, org, "identity.recovery_code_used", "failed", "%"); n < 3 {
		t.Fatalf("%d failed redemptions journaled", n)
	}
}

func TestUseRecoveryCodeLockoutSkipsAuditChainLock(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	repo.recoveryLock.now = func() time.Time { return now }
	ctx := context.Background()

	org := seedOrg(t, db)
	user := seedUser(t, db, org)
	issued, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatalf("IssueRecoveryCodes: %v", err)
	}
	validCode := RevealRecoveryCodes(issued)[0]

	for i := 0; i < 4; i++ {
		if ok, err := repo.UseRecoveryCode(ctx, org, user, "aaaa-bbbb-cccc-dddd"); ok || err != nil {
			t.Fatalf("attempt %d: got (%v, %v), want (false, nil)", i+1, ok, err)
		}
	}
	if ok, err := repo.UseRecoveryCode(ctx, org, user, "aaaa-bbbb-cccc-dddd"); ok || !errors.Is(err, ErrRecoveryLocked) {
		t.Fatalf("attempt 5: got (%v, %v), want (false, ErrRecoveryLocked)", ok, err)
	}
	beforeCount := journalCount(t, repo, org, "identity.recovery_code_used", "failed", "%")

	// Hold audit_chain_heads row lock in another transaction to verify locked calls fail before touching DB.
	lockTx, err := db.Begin(ctx)
	if err != nil {
		t.Fatalf("begin lock tx: %v", err)
	}
	defer func() { _ = lockTx.Rollback(ctx) }()
	var dummy string
	if err := lockTx.QueryRow(ctx, `SELECT org_id FROM audit_chain_heads WHERE org_id=$1 FOR UPDATE`, org.String()).Scan(&dummy); err != nil {
		t.Fatalf("lock audit_chain_heads: %v", err)
	}

	shortCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if ok, err := repo.UseRecoveryCode(shortCtx, org, user, validCode); ok || !errors.Is(err, ErrRecoveryLocked) {
		t.Fatalf("locked valid attempt while head row locked: got (%v, %v), want (false, ErrRecoveryLocked)", ok, err)
	}
	_ = lockTx.Rollback(ctx)

	afterCount := journalCount(t, repo, org, "identity.recovery_code_used", "failed", "%")
	if afterCount != beforeCount {
		t.Fatalf("locked recovery attempt wrote audit rows: before=%d after=%d", beforeCount, afterCount)
	}

	now = now.Add(16 * time.Minute)
	if ok, err := repo.UseRecoveryCode(ctx, org, user, validCode); !ok || err != nil {
		t.Fatalf("valid code after lockout expiry: got (%v, %v), want (true, nil)", ok, err)
	}
}

// A new set replaces the old one: old codes, used or not, stop redeeming.
func TestIssueRecoveryCodesReplacesPreviousSet(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)
	first, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatal("issue")
	}
	old := RevealRecoveryCodes(first)
	second, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatal("reissue")
	}
	for _, c := range old {
		if ok, _ := repo.UseRecoveryCode(ctx, org, user, c); ok {
			t.Fatal("a code of the replaced set still redeems")
		}
	}
	// Exercising all 10 superseded codes trips the per-repo lockout, so verify
	// the replacement set from a fresh repository instance.
	if ok, _ := NewRepo(db).UseRecoveryCode(ctx, org, user, RevealRecoveryCodes(second)[0]); !ok {
		t.Fatal("a code of the new set is refused")
	}
	if n := journalCount(t, repo, org, "identity.recovery_codes_issued", "ok", "count=10"); n != 2 {
		t.Fatalf("%d issuances journaled, want 2", n)
	}
	if _, err := repo.IssueRecoveryCodes(ctx, org, uuid.New()); !errors.Is(err, ErrPrincipalNotFound) {
		t.Fatalf("codes issued for an unknown user: %v", err)
	}
}

// Concurrent issuances for one user leave exactly one set: ten rows, all
// from one of the returned sets, so no superseded code stays redeemable.
func TestIssueRecoveryCodesConcurrentIssuesLeaveOneSet(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)
	const n = 8
	sets := make([][]string, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			rc, err := repo.IssueRecoveryCodes(ctx, org, user)
			sets[i], errs[i] = RevealRecoveryCodes(rc), err
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("issuance %d: %v", i, err)
		}
	}
	var rows int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE org_id=$1 AND user_id=$2`, org, user).Scan(&rows); err != nil {
		t.Fatalf("count codes: %v", err)
	}
	if rows != RecoveryCodeCount {
		t.Fatalf("%d recovery codes stored after %d concurrent issuances, want %d", rows, n, RecoveryCodeCount)
	}
	// Probing up to 7 superseded sets can trip the per-repo lockout before the
	// surviving set is checked, so probe each set from a fresh repository.
	live := 0
	for _, set := range sets {
		if ok, _ := NewRepo(db).UseRecoveryCode(ctx, org, user, set[0]); ok {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("%d of %d issued sets still redeem, want exactly 1", live, n)
	}
}

// Two issuances that both get past the read of the old set before either
// commits still leave one set. The race is forced, not hoped for: a holder
// transaction keeps the user's row locked FOR UPDATE, which blocks an
// issuance either at its own row lock (serialized) or, without it, at the
// recovery_codes foreign-key check after its DELETE has already run against
// an empty set. Both issuances are seen waiting on a lock in
// pg_stat_activity before the holder lets go, so an unserialized issuance
// leaves both sets — twenty rows — every run.
func TestIssueRecoveryCodesSerializedPerUser(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)

	// A pool of its own, tagged, so the wait below counts only these
	// two issuances and never another test's or package's backends.
	app := "keep-recovery-serial-" + user.String()[:8]
	cfg, err := pgxpool.ParseConfig(db.Config().ConnString())
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = app
	cfg.MinConns, cfg.MaxConns = 0, 4
	issuers, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open issuer pool: %v", err)
	}
	defer issuers.Close()
	repo := NewRepo(issuers)

	holder, err := db.Begin(ctx)
	if err != nil {
		t.Fatalf("begin holder: %v", err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	var one int
	if err := holder.QueryRow(ctx, `SELECT 1 FROM users WHERE id=$1 AND org_id=$2 FOR UPDATE`, user, org).Scan(&one); err != nil {
		t.Fatalf("lock user row: %v", err)
	}

	const n = 2
	sets := make([][]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rc, err := repo.IssueRecoveryCodes(ctx, org, user)
			sets[i], errs[i] = RevealRecoveryCodes(rc), err
		}()
	}

	waiting := 0
	for deadline := time.Now().Add(15 * time.Second); waiting < n; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = holder.Rollback(ctx)
			wg.Wait()
			t.Fatalf("%d of %d issuances blocked on the held user row, want all: the race was not forced", waiting, n)
		}
		if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
		 WHERE application_name=$1 AND wait_event_type='Lock'`, app).Scan(&waiting); err != nil {
			t.Fatalf("read pg_stat_activity: %v", err)
		}
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatalf("release user row: %v", err)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("issuance %d: %v", i, err)
		}
	}
	var rows int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM recovery_codes WHERE org_id=$1 AND user_id=$2`, org, user).Scan(&rows); err != nil {
		t.Fatalf("count codes: %v", err)
	}
	if rows != RecoveryCodeCount {
		t.Fatalf("%d recovery codes stored after %d racing issuances, want %d: issuance is not serialized per user", rows, n, RecoveryCodeCount)
	}
	live := 0
	for _, set := range sets {
		if ok, _ := repo.UseRecoveryCode(ctx, org, user, set[0]); ok {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("%d of %d issued sets still redeem, want exactly 1", live, n)
	}
}

// Concurrent redemptions of one code: exactly one true.
func TestUseRecoveryCodeConcurrentRedemptionsOneWins(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)
	rc, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatal("issue")
	}
	code := RevealRecoveryCodes(rc)[0]
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := repo.UseRecoveryCode(ctx, org, user, code); ok && err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if won != 1 {
		t.Fatalf("%d concurrent redemptions of one code succeeded, want 1", won)
	}
}

// Off by default; the setting follows SetRequire2FA and each change is
// journaled with the host command as actor.
func TestRequire2FADefaultsOffAndIsJournaled(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	if on, err := repo.Require2FA(ctx, org); on || err != nil {
		t.Fatalf("default: %v %v", on, err)
	}
	if err := repo.SetRequire2FA(ctx, org, true, "keep-server-console-2fa"); err != nil {
		t.Fatalf("set on: %v", err)
	}
	if on, err := repo.Require2FA(ctx, org); !on || err != nil {
		t.Fatalf("after on: %v %v", on, err)
	}
	if err := repo.SetRequire2FA(ctx, org, false, "keep-server-console-2fa"); err != nil {
		t.Fatalf("set off: %v", err)
	}
	if on, _ := repo.Require2FA(ctx, org); on {
		t.Fatal("still on after off")
	}
	if n := journalCount(t, repo, org, "org.console_require_2fa.changed", "ok", "console_require_2fa=on previous=off"); n != 1 {
		t.Fatalf("%d journal records of turning it on", n)
	}
	if n := journalCount(t, repo, org, "org.console_require_2fa.changed", "ok", "console_require_2fa=off previous=on"); n != 1 {
		t.Fatalf("%d journal records of turning it off", n)
	}
	var actor, via string
	if err := db.QueryRow(ctx, `SELECT actor_id, actor_via FROM audit_records WHERE org_id=$1 AND action='org.console_require_2fa.changed' LIMIT 1`, org.String()).Scan(&actor, &via); err != nil || actor != "keep-server-console-2fa" || via != "cli" {
		t.Fatalf("actor %q via %q (%v)", actor, via, err)
	}
	unknown := uuid.New()
	if _, err := repo.Require2FA(ctx, unknown); !errors.Is(err, ErrOrgNotFound) {
		t.Fatalf("unknown org read: %v", err)
	}
	if err := repo.SetRequire2FA(ctx, unknown, true, "keep-server-console-2fa"); !errors.Is(err, ErrOrgNotFound) {
		t.Fatalf("unknown org set: %v", err)
	}
	for _, bad := range []string{"", "has space", strings.Repeat("a", 129), "a\nb"} {
		if err := repo.SetRequire2FA(ctx, org, true, bad); !errors.Is(err, ErrInvalidActor) {
			t.Fatalf("actor %q: %v", bad, err)
		}
	}
	if on, _ := repo.Require2FA(ctx, org); on {
		t.Fatal("a refused change was applied")
	}
}

// Closed by default; open for its ttl; expired is closed; close ends it.
func TestEnrollWindow(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)
	if open, err := repo.EnrollWindowOpen(ctx, org, user); open || err != nil {
		t.Fatalf("default: %v %v", open, err)
	}
	if err := repo.OpenEnrollWindow(ctx, org, user, time.Hour); err != nil {
		t.Fatalf("open: %v", err)
	}
	if open, err := repo.EnrollWindowOpen(ctx, org, user); !open || err != nil {
		t.Fatalf("after open: %v %v", open, err)
	}
	other := seedUser(t, db, org)
	if open, _ := repo.EnrollWindowOpen(ctx, org, other); open {
		t.Fatal("window opened for one user is open for another")
	}
	if _, err := db.Exec(ctx, `UPDATE console_enroll_windows SET opened_at=now()-interval '2 hours', expires_at=now()-interval '1 second' WHERE user_id=$1`, user); err != nil {
		t.Fatalf("age window: %v", err)
	}
	if open, _ := repo.EnrollWindowOpen(ctx, org, user); open {
		t.Fatal("expired window still open")
	}
	if err := repo.OpenEnrollWindow(ctx, org, user, time.Hour); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if open, _ := repo.EnrollWindowOpen(ctx, org, user); !open {
		t.Fatal("reopened window closed")
	}
	if err := repo.CloseEnrollWindow(ctx, org, user); err != nil {
		t.Fatalf("close: %v", err)
	}
	if open, _ := repo.EnrollWindowOpen(ctx, org, user); open {
		t.Fatal("closed window still open")
	}
	for _, ttl := range []time.Duration{0, -time.Minute, MaxEnrollWindow + time.Second} {
		if err := repo.OpenEnrollWindow(ctx, org, user, ttl); !errors.Is(err, ErrInvalidWindow) {
			t.Fatalf("ttl %v: %v", ttl, err)
		}
	}
	if err := repo.OpenEnrollWindow(ctx, org, uuid.New(), time.Hour); !errors.Is(err, ErrPrincipalNotFound) {
		t.Fatalf("window for an unknown user: %v", err)
	}
}
