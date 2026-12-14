package security

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
)

// The console's HTTP contract is exercised against the real vault.
// Removing the decision's AAL guard must fail subtest a on HTTP/status.
func TestConsole2FA_TokenFileSelfApproval(t *testing.T) {
	t.Run("a_token_only_cannot_decide", func(t *testing.T) {
		f := newConsole2FAFixture(t)
		seed := f.enrolledFactor(t)
		card := f.pendingApproval(t)
		low := f.login(t, "/console/login/2fa")
		// First assertion must witness the mutation's 303/approved, with a
		// valid CSRF and binding, before checking any page or redirect.
		f.decide(t, low, card, 403, "requested")
		for _, path := range []string{"/console/approvals", card.path()} {
			r := f.get(t, path, low)
			wantConsoleHTTP(t, r, 303, "/console/login/2fa")
			if strings.Contains(r.Body.String(), `name="decision"`) {
				t.Fatal("AAL1 response exposes decision controls")
			}
		}
		// Positive control: same sponsor, same request, real second factor.
		high := f.raise(t, low, url.Values{"code": {consoleTOTP(t, seed, time.Now())}})
		f.decide(t, high, card, 303, "approved")
		t.Log("same user/request: AAL1 HTTP=403 status=requested; AAL2 HTTP=303 status=approved")
	})
	t.Run("b_required_factor_closed_enrollment", func(t *testing.T) {
		f := newConsole2FAFixture(t)
		if err := f.w.repo.SetRequire2FA(f.ctx, f.w.org, true, "console-test"); err != nil {
			t.Fatal("set require 2fa")
		}
		card := f.pendingApproval(t)
		low := f.login(t, "/console/login/2fa")
		before := f.enrollmentState(t)
		for _, path := range []string{"/console/approvals", card.path()} {
			wantConsoleHTTP(t, f.get(t, path, low), 303, "/console/login/2fa")
		}
		f.decide(t, low, card, 403, "requested")
		f.statusWithoutEnrollment(t, low)
		for _, path := range []string{"/console/2fa/begin", "/console/2fa/confirm", "/console/2fa/recovery-codes"} {
			wantConsoleHTTP(t, f.post(t, path, low, url.Values{"code": {"000000"}}), 403, "")
		}
		if f.enrollmentState(t) != before {
			t.Fatal("refused enrollment changed the factor or recovery codes")
		}
		if on, err := f.vault.Enrolled(f.ctx, f.w.org, f.w.user); err != nil || on {
			t.Fatal("closed enrollment changed the factor")
		}
		// Positive control: the host-authorized window opens the same route.
		if err := f.w.repo.OpenEnrollWindow(f.ctx, f.w.org, f.w.user, time.Hour); err != nil {
			t.Fatal("open enrollment window")
		}
		wantConsoleHTTP(t, f.get(t, "/console/2fa", low), 200, "")
		f.begin(t, low)
	})
	t.Run("c_aal1_cannot_replace_enrolled_factor", func(t *testing.T) {
		f := newConsole2FAFixture(t)
		seed := f.enrolledFactor(t)
		codes, err := f.w.repo.IssueRecoveryCodes(f.ctx, f.w.org, f.w.user)
		if err != nil || codes.Len() != 10 {
			t.Fatal("issue recovery code fixture")
		}
		low := f.login(t, "/console/login/2fa")
		before := f.enrollmentState(t)
		f.statusWithoutEnrollment(t, low)
		for _, path := range []string{"/console/2fa/begin", "/console/2fa/confirm", "/console/2fa/recovery-codes"} {
			wantConsoleHTTP(t, f.post(t, path, low, url.Values{"code": {consoleTOTP(t, seed, time.Now())}}), 403, "")
		}
		if f.enrollmentState(t) != before {
			t.Fatal("refused enrollment changed the factor or recovery codes")
		}
		// Original factor still works; AAL2 may reenroll.
		high := f.raise(t, low, url.Values{"code": {consoleTOTP(t, seed, time.Now())}})
		f.begin(t, high)
	})
	t.Run("d_totp_step_cannot_be_replayed", func(t *testing.T) {
		f := newConsole2FAFixture(t)
		seed := f.enrolledFactor(t)
		code := consoleTOTP(t, seed, time.Now())
		first := f.login(t, "/console/login/2fa")
		f.raise(t, first, url.Values{"code": {code}})
		second := f.login(t, "/console/login/2fa")
		wantConsoleHTTP(t, f.post(t, "/console/login/2fa", second, url.Values{"code": {code}}), 403, "")
		f.assertAAL(t, second, identity.AAL1)
		wantConsoleHTTP(t, f.get(t, "/console/approvals", second), 303, "/console/login/2fa")
	})
	t.Run("e_recovery_code_is_single_use", func(t *testing.T) {
		f := newConsole2FAFixture(t)
		f.enrolledFactor(t)
		rc, err := f.w.repo.IssueRecoveryCodes(f.ctx, f.w.org, f.w.user)
		if err != nil || rc.Len() != 10 {
			t.Fatal("issue recovery code fixture")
		}
		code := identity.RevealRecoveryCodes(rc)[0]
		f.sensitive = append(f.sensitive, code)
		first := f.login(t, "/console/login/2fa")
		f.raise(t, first, url.Values{"recovery": {code}})
		second := f.login(t, "/console/login/2fa")
		wantConsoleHTTP(t, f.post(t, "/console/login/2fa", second, url.Values{"recovery": {code}}), 403, "")
		f.assertAAL(t, second, identity.AAL1)
		f.decide(t, second, f.pendingApproval(t), 403, "requested")
	})
	t.Run("f_raise_replaces_handle", func(t *testing.T) {
		f := newConsole2FAFixture(t)
		seed := f.enrolledFactor(t)
		card := f.pendingApproval(t)
		low := f.login(t, "/console/login/2fa")
		oldSession := f.session(t, low)
		high := f.raise(t, low, url.Values{"code": {consoleTOTP(t, seed, time.Now())}})
		if low.Value == high.Value {
			t.Fatal("raise retained the old session handle")
		}
		if _, err := f.w.repo.LookupSession(f.ctx, low.Value); err == nil {
			t.Fatal("old handle still names a session")
		}
		for _, path := range []string{"/console/approvals", "/console/login/2fa", "/console/2fa"} {
			wantConsoleHTTP(t, f.get(t, path, low), 303, "/console/login")
		}
		// The card's link without a live session goes to the sign-in page of
		// its organization, and shows nothing of the card.
		stale := f.get(t, card.path(), low)
		wantConsoleHTTP(t, stale, 303, "/console/login?org="+f.w.org.String())
		if strings.Contains(stale.Body.String(), `name="decision"`) {
			t.Fatal("stale handle response exposes decision controls")
		}
		// A stale handle and its original valid CSRF cannot borrow AAL2.
		form := url.Values{"csrf": {oldSession.CSRF}, "binding": {card.binding}, "decision": {"approve"}}
		wantConsoleHTTP(t, f.request(t, "POST", card.path()+"/decision", form.Encode(), "", low), 303, "/console/login")
		f.approvalStatus(t, card, "requested")
		f.decide(t, high, card, 303, "approved")
	})
	t.Run("g_enrollment_seed_stays_out_of_host_and_plain_db", func(t *testing.T) {
		f := newConsole2FAFixture(t)
		low := f.login(t, "/console/approvals")
		seed := f.begin(t, low)
		det := newConsoleSeedDetector(t, seed)
		f.assertNoSeed(t, det)
		code := consoleTOTP(t, seed, time.Now())
		f.sensitive = append(f.sensitive, code)
		confirmed := f.post(t, "/console/2fa/confirm", low, url.Values{"code": {code}})
		wantConsoleHTTP(t, confirmed, 200, "")
		wantNoStore(t, confirmed)
		if on, err := f.vault.Enrolled(f.ctx, f.w.org, f.w.user); err != nil || !on {
			t.Fatal("HTTP enrollment did not persist a confirmed factor")
		}
		unique := make(map[string]bool)
		for _, code := range consoleRecoveryPattern.FindAllString(confirmed.Body.String(), -1) {
			unique[code] = true
		}
		if len(unique) != 10 {
			t.Fatal("enrollment did not display ten distinct recovery codes")
		}
		for code := range unique {
			f.sensitive = append(f.sensitive, code)
		}
		fresh := f.login(t, "/console/login/2fa")
		wantConsoleHTTP(t, f.get(t, "/console/login/2fa", fresh), 200, "")
		f.assertNoSeed(t, det)
		f.seedDatabaseControl(t, det, seed)
	})
}
