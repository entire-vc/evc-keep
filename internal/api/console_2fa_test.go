package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
)

// Behaviour of the second factor per the HTTP contract: statuses, Location
// headers and stored state, not page text. C below is "the user has a
// confirmed TOTP or the organization requires a second factor".

func (f *twoFAFixture) expect(rec interface {
	Result() *http.Response
}, status int, location string) {
	f.t.Helper()
	res := rec.Result()
	if res.StatusCode != status || res.Header.Get("Location") != location {
		f.t.Fatalf("status %d location %q, want %d %q", res.StatusCode, res.Header.Get("Location"), status, location)
	}
}

func (f *twoFAFixture) decideAs(s *consoleSession) int {
	f.t.Helper()
	return f.decide(s, f.goodForm(s, "approve"), nil).Code
}

func (f *twoFAFixture) journalHas(action string) int {
	f.t.Helper()
	var n int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_records WHERE org_id=$1 AND action=$2`, f.org.ID.String(), action).Scan(&n); err != nil {
		f.t.Fatalf("read journal: %v", err)
	}
	return n
}

// Contract 1 and the "without C" half of 2: login lands on the second step
// only under C; without it the console works as before, with a warning.
func TestConsoleLoginGoesToSecondStepOnlyUnderCondition(t *testing.T) {
	f := newTwoFAFixture(t)
	s, loc := f.signIn(f.adminTok)
	if loc != "/console/approvals" {
		t.Fatalf("no TOTP, setting off: login went to %q", loc)
	}
	card := f.req(http.MethodGet, "/console/approvals/"+f.approval.ID.String(), s, nil, nil)
	if card.Code != http.StatusOK || !strings.Contains(card.Body.String(), `<p class="warn">Two-factor`) {
		t.Fatalf("without C the card must open (got %d) and warn that 2FA is not set up", card.Code)
	}
	if code := f.decideAs(s); code != http.StatusSeeOther || len(f.svc.decided) != 1 {
		t.Fatalf("without C an AAL1 decision must pass as before: %d", code)
	}

	f.totp.enroll(f.admin.ID)
	if _, loc = f.signIn(f.adminTok); loc != "/console/login/2fa" {
		t.Fatalf("confirmed TOTP: login went to %q", loc)
	}
	delete(f.totp.active, f.admin.ID)
	f.setRequire(true)
	if _, loc = f.signIn(f.adminTok); loc != "/console/login/2fa" {
		t.Fatalf("setting on: login went to %q", loc)
	}
}

// Contract 2: an AAL1 session under C reaches no approval and decides
// nothing; the same session raised to AAL2 does.
func TestConsoleAAL1WithConfirmedTOTPCannotDecide(t *testing.T) {
	f := newTwoFAFixture(t)
	f.totp.enroll(f.admin.ID)
	s, _ := f.signIn(f.adminTok)
	f.expect(f.req(http.MethodGet, "/console/approvals", s, nil, nil), http.StatusSeeOther, "/console/login/2fa")
	f.expect(f.req(http.MethodGet, "/console/approvals/"+f.approval.ID.String(), s, nil, nil), http.StatusSeeOther, "/console/login/2fa")
	if code := f.decideAs(s); code != http.StatusForbidden || len(f.svc.decided) != 0 {
		t.Fatalf("AAL1 decision under C: status %d, decisions reaching the service %d", code, len(f.svc.decided))
	}
	if got := f.svc.items[f.approval.ID].Status; got != "requested" {
		t.Fatalf("the request is %q after a refused decision", got)
	}
	// Reachable at AAL1: the second step, the factor page and sign-out.
	f.expect(f.req(http.MethodGet, "/console/login/2fa", s, nil, nil), http.StatusOK, "")
	f.expect(f.req(http.MethodGet, "/console/2fa", s, nil, nil), http.StatusOK, "")

	// Positive control: the same person after the second step decides.
	f.totp.nextCode("654321")
	s2 := f.raise(s, url.Values{"code": {"654321"}})
	if s2.csrf == "" {
		t.Fatal("no CSRF token on the factor page of the raised session")
	}
	if code := f.decideAs(s2); code != http.StatusSeeOther || len(f.svc.decided) != 1 {
		t.Fatalf("AAL2 decision: status %d", code)
	}
}

func TestConsoleRequireOnWithoutTOTPCannotDecide(t *testing.T) {
	f := newTwoFAFixture(t)
	f.setRequire(true)
	s, _ := f.signIn(f.adminTok)
	if code := f.decideAs(s); code != http.StatusForbidden || len(f.svc.decided) != 0 {
		t.Fatalf("setting on, AAL1 decision: status %d, decisions %d", code, len(f.svc.decided))
	}
	f.expect(f.req(http.MethodGet, "/console/approvals", s, nil, nil), http.StatusSeeOther, "/console/login/2fa")
	f.expect(f.post("/console/logout", s, nil), http.StatusSeeOther, "/console/login")
}

// Contract 3 and 4: the second step itself.
func TestConsoleSecondStep(t *testing.T) {
	f := newTwoFAFixture(t)
	f.expect(f.req(http.MethodGet, "/console/login/2fa", nil, nil, nil), http.StatusSeeOther, "/console/login")
	f.totp.enroll(f.admin.ID)
	s, _ := f.signIn(f.adminTok)
	handle := s.cookie.Value

	// Same-origin and CSRF come first.
	f.expect(f.req(http.MethodPost, "/console/login/2fa", s, url.Values{"code": {f.totp.code}, "csrf": {s.csrf}}, map[string]string{"Origin": "https://evil.example"}), http.StatusForbidden, "")
	f.expect(f.post("/console/login/2fa", s, url.Values{"code": {f.totp.code}, "csrf": {"wrong"}}), http.StatusForbidden, "")
	// Exactly one of code or recovery.
	f.expect(f.post("/console/login/2fa", s, url.Values{}), http.StatusBadRequest, "")
	f.expect(f.post("/console/login/2fa", s, url.Values{"code": {f.totp.code}, "recovery": {"aaaa-bbbb-cccc-dddd"}}), http.StatusBadRequest, "")
	// A wrong code and a wrong recovery code: 403, still AAL1, same handle.
	for _, form := range []url.Values{{"code": {"000000"}}, {"recovery": {"aaaa-bbbb-cccc-dddd"}}} {
		rec := f.post("/console/login/2fa", s, form)
		f.expect(rec, http.StatusForbidden, "")
		if f.cookieOf(rec) != nil {
			t.Fatal("a refused second step set a cookie")
		}
	}
	f.expect(f.req(http.MethodGet, "/console/approvals", s, nil, nil), http.StatusSeeOther, "/console/login/2fa")

	// Success: a new handle, the old one is closed.
	s2 := f.raise(s, url.Values{"code": {f.totp.code}})
	if s2.cookie.Value == handle {
		t.Fatal("raising kept the old handle")
	}
	f.expect(f.req(http.MethodGet, "/console/2fa", s, nil, nil), http.StatusSeeOther, "/console/login")
	f.expect(f.req(http.MethodGet, "/console/approvals", s, nil, nil), http.StatusSeeOther, "/console/login")
	f.expect(f.req(http.MethodGet, "/console/approvals", s2, nil, nil), http.StatusOK, "")
	// At AAL2 the second step sends the person on.
	f.expect(f.req(http.MethodGet, "/console/login/2fa", s2, nil, nil), http.StatusSeeOther, "/console/approvals")

	// A replayed code: refused, the new AAL1 session keeps its handle.
	s3, _ := f.signIn(f.adminTok)
	rec := f.post("/console/login/2fa", s3, url.Values{"code": {f.totp.code}})
	f.expect(rec, http.StatusForbidden, "")
	if f.cookieOf(rec) != nil {
		t.Fatal("a replayed code set a cookie")
	}
	if got, err := f.ir.LookupSession(f.ctx, s3.cookie.Value); err != nil || got.AAL != identity.AAL1 {
		t.Fatalf("after a replayed code the session is %+v, %v; want the same handle at AAL1", got.AAL, err)
	}
	// A locked factor refuses even the right code.
	f.totp.nextCode("111111")
	f.totp.locked[f.admin.ID] = true
	f.expect(f.post("/console/login/2fa", s3, url.Values{"code": {"111111"}}), http.StatusForbidden, "")
	f.expect(f.req(http.MethodGet, "/console/approvals", s3, nil, nil), http.StatusSeeOther, "/console/login/2fa")
}

func TestConsoleRecoveryCodeIsSingleUse(t *testing.T) {
	f := newTwoFAFixture(t)
	s, _ := f.signIn(f.adminTok)
	codes := f.enroll(s)
	if len(codes) != 10 {
		t.Fatalf("enrollment showed %d codes", len(codes))
	}
	s, _ = f.signIn(f.adminTok)
	f.raise(s, url.Values{"recovery": {codes[3]}})
	if f.journalHas("identity.recovery_code_used") != 1 {
		t.Fatal("the recovery code use was not journaled")
	}
	s, _ = f.signIn(f.adminTok)
	f.expect(f.post("/console/login/2fa", s, url.Values{"recovery": {codes[3]}}), http.StatusForbidden, "")
}

// Contract 5 and R5: who may enrol from where.
func TestConsoleEnrollmentGates(t *testing.T) {
	t.Run("AAL1 with a confirmed TOTP cannot re-enrol", func(t *testing.T) {
		f := newTwoFAFixture(t)
		f.totp.enroll(f.admin.ID)
		s, _ := f.signIn(f.adminTok)
		f.expect(f.req(http.MethodGet, "/console/2fa", s, nil, nil), http.StatusOK, "")
		f.expect(f.post("/console/2fa/begin", s, nil), http.StatusForbidden, "")
		f.expect(f.post("/console/2fa/confirm", s, url.Values{"code": {f.totp.code}}), http.StatusForbidden, "")
		f.expect(f.post("/console/2fa/recovery-codes", s, nil), http.StatusForbidden, "")
		if f.totp.begun != 0 {
			t.Fatal("an AAL1 session started a re-enrollment")
		}
		// Positive control: at AAL2 the same person may.
		s2 := f.raise(s, url.Values{"code": {f.totp.code}})
		f.expect(f.post("/console/2fa/begin", s2, nil), http.StatusOK, "")
		if rec := f.post("/console/2fa/recovery-codes", s2, nil); rec.Code != http.StatusOK || len(recoveryCodesOn(rec.Body.String())) != 10 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("AAL2 new recovery codes: status %d", rec.Code)
		}
	})
	t.Run("setting on, no TOTP, window closed", func(t *testing.T) {
		f := newTwoFAFixture(t)
		f.setRequire(true)
		s, _ := f.signIn(f.adminTok)
		f.expect(f.post("/console/2fa/begin", s, nil), http.StatusForbidden, "")
		if f.totp.begun != 0 {
			t.Fatal("enrollment began with the window closed")
		}
		if err := f.ir.OpenEnrollWindow(f.ctx, f.org.ID, f.admin.ID, time.Hour); err != nil {
			t.Fatal(err)
		}
		codes := f.enroll(s)
		if len(codes) != 10 {
			t.Fatalf("enrollment in the window showed %d codes", len(codes))
		}
		if open, err := f.ir.EnrollWindowOpen(f.ctx, f.org.ID, f.admin.ID); err != nil || open {
			t.Fatalf("the window stayed open after enrollment: %v %v", open, err)
		}
		if f.journalHas("identity.totp_enrolled") != 1 {
			t.Fatal("enrollment was not journaled")
		}
	})
	t.Run("setting off, no TOTP: AAL1 may enrol; wrong code is 403", func(t *testing.T) {
		f := newTwoFAFixture(t)
		s, _ := f.signIn(f.adminTok)
		f.expect(f.post("/console/2fa/recovery-codes", s, nil), http.StatusForbidden, "")
		f.expect(f.post("/console/2fa/begin", s, url.Values{"csrf": {"wrong"}}), http.StatusForbidden, "")
		f.expect(f.req(http.MethodPost, "/console/2fa/begin", s, url.Values{"csrf": {s.csrf}}, map[string]string{"Origin": "https://evil.example"}), http.StatusForbidden, "")
		if f.totp.begun != 0 {
			t.Fatal("a cross-site or CSRF-less post began enrollment")
		}
		f.expect(f.post("/console/2fa/begin", s, nil), http.StatusOK, "")
		f.expect(f.post("/console/2fa/confirm", s, url.Values{"code": {"000000"}}), http.StatusForbidden, "")
		if rec := f.post("/console/2fa/confirm", s, url.Values{"code": {f.totp.code}}); rec.Code != http.StatusOK {
			t.Fatalf("confirm: %d", rec.Code)
		}
		// Enrolled now, still AAL1: the next begin is refused.
		f.expect(f.post("/console/2fa/begin", s, nil), http.StatusForbidden, "")
	})
}
