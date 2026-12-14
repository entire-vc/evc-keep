package api

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

// The seed leaves the zone once, inside the otpauth URI of the one
// enrollment page; recovery codes appear once, on the page that issues them;
// a code typed into a form appears nowhere. This test walks the whole second
// factor flow and searches every other response (body and headers), the
// server log and the journal.
func TestConsole2FANeverLeaksSeedRecoveryCodesOrTypedCodes(t *testing.T) {
	f := newTwoFAFixture(t)
	can := canary.New()
	if !can.In("x"+can.Value(1)) || !can.In(hex.EncodeToString([]byte(can.Value(1)))) {
		t.Fatal("canary detector is blind; the test proves nothing")
	}
	f.totp.uri = "otpauth://totp/Keep:boss?secret=" + can.Value(1) + "&issuer=Keep"

	var elsewhere []string
	s, _ := f.signIn(f.adminTok)
	elsewhere = append(elsewhere, everything(f.req(http.MethodGet, "/console/2fa", s, nil, nil)))

	begin := f.post("/console/2fa/begin", s, nil)
	if begin.Code != http.StatusOK || !can.In(everything(begin)) {
		t.Fatalf("positive control: the enrollment page (status %d) does not carry the otpauth URI; the test proves nothing", begin.Code)
	}
	if got := begin.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("enrollment page Cache-Control = %q, want no-store", got)
	}
	confirm := f.post("/console/2fa/confirm", s, url.Values{"code": {f.totp.code}})
	codes := recoveryCodesOn(confirm.Body.String())
	if confirm.Code != http.StatusOK || len(codes) != 10 {
		t.Fatalf("positive control: confirmation (status %d) showed %d recovery codes, want 10", confirm.Code, len(codes))
	}
	if got := confirm.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("recovery codes page Cache-Control = %q, want no-store", got)
	}
	if can.In(everything(confirm)) {
		t.Fatal("the recovery codes page repeats the otpauth URI")
	}
	elsewhere = append(elsewhere, everything(f.req(http.MethodGet, "/console/2fa", s, nil, nil)))
	elsewhere = append(elsewhere, everything(f.post("/console/logout", s, nil)))

	// Sign in again: typed codes that fail must not echo, and a recovery
	// code that passes must not either.
	s, _ = f.signIn(f.adminTok)
	elsewhere = append(elsewhere, everything(f.req(http.MethodGet, "/console/login/2fa", s, nil, nil)))
	for _, form := range []url.Values{{"code": {can.Value(2)}}, {"recovery": {can.Value(3)}}, {"code": {"000000"}}} {
		rec := f.post("/console/login/2fa", s, form)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("a wrong second factor gave %d, want 403", rec.Code)
		}
		elsewhere = append(elsewhere, everything(rec))
	}
	raised := f.post("/console/login/2fa", s, url.Values{"recovery": {strings.ToUpper(codes[0])}})
	if raised.Code != http.StatusSeeOther {
		t.Fatalf("a valid recovery code gave %d, want 303", raised.Code)
	}
	elsewhere = append(elsewhere, everything(raised))
	s2 := f.cookieOf(raised)
	f.refreshCSRF(s2)
	for _, p := range []string{"/console/approvals", "/console/approvals/" + f.approval.ID.String(), "/console/2fa", "/console/login/2fa"} {
		elsewhere = append(elsewhere, everything(f.req(http.MethodGet, p, s2, nil, nil)))
	}
	// A new set from AAL2: the old codes must not be on it, and the new set
	// is checked against the other surfaces below.
	again := f.post("/console/2fa/recovery-codes", s2, nil)
	fresh := recoveryCodesOn(again.Body.String())
	if again.Code != http.StatusOK || len(fresh) != 10 {
		t.Fatalf("new recovery codes: status %d, %d codes", again.Code, len(fresh))
	}
	for _, c := range codes {
		if containsCode(again.Body.String(), c) {
			t.Fatal("the new set repeats an old recovery code")
		}
	}
	if can.In(everything(again)) {
		t.Fatal("the new recovery codes page carries the otpauth URI")
	}
	// A refused begin and a refused confirm are error pages: no URI on them.
	elsewhere = append(elsewhere, everything(f.post("/console/2fa/confirm", s2, url.Values{"code": {can.Value(4)}})))

	logs := f.logbuf.String()
	journal := f.journalDump()
	if logs == "" || !strings.Contains(journal, "identity.recovery_codes_issued") {
		t.Fatal("the log or the journal was not captured; the test proves nothing")
	}
	surfaces := map[string]string{"responses": strings.Join(elsewhere, "\n"), "server log": logs, "journal": journal}
	if !containsCode(surfaces["responses"]+"\n"+strings.ReplaceAll(codes[1], "-", ""), codes[1]) {
		t.Fatal("recovery code detector is blind")
	}
	for name, text := range surfaces {
		if can.In(text) {
			t.Errorf("%s carries the seed or a typed code", name)
		}
		for _, c := range append(append([]string(nil), codes...), fresh...) {
			if containsCode(text, c) {
				t.Errorf("%s carries a recovery code", name)
				break
			}
		}
	}
}
