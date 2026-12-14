package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/identity"
)

var (
	bounceRefresh = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]*)">`)
	bounceLink    = regexp.MustCompile(`<a [^>]*href="([^"]*)"[^>]*>Continue</a>`)
)

// bounceTarget reads the callback's same-site hop: a 200 page under the
// console's headers whose refresh and visible link name one same-origin
// path, and no redirect. An identity provider on another site opens the
// callback, so a 303 from it would carry that cross-site chain on and the
// browser would hold back the SameSite=Strict session cookie; a navigation
// started by a Keep page is same-site.
func bounceTarget(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Fatalf("callback: status %d with location %t, want 200 and no redirect", rec.Code, rec.Header().Get("Location") != "")
	}
	h := rec.Header()
	for name, want := range map[string]string{"Content-Security-Policy": consoleCSP, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
		"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Content-Type": "text/html; charset=utf-8"} {
		if h.Get(name) != want {
			t.Fatalf("callback page header %s = %q, want %q", name, h.Get(name), want)
		}
	}
	body := rec.Body.String()
	refresh, link := bounceRefresh.FindAllStringSubmatch(body, -1), bounceLink.FindAllStringSubmatch(body, -1)
	if len(refresh) != 1 || len(link) != 1 || refresh[0][1] != link[0][1] {
		t.Fatalf("callback page: %d refresh and %d links, or they differ", len(refresh), len(link))
	}
	target := refresh[0][1]
	if !strings.HasPrefix(target, "/console/") || strings.ContainsAny(target, "?#&\\") || strings.HasPrefix(target, "//") {
		t.Fatalf("callback page target is not a plain console path: %q", target)
	}
	return target
}

// The callback's page carries nothing of the sign-in: not the code, the
// state, the nonce, the binding or the session handle, in its body or any
// header but the session cookie itself, and a parameter added to the
// callback (next, return_to) does not steer it. Both outcomes: the requests
// and the second step.
func TestConsoleOIDCCallbackBounceCarriesOnlyThePath(t *testing.T) {
	f := newOIDCConsoleFixture(t, identity.SubjectSchemeOIDC)
	for _, require := range []bool{false, true} {
		if err := f.ir.SetRequire2FA(f.ctx, f.org.ID, require, "console-2fa"); err != nil {
			t.Fatal("set second factor requirement")
		}
		want := "/console/approvals"
		if require {
			want = "/console/login/2fa"
		}
		ck, callback := f.authorize()
		q := callback.Query()
		code, state := q.Get("code"), q.Get("state")
		q.Set("next", "https://evil.example/next")
		q.Set("return_to", "//evil.example")
		callback.RawQuery = q.Encode()
		rec := f.request(http.MethodGet, callback.RequestURI(), ck, nil)
		session := cookieNamed(rec, consoleCookie)
		if session == nil || session.SameSite != http.SameSiteStrictMode {
			t.Fatalf("require=%v: no Strict session cookie on the callback", require)
		}
		if got := bounceTarget(t, rec); got != want {
			t.Fatalf("require=%v: callback page goes to %q, want %q", require, got, want)
		}
		// The body and every header but the session's own Set-Cookie line.
		out := []string{rec.Body.String()}
		for name, values := range rec.Header() {
			for _, v := range values {
				if name == "Set-Cookie" && strings.HasPrefix(v, consoleCookie+"=") {
					continue
				}
				out = append(out, name+": "+v)
			}
		}
		seen := strings.Join(out, "\n")
		probes := map[string]string{"code": code, "state": state, "binding": ck.Value, "session handle": session.Value, "added parameter": "evil.example"}
		f.idp.mu.Lock()
		for i, m := range f.idp.material {
			probes[fmt.Sprintf("IdP login material %d", i)] = m
		}
		f.idp.mu.Unlock()
		for name, v := range probes {
			if v == "" || strings.Contains(seen, v) {
				t.Fatalf("require=%v: callback response carries the %s (or the probe is empty)", require, name)
			}
		}
	}
}
