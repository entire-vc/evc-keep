package api

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// The console policy, byte for byte. A browser follows a form submission's
// redirect only to origins form-action allows, and the IdP is never one of
// them: the sign-in must start from a link, not a form (TestConsoleLoginBrowser
// proves it in Chromium). img-src 'self' allows same-origin favicons and CSS
// masks without opening data: or foreign origins. Widening the policy is not
// the fix.
const wantConsoleCSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func TestConsoleCSPUnchanged(t *testing.T) {
	rec := httptest.NewRecorder()
	consoleHeaders(rec)
	if got := rec.Header().Get("Content-Security-Policy"); got != wantConsoleCSP {
		t.Fatalf("console CSP changed: %q", got)
	}
}

var formAction = regexp.MustCompile(`<form\b[^>]*\baction="([^"]*)"`)

// TestConsoleNoFormStartsOIDC: no console template has a form whose action is
// the OIDC start, whose 303 goes to the IdP's origin.
func TestConsoleNoFormStartsOIDC(t *testing.T) {
	forms := 0
	for _, tpl := range consoleTemplates.Templates() {
		if tpl.Tree == nil {
			continue
		}
		for _, m := range formAction.FindAllStringSubmatch(tpl.Tree.Root.String(), -1) {
			forms++
			if strings.HasPrefix(m[1], "/console/login/oidc") {
				t.Errorf("template %q: a form posts to the OIDC start (%s)", tpl.Name(), m[1])
			}
		}
	}
	if forms == 0 {
		t.Fatal("no forms found: the scan proves nothing")
	}
}

// TestConsoleLoginPageSignInElements: the org page starts the sign-in with a
// link to the OIDC start of that org; the generic page asks for the
// organization and submits it to the login page itself (same origin), which
// then draws the org page.
func TestConsoleLoginPageSignInElements(t *testing.T) {
	org := uuid.NewString()
	render := func(data map[string]any) string {
		rec := httptest.NewRecorder()
		if err := consoleTemplates.ExecuteTemplate(rec, "login", data); err != nil {
			t.Fatal("render login")
		}
		return rec.Body.String()
	}
	orgPage := render(map[string]any{"Org": org, "OIDCEnabled": true, "TokenLogin": true})
	link := `<a class="button" href="/console/login/oidc?org=` + org + `">Sign in with your identity provider</a>`
	if !strings.Contains(orgPage, link) {
		t.Fatalf("org page has no sign-in link:\n%s", orgPage)
	}
	if strings.Contains(orgPage, `name="org" maxlength`) {
		t.Fatal("org page asks for the organization again")
	}
	generic := render(map[string]any{"OIDCEnabled": true, "TokenLogin": true})
	if !strings.Contains(generic, `<form method="get" action="/console/login">`) || !strings.Contains(generic, `name="org"`) {
		t.Fatalf("generic page does not submit the organization to the login page:\n%s", generic)
	}
	if strings.Contains(generic, "/console/login/oidc") {
		t.Fatal("generic page points at the OIDC start without an organization")
	}
	if off := render(map[string]any{"Org": org, "OIDCEnabled": false, "TokenLogin": true}); strings.Contains(off, "/console/login/oidc") {
		t.Fatal("OIDC off still offers the sign-in link")
	}
}
