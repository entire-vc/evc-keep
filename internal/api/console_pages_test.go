package api

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/obs"
)

var consoleForbiddenHTML = []string{
	"<script",
	"javascript:",
	" onclick",
	" onload",
	" onsubmit",
	"style=",
	"<style",
	"<img",
	"http://",
	"https://",
}

var consoleForbiddenCSS = []string{
	"http://",
	"https://",
	"//",
	"data:",
	"javascript:",
	"@import",
	"expression(",
}

var consoleForbiddenSVG = []string{
	"<script",
	"javascript:",
	" onload",
	" onerror",
	" onclick",
	"<foreignobject",
	"href=",
	"http://",
	"https://",
}

var cssURLCall = regexp.MustCompile(`(?i)url\s*\(`)

const allowedCSSURL = `url("/favicon.svg")`

func firstForbidden(body string, forbidden []string) string {
	lower := strings.ToLower(body)
	for _, bad := range forbidden {
		if strings.Contains(lower, bad) {
			return bad
		}
	}
	return ""
}

// firstForbiddenCSS rejects every forbidden CSS token and every url(...)
// except the exact same-origin brand mask url("/favicon.svg").
func firstForbiddenCSS(css string) string {
	if bad := firstForbidden(css, consoleForbiddenCSS); bad != "" {
		return bad
	}
	for _, loc := range cssURLCall.FindAllStringIndex(css, -1) {
		rest := css[loc[0]:]
		if !strings.HasPrefix(rest, allowedCSSURL) {
			end := strings.IndexByte(rest, ')')
			if end < 0 {
				return rest
			}
			return rest[:end+1]
		}
	}
	return ""
}

func firstForbiddenSVG(svg string) string {
	clean := strings.ReplaceAll(svg, `xmlns="http://www.w3.org/2000/svg"`, "")
	return firstForbidden(clean, consoleForbiddenSVG)
}

func TestConsoleCSSMeshTokensAndSelfContained(t *testing.T) {
	// Positive control: prove the CSS forbidden-token and url(...) scanner
	// catches every disallowed scheme, directive, and non-brand URL.
	for _, probe := range []string{
		`@import 'x.css';`,
		`background:url(https://evil.example/a.png);`,
		`src:url(http://evil.example/f.woff2)`,
		`mask:url("//evil.example/x.svg");`,
		`mask:url("data:image/svg+xml,<svg/>");`,
		`mask:url("javascript:alert(1)");`,
		`width:expression(alert(1));`,
		`mask:url("/other.svg");`,
		`mask:url("/favicon.svg"`,
		`mask:URL("/favicon.svg");`,
	} {
		if firstForbiddenCSS(probe) == "" {
			t.Fatalf("CSS scanner is blind to %q", probe)
		}
	}
	if bad := firstForbiddenCSS(`mask: url("/favicon.svg") center / contain no-repeat;`); bad != "" {
		t.Fatalf("CSS scanner rejected allowed brand mask URL: %q", bad)
	}

	c := newConsoleRoutes(nil, nil, nil, "https://keep.example.test")
	var cssRoute consoleRoute
	for _, r := range c.table() {
		if r.method == http.MethodGet && r.pattern == "/console/console.css" {
			cssRoute = r
			break
		}
	}
	if cssRoute.h == nil {
		t.Fatal("GET /console/console.css route not found")
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/console/console.css", nil)
	c.serve(cssRoute).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Fatalf("Content-Type = %q, want text/css", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != wantConsoleCSP {
		t.Fatalf("CSP = %q, want %q", csp, wantConsoleCSP)
	}

	css := rec.Body.String()
	for _, want := range []string{
		"180 100% 21%",
		"172 66% 50%",
		"prefers-color-scheme: dark",
		"--font-sans",
		"--font-mono",
		"--sidebar-background",
		"--radius",
		`-webkit-mask: url("/favicon.svg")`,
		`mask: url("/favicon.svg")`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("console.css missing Mesh token or brand mask %q", want)
		}
	}
	if bad := firstForbiddenCSS(css); bad != "" {
		t.Fatalf("console.css contains forbidden construct %q", bad)
	}
}

func TestConsoleBrandAssetsServedWithStrictHeaders(t *testing.T) {
	// Positive control: prove the SVG scanner catches active content and URLs.
	for _, probe := range []string{
		`<svg><script>alert(1)</script></svg>`,
		`<svg onload="alert(1)"></svg>`,
		`<svg><foreignObject></foreignObject></svg>`,
		`<svg><a href="https://evil.example"></a></svg>`,
		`<svg xmlns="http://evil.example/svg"></svg>`,
	} {
		if firstForbiddenSVG(probe) == "" {
			t.Fatalf("SVG scanner is blind to %q", probe)
		}
	}

	h := NewRouter(obs.New(io.Discard), nil, Deps{})
	cases := []struct {
		path        string
		contentType string
		prefix      []byte
		checkBody   func(t *testing.T, body []byte)
	}{
		{
			path:        "/favicon.svg",
			contentType: "image/svg+xml; charset=utf-8",
			prefix:      []byte("<svg"),
			checkBody: func(t *testing.T, body []byte) {
				t.Helper()
				s := string(body)
				if !strings.Contains(s, `viewBox="0 0 1831 1831"`) {
					t.Errorf("favicon.svg missing canonical viewBox")
				}
				if bad := firstForbiddenSVG(s); bad != "" {
					t.Errorf("favicon.svg contains forbidden construct %q", bad)
				}
			},
		},
		{
			path:        "/favicon.ico",
			contentType: "image/x-icon",
			prefix:      []byte{0x00, 0x00, 0x01, 0x00},
		},
		{
			path:        "/apple-touch-icon.png",
			contentType: "image/png",
			prefix:      []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'},
		},
	}

	for _, tc := range cases {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(method+" "+tc.path, func(t *testing.T) {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(method, tc.path, nil))
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200", rec.Code)
				}
				if got := rec.Header().Get("Content-Type"); got != tc.contentType {
					t.Errorf("Content-Type = %q, want %q", got, tc.contentType)
				}
				if got := rec.Header().Get("Content-Security-Policy"); got != wantConsoleCSP {
					t.Errorf("CSP = %q, want %q", got, wantConsoleCSP)
				}
				if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
					t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
				}
				if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
					t.Errorf("Referrer-Policy = %q, want no-referrer", got)
				}
				if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
					t.Errorf("X-Frame-Options = %q, want DENY", got)
				}
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", got)
				}
				if method == http.MethodHead {
					if rec.Body.Len() != 0 {
						t.Errorf("HEAD body length = %d, want 0", rec.Body.Len())
					}
					return
				}
				body := rec.Body.Bytes()
				if len(body) == 0 {
					t.Fatal("empty asset body")
				}
				if !bytes.HasPrefix(body, tc.prefix) {
					t.Errorf("body prefix %x does not match expected %x", body[:min(len(body), len(tc.prefix))], tc.prefix)
				}
				if tc.checkBody != nil {
					tc.checkBody(t, body)
				}
			})
		}
	}
}

func TestConsoleTemplatesRenderAllEightSafeAndEnglish(t *testing.T) {
	// Positive control: prove the HTML scanner catches scripts, inline styles and URLs.
	for _, probe := range []string{`<script>alert(1)</script>`, `<div style="color:red">`, `<a href="https://evil.example">`, `<img src="x">`} {
		if firstForbidden(probe, consoleForbiddenHTML) == "" {
			t.Fatalf("HTML scanner is blind to %q", probe)
		}
	}

	qr, err := qrSVG("otpauth://totp/Keep:user?secret=JBSWY3DPEHPK3PXP&issuer=Keep")
	if err != nil {
		t.Fatalf("qrSVG: %v", err)
	}

	const testCSRF = "abcdef234567"
	cases := []struct {
		name      string
		template  string
		data      any
		authed    bool
		allowSVG  bool
		mustHave  []string
		mustAvoid []string
	}{
		{
			name:     "login-org",
			template: "login",
			data:     map[string]any{"Org": "01a177f5-06fd-76d7-9539-63921d7beff3", "OIDCEnabled": true, "TokenLogin": true, "Error": "Sign-in failed."},
			mustHave: []string{
				`class="brand-mark`,
				`<a class="button" href="/console/login/oidc?org=01a177f5-06fd-76d7-9539-63921d7beff3">Sign in with your identity provider</a>`,
				`role="alert"`,
			},
			mustAvoid: []string{`/console/logout`, `name="org" maxlength`},
		},
		{
			name:     "login-generic",
			template: "login",
			data:     map[string]any{"OIDCEnabled": true, "TokenLogin": true},
			mustHave: []string{
				`<form method="get" action="/console/login">`,
				`Organization ID`,
				`name="org"`,
			},
			mustAvoid: []string{`/console/login/oidc`, `/console/logout`},
		},
		{
			name:     "second",
			template: "second",
			data:     secondStepView{CSRF: testCSRF, HasTOTP: true, CanEnroll: false, Error: "Code rejected."},
			authed:   true,
			mustHave: []string{`Authenticator code`, `Or a recovery code`, `name="csrf" value="` + testCSRF + `"`},
		},
		{
			name:     "twofa-unenrolled",
			template: "twofa",
			data:     twoFAView{CSRF: testCSRF, Enrolled: false, Required: true, CanEnroll: true},
			authed:   true,
			mustHave: []string{`<h1>Two-factor authentication</h1>`, `Set up an authenticator app`},
		},
		{
			name:     "twofa-enrolled",
			template: "twofa",
			data:     twoFAView{CSRF: testCSRF, Enrolled: true, AAL2: true, Required: true, CanEnroll: true, CanRegenerate: true},
			authed:   true,
			mustHave: []string{`Replace the authenticator`, `New recovery codes`},
		},
		{
			name:     "enroll",
			template: "enroll",
			data:     enrollView{CSRF: testCSRF, URI: "otpauth://totp/Keep:user?secret=JBSWY3DPEHPK3PXP&issuer=Keep", QR: qr},
			authed:   true,
			allowSVG: true,
			mustHave: []string{`Scan with your authenticator app`, `class="qr"`, `Confirm`},
		},
		{
			name:     "codes",
			template: "codes",
			data:     codesView{CSRF: testCSRF, Reason: "Two-factor authentication is set up.", Codes: []string{"aaaa-bbbb-cccc-dddd", "eeee-ffff-2222-3333"}},
			authed:   true,
			mustHave: []string{`<li><code>aaaa-bbbb-cccc-dddd</code></li>`, `<li><code>eeee-ffff-2222-3333</code></li>`, `Continue`},
		},
		{
			name:     "list-populated",
			template: "list",
			data: map[string]any{
				"CSRF": testCSRF,
				"Rows": []listRow{
					{ID: "11111111-2222-3333-4444-555555555555", Secret: "db-password", Class: "prod", Target: "file /srv/app/key", Requester: "agent", Status: "requested", StatusText: "awaiting decision", Expires: "2026-11-26 12:00 UTC"},
				},
			},
			authed:   true,
			mustHave: []string{`class="scroll"`, `db-password`, `st-requested`, `awaiting decision`},
		},
		{
			name:     "list-empty",
			template: "list",
			data:     map[string]any{"CSRF": testCSRF},
			authed:   true,
			mustHave: []string{`No requests.`},
		},
		{
			name:     "card",
			template: "card",
			data: cardView{
				CSRF:           testCSRF,
				ID:             "11111111-2222-3333-4444-555555555555",
				Status:         "requested",
				StatusText:     "awaiting decision",
				Requested:      "2026-11-25 10:00 UTC",
				Expires:        "2026-11-26 10:00 UTC",
				Hash:           strings.Repeat("ab", 32),
				Requester:      "agent 00000000-0000-0000-0000-000000000001",
				Sponsor:        "00000000-0000-0000-0000-000000000002",
				RequestID:      "req-42",
				Secret:         "db-password",
				Class:          "prod",
				Scope:          "org:01a177f5-06fd-76d7-9539-63921d7beff3",
				Runner:         "00000000-0000-0000-0000-000000000003",
				Target:         []targetRow{{Name: "Type", Value: "file"}, {Name: "Path", Value: "/srv/app/key"}, {Name: "Mode", Value: "0600"}, {Name: "uid / gid", Value: "1001 / 1001"}},
				NetAllowlist:   []string{"api.example.test:443"},
				NetWarning:     networkWarning,
				CanDecide:      true,
				Note:           "Review carefully.",
				NoSecondFactor: true,
				Operation:      "Deploy secret",
				ApproveLabel:   "Approve",
			},
			authed: true,
			mustHave: []string{
				`<p class="warn">Two-factor`,
				`Status:`,
				`awaiting decision`,
				`<dt>Mode</dt>`,
				`<dt>uid / gid</dt>`,
				`Network destinations`,
				`name="decision" value="approve"`,
				`name="decision" value="reject"`,
			},
		},
		{
			name:     "error",
			template: "error",
			data:     map[string]any{"Message": "Request refused.", "RequestID": "req-99"},
			mustHave: []string{`Something went wrong`, `Request refused.`, `req-99`, `Back to requests`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			if err := consoleTemplates.ExecuteTemplate(rec, tc.template, tc.data); err != nil {
				t.Fatalf("execute %q: %v", tc.template, err)
			}
			body := rec.Body.String()
			if !strings.Contains(body, `<html lang="en">`) {
				t.Errorf("%s: missing <html lang=\"en\">", tc.name)
			}
			if strings.Contains(body, `<html lang="ru">`) {
				t.Errorf("%s: still has <html lang=\"ru\">", tc.name)
			}
			if !strings.Contains(body, `<link rel="stylesheet" href="/console/console.css">`) {
				t.Errorf("%s: missing /console/console.css link", tc.name)
			}
			for _, iconLink := range []string{
				`<link rel="icon" type="image/svg+xml" href="/favicon.svg">`,
				`<link rel="icon" type="image/x-icon" href="/favicon.ico" sizes="any">`,
				`<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">`,
			} {
				if !strings.Contains(body, iconLink) {
					t.Errorf("%s: missing favicon link %q", tc.name, iconLink)
				}
			}
			if strings.Contains(body, `>K</span>`) {
				t.Errorf("%s: still renders temporary K badge in .brand-mark", tc.name)
			}
			if tc.authed {
				for _, nav := range []string{`<span class="brand-mark" aria-hidden="true"></span>`, `href="/console/approvals"`, `href="/console/2fa"`, `action="/console/logout"`, `name="csrf" value="` + testCSRF + `"`} {
					if !strings.Contains(body, nav) {
						t.Errorf("%s: authenticated shell missing %q", tc.name, nav)
					}
				}
			} else {
				if !strings.Contains(body, `<span class="brand-mark brand-mark-lg" aria-hidden="true"></span>`) {
					t.Errorf("%s: auth card missing empty .brand-mark-lg", tc.name)
				}
			}
			if !tc.allowSVG && strings.Contains(strings.ToLower(body), "<svg") {
				t.Errorf("%s: unexpected <svg in template", tc.name)
			}
			scanBody := body
			if tc.allowSVG {
				scanBody = strings.ReplaceAll(scanBody, `xmlns="http://www.w3.org/2000/svg"`, "")
			}
			if bad := firstForbidden(scanBody, consoleForbiddenHTML); bad != "" {
				t.Errorf("%s: rendered HTML contains forbidden construct %q", tc.name, bad)
			}
			for _, want := range tc.mustHave {
				if !strings.Contains(body, want) {
					t.Errorf("%s: missing %q", tc.name, want)
				}
			}
			for _, avoid := range tc.mustAvoid {
				if strings.Contains(body, avoid) {
					t.Errorf("%s: must not contain %q", tc.name, avoid)
				}
			}
		})
	}
}
