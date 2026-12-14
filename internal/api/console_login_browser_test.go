//go:build console_browser

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/identity/oidc"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

// TestConsoleLoginBrowser drives the console sign-in in Chromium against the
// real console pages and their Content-Security-Policy. The identity provider
// listens on its own port, so it is another origin, as Mesh is in production:
// a sign-in that goes through a form submission is redirected cross-origin and
// form-action 'self' stops it. Scenarios (scripts/check-console-login-browser.mjs):
// the org page's visible sign-in element, the generic page with the
// organization typed in, an approval link opened with no session and
// followed through the IdP and the second step to the same approval card,
// and an IdP account mapped to no Keep user.
func TestConsoleLoginBrowser(t *testing.T) {
	// same-site is the production layout: the IdP (Mesh) is another origin of
	// the same site. cross-site is the self-hosted one, an IdP of another
	// site (Google, Okta, an own Keycloak): Keep on 127.0.0.1, the IdP on
	// localhost. Two ports of one host would be one site, so the host differs.
	for _, layout := range []struct {
		name    string
		idpHost string
	}{{"same-site", ""}, {"cross-site", "localhost"}} {
		t.Run(layout.name, func(t *testing.T) { consoleLoginBrowser(t, layout.idpHost) })
	}
}

func consoleLoginBrowser(t *testing.T, idpHost string) {
	var router atomic.Value
	keep := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.Load().(http.Handler).ServeHTTP(w, r) }))
	keep.StartTLS()
	t.Cleanup(keep.Close)
	keepURL, err := url.Parse(keep.URL)
	if err != nil {
		t.Fatal("keep URL")
	}

	// Only this tag compiles the test, and it is run on purpose: without a
	// database it fails rather than skips.
	if os.Getenv("KEEP_DATABASE_URL") == "" {
		t.Fatal("KEEP_DATABASE_URL must name disposable PostgreSQL")
	}
	f := newRouteFixture(t)
	p := newConsoleIdP(t)
	p.keepHost, p.consent = keepURL.Host, true
	idpClient := p.srv.Client()
	if idpHost != "" {
		// The same listener under another name; the fixture certificate
		// does not name localhost, so Keep's client checks it as example.com,
		// a name it does carry. The browser ignores certificate errors.
		listener, err := url.Parse(p.srv.URL)
		if err != nil || keepURL.Hostname() == idpHost {
			t.Fatal("IdP host")
		}
		p.issuer = "https://" + idpHost + ":" + listener.Port()
		tr := idpClient.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.ServerName = "example.com"
		idpClient = &http.Client{Transport: tr}
	}
	u := f.mustUser("canary")
	ref, err := identity.SubjectRef(identity.SubjectSchemeOIDC, p.url(), p.sub)
	if err != nil {
		t.Fatal("compute subject ref")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE users SET external_ref=$2 WHERE id=$1 AND org_id=$3`, u.ID, ref, f.org.ID); err != nil {
		t.Fatal("bind user")
	}
	// While operators connect their second factor: token
	// login stays on beside OIDC, and 2FA is not yet required.
	cfg := identity.ConsoleOIDC{Issuer: p.url(), ClientID: "console", SubjectScheme: identity.SubjectSchemeOIDC, Enabled: true, TokenLogin: true}
	if err := f.ir.SetConsoleOIDC(f.ctx, f.org.ID, cfg, "console-oidc"); err != nil {
		t.Fatal("configure OIDC")
	}
	rp := oidc.New(oidc.Options{Providers: oidc.ConfiguredProviders{Repo: f.ir}, CallbackURL: keep.URL + consoleOIDCCallback, HTTPClient: idpClient})
	// The approval link's sign-in: an admin of the org whose IdP account is
	// the consent page's "approver" and who has an authenticator, so the
	// callback goes to the second step; a real pending deployment approval
	// of the org, requested by the canary user.
	approver := f.mustAdmin("approver")
	approverRef, err := identity.SubjectRef(identity.SubjectSchemeOIDC, p.url(), "approver-"+p.sub)
	if err != nil {
		t.Fatal("compute approver subject ref")
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE users SET external_ref=$2 WHERE id=$1 AND org_id=$3`, approver.ID, approverRef, f.org.ID); err != nil {
		t.Fatal("bind approver")
	}
	totp := newFakeTOTP()
	totp.enroll(approver.ID)
	approval := seedPendingApproval(t, f, u.ID)
	f.logbuf.Reset()
	// The real deployment repository backs /console/approvals, where the
	// callback lands; the second factor is the package's TOTP stand-in (the
	// enroll button is drawn, never pressed).
	deployments := deployment.NewRepo(f.pool, audit.NewJournal(f.pool))
	router.Store(NewRouter(obs.New(f.logbuf), f.pool, Deps{Identity: f.ir, PublicURL: keep.URL, ConsoleOIDC: rp, ConsoleTOTP: totp, Deployments: deployments}))

	cookieDump := filepath.Join(t.TempDir(), "cookies.txt")
	traceDump := filepath.Join(t.TempDir(), "trace.txt")
	in, _ := json.Marshal(map[string]string{"keep": keep.URL, "idp": p.url(), "org": f.org.ID.String(), "cookieDump": cookieDump, "traceDump": traceDump,
		"approval": approval.String(), "code": totp.code})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../scripts/check-console-login-browser.mjs")
	cmd.Stdin = bytes.NewReader(in)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	runErr := cmd.Run()

	// Nothing the browser run prints and nothing the server logged may carry
	// login material: the code, state, nonce, consent ticket, ID token or PKCE
	// verifier. The material list must be non-empty for the scan to mean anything.
	p.mu.Lock()
	material := append([]string(nil), p.material...)
	visits := p.visits
	p.mu.Unlock()
	// The browser's Keep cookie values (OIDC binding, console session),
	// recorded by the script without printing them.
	cookies, _ := os.ReadFile(cookieDump) //nolint:gosec // G304: a file in t.TempDir()
	cookieValues := strings.Fields(string(cookies))
	material = append(material, cookieValues...)
	// The values behind the cookie trace's Set-Cookie lines, recorded the
	// same way: the trace prints names and attributes only.
	traced, _ := os.ReadFile(traceDump) //nolint:gosec // G304: a file in t.TempDir()
	tracedValues := strings.Fields(string(traced))
	material = append(material, tracedValues...)
	for name, s := range map[string]string{"stdout": out.String(), "stderr": stderr.String(), "server log": f.logbuf.String()} {
		for _, m := range material {
			if m != "" && strings.Contains(s, m) {
				t.Fatalf("login material in the %s", name)
			}
		}
	}
	if runErr != nil {
		t.Fatalf("browser sign-in failed: %v\n%s", runErr, strings.TrimSpace(stderr.String()))
	}
	t.Logf("browser sign-in: %s", strings.TrimSpace(out.String()))
	if len(material) == 0 || f.logbuf.Len() == 0 {
		t.Fatal("no login material or no server log: the leak scan proves nothing")
	}
	// Four binding cookies (one per sign-in) and four session handles: one
	// for each mapped sign-in, and the approver's again after the second step.
	if len(tracedValues) == 0 {
		t.Fatal("no Set-Cookie value traced: the trace's leak scan proves nothing")
	}
	if len(cookieValues) != 8 {
		t.Fatalf("cookie values recorded: %d, want 8", len(cookieValues))
	}
	// Four sign-ins reached the IdP: org page, generic page, approval link,
	// stranger.
	if visits != 4 {
		t.Fatalf("IdP authorization visits: %d, want 4", visits)
	}
	// The two mapped sign-ins left two AAL1 OIDC sessions of the canary user,
	// the approval link's sign-in one AAL2 OIDC session of the approver (the
	// second step replaced its AAL1 session); the stranger left none.
	var mapped, raised, all int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE principal_id=$2 AND aal=1 AND auth_method='oidc'),
	 count(*) FILTER (WHERE principal_id=$3 AND aal=2 AND auth_method='oidc'), count(*) FROM console_sessions WHERE org_id=$1`, f.org.ID, u.ID, approver.ID).Scan(&mapped, &raised, &all); err != nil {
		t.Fatal("count sessions")
	}
	if mapped != 2 || raised != 1 || all != 3 {
		t.Fatalf("console sessions: %d AAL1 OIDC of the user, %d AAL2 OIDC of the approver, %d in the org; want 2, 1 and 3", mapped, raised, all)
	}
}

// seedPendingApproval stores a pending deployment approval of the fixture's
// org the way the deployment repository lays one down (request, then
// approval), with a catalog entry and a runner of its own; it returns the
// approval's id.
func seedPendingApproval(t *testing.T, f *routeFixture, requester uuid.UUID) uuid.UUID {
	t.Helper()
	store, secretID, version, runner, request, approval := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	target := runnerproto.Target{Kind: runnerproto.TargetFile, Path: "/etc/app/db"}
	raw, err := json.Marshal(target)
	if err != nil {
		t.Fatal("encode target")
	}
	place, err := deployment.PlaceKey(f.org.ID, secretID, runner, target)
	if err != nil {
		t.Fatal("place key")
	}
	binding := bytes.Repeat([]byte{7}, 32)
	org := f.org.ID
	for i, s := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO stores(id,org_id,provider,name,owner_scope_level,owner_scope_id) VALUES($1,$2,'builtin','browser','org',$2)`, []any{store, org}},
		{`INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref) VALUES($1,$2,'org',$2,'DB_PASSWORD','dev','generic',$3,'builtin://browser')`, []any{secretID, org, store}},
		{`INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES($1,$2,$3,'v1','kfp1:k1:abcdefghijklmnop',12)`, []any{version, org, secretID}},
		{`INSERT INTO runners(id,org_id,host,cert_serial,cert_not_after) VALUES($1,$2,'browser-host','serial',$3)`, []any{runner, org, time.Now().Add(time.Hour)}},
		{`INSERT INTO deployment_requests(id,org_id,request_id,request_hash,target_key,secret_id,version_id,runner_id,secret_scope_level,secret_scope_id,target,decision)
		 VALUES($1,$2,'browser-link',$3,$4,$5,$6,$7,'org',$2,$8,'approval_required')`, []any{request, org, binding, place[:], secretID, version, runner, raw}},
		{`INSERT INTO approval_requests(id,org_id,deployment_request_id,binding_hash,target_key,requester_type,requester_id,requester_via)
		 VALUES($1,$2,$3,$4,$5,'user',$6,'api')`, []any{approval, org, request, binding, place[:], requester.String()}},
	} {
		if _, err := f.pool.Exec(f.ctx, s.sql, s.args...); err != nil {
			t.Fatalf("seed approval: insert %d of 6 failed", i+1)
		}
	}
	return approval
}
