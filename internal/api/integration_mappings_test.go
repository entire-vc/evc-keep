package api

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

type r5Connection struct {
	ID       uuid.UUID `json:"connection_id"`
	Revision uuid.UUID `json:"revision"`
	Token    string    `json:"token"`
}

func r5Issued(t *testing.T, res *httptest.ResponseRecorder) r5Connection {
	t.Helper()
	var c r5Connection
	if err := json.Unmarshal(res.Body.Bytes(), &c); err != nil || c.ID == uuid.Nil || c.Revision == uuid.Nil || c.ID == c.Revision || c.Token == "" {
		t.Fatal("approved poll did not issue distinct connection and revision UUIDs")
	}
	return c
}

func r5ConsoleRequest(f *bbDeviceFixture, method, path, cookie, bearer string, form url.Values) *httptest.ResponseRecorder {
	return r5ConsoleOriginRequest(f, method, path, cookie, bearer, form, "same-origin")
}

func r5ConsoleOriginRequest(f *bbDeviceFixture, method, path, cookie, bearer string, form url.Values, site string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, consoleOrigin+path, strings.NewReader(form.Encode()))
	r.Header.Set("Sec-Fetch-Site", site)
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: consoleCookie, Value: cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", consoleOrigin)
	}
	res := httptest.NewRecorder()
	f.router.ServeHTTP(res, r)
	return res
}

func r5Session(t *testing.T, f *bbDeviceFixture, id uuid.UUID) (string, identity.Session) {
	t.Helper()
	token := f.mustToken(identity.KindUser, id, tenancy.Org(f.org.ID).String())
	handle, _, err := f.ir.OpenSession(f.ctx, identity.NewToken(token))
	if err != nil {
		t.Fatal("open mapping test console session")
	}
	handle, session, err := f.ir.RaiseSession(f.ctx, handle, identity.MethodRecovery)
	if err != nil {
		t.Fatal("raise mapping test console session")
	}
	return handle, session
}

func r5Form(t *testing.T, res *httptest.ResponseRecorder, field string) url.Values {
	t.Helper()
	for _, block := range strings.Split(res.Body.String(), "<form ") {
		form := url.Values{}
		for _, match := range connectHiddenInput.FindAllStringSubmatch(block, -1) {
			form.Add(match[1], html.UnescapeString(match[2]))
		}
		if form.Get(field) != "" {
			return form
		}
	}
	t.Fatalf("confirmation form field %s missing from HTTP %d", field, res.Code)
	return nil
}

func TestIntegrationMappingBBBrowserEntry(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, code := f.start()
	f.approve(code)
	connection := r5Issued(t, f.poll(device, "approved"))
	probe := canary.New()
	if !probe.In(probe.Value(1)) {
		t.Fatal("canary control failed")
	}
	runner := seedMetadataRunner(t, f.routeFixture, map[string]any{"value": probe.Value(1)}, false)
	path := "/console/connections/" + connection.ID.String() + "/mappings"
	host := "Office & lab"
	entry := path + "?host_id=" + url.QueryEscape(host)
	admin, _ := r5Session(t, f, f.human.Principal.ID)

	navigate := func(target, site, session, bearer string, returnCookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, consoleOrigin+target, nil)
		r.Header.Set("Sec-Fetch-Site", site)
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
		if session != "" {
			r.AddCookie(&http.Cookie{Name: consoleCookie, Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		if returnCookie != nil {
			r.AddCookie(returnCookie)
		}
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, r)
		if strings.HasPrefix(target, path) {
			connectSecurityHeaders(t, res)
		}
		if probe.In(res.Body.String()) || probe.In(f.logbuf.String()) {
			t.Fatal("browser entry exposed a secret value")
		}
		return res
	}

	for _, session := range []string{"", admin} {
		first := navigate(entry, "cross-site", session, "", nil)
		body := html.UnescapeString(first.Body.String())
		if first.Code != http.StatusOK || !strings.Contains(body, `href="`+entry+`"`) {
			t.Fatalf("BB browser entry did not offer same-origin continuation: HTTP %d", first.Code)
		}
		if len(first.Result().Cookies()) != 0 || strings.Contains(body, runner.String()) ||
			strings.Contains(body, "Review mapping") || strings.Contains(body, "confirmation_id") {
			t.Fatal("cross-site entry reached the protected mapping overview")
		}
	}
	if resp := navigate(entry, "cross-site", "", connection.Token, nil); resp.Code != http.StatusForbidden {
		t.Errorf("browser entry accepted the plugin bearer: HTTP %d", resp.Code)
	}
	if resp := navigate(entry+"&runner_id="+runner.String(), "cross-site", admin, "", nil); resp.Code != http.StatusForbidden {
		t.Errorf("browser entry accepted cross-site confirmation preview: HTTP %d", resp.Code)
	}
	for _, shape := range []struct{ mode, dest string }{{"cors", "document"}, {"navigate", "iframe"}} {
		r := httptest.NewRequest(http.MethodGet, consoleOrigin+entry, nil)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Sec-Fetch-Mode", shape.mode)
		r.Header.Set("Sec-Fetch-Dest", shape.dest)
		r.AddCookie(&http.Cookie{Name: consoleCookie, Value: admin, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		resp := httptest.NewRecorder()
		f.router.ServeHTTP(resp, r)
		if resp.Code != http.StatusForbidden {
			t.Errorf("browser entry accepted %s/%s: HTTP %d", shape.mode, shape.dest, resp.Code)
		}
	}

	signIn := navigate(entry, "same-origin", "", "", nil)
	if signIn.Code != http.StatusSeeOther || signIn.Header().Get("Location") != "/console/login" {
		t.Fatalf("anonymous mapping navigation did not start Keep sign-in: HTTP %d", signIn.Code)
	}
	cookies := signIn.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != consoleReturnCookie || !cookies[0].HttpOnly || !cookies[0].Secure ||
		cookies[0].Path != consolePath || cookies[0].MaxAge <= 0 {
		t.Fatal("mapping sign-in did not set a bounded console return cookie")
	}
	returned := navigate(consoleSecondStep, "same-origin", admin, "", cookies[0])
	if returned.Code != http.StatusSeeOther || returned.Header().Get("Location") != entry {
		t.Fatal("mapping sign-in completion did not return to the original host")
	}
	token := f.mustToken(identity.KindUser, f.human.Principal.ID, tenancy.Org(f.org.ID).String())
	aal1, _, err := f.ir.OpenSession(f.ctx, identity.NewToken(token))
	if err != nil {
		t.Fatal("open AAL1 console session")
	}
	step := navigate(entry, "same-origin", aal1, "", nil)
	if step.Code != http.StatusSeeOther || step.Header().Get("Location") != consoleSecondStep ||
		strings.Contains(step.Body.String(), runner.String()) {
		t.Fatal("mapping overview did not require a second factor")
	}
	member := f.mustUser("mapping-browser-member")
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, member.ID, tenancy.Org(f.org.ID), string(identity.RoleMember)); err != nil {
		t.Fatal("set mapping member role")
	}
	memberSession, _ := r5Session(t, f, member.ID)
	denied := navigate(entry, "same-origin", memberSession, "", nil)
	if denied.Code != http.StatusForbidden || strings.Contains(denied.Body.String(), runner.String()) {
		t.Fatal("mapping overview disclosed runner selection to a non-admin")
	}
	overview := navigate(entry, "same-origin", admin, "", nil)
	body := overview.Body.String()
	if overview.Code != http.StatusOK || !strings.Contains(body, `value="`+html.EscapeString(host)+`"`) ||
		!strings.Contains(body, runner.String()) || strings.Contains(body, "confirmation_id") {
		t.Fatalf("authorized entry did not show host and runner selection without a challenge: HTTP %d", overview.Code)
	}
}

func TestIntegrationMappingClosedDTOAndAuthorization(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, code := f.start()
	f.approve(code)
	connection := r5Issued(t, f.poll(device, "approved"))
	probe := canary.New()
	if !probe.In(probe.Value(1)) {
		t.Fatal("canary control failed")
	}
	runner := seedMetadataRunner(t, f.routeFixture, map[string]any{"value": probe.Value(1), "fingerprint": probe.Value(2), "length": 45}, false)
	path := "/console/connections/" + connection.ID.String() + "/mappings"
	query := "?host_id=workstation-1&runner_id=" + runner.String()
	cookie, session := r5Session(t, f, f.human.Principal.ID)

	if res := r5ConsoleRequest(f, "GET", path, cookie, "", nil); res.Code != 200 ||
		!strings.Contains(res.Body.String(), "Review mapping") || strings.Contains(res.Body.String(), "confirmation_id") {
		t.Fatal("mapping overview did not render the runner selection without a challenge")
	}
	preview := r5ConsoleRequest(f, "GET", path+query, cookie, "", nil)
	connectSecurityHeaders(t, preview)
	form := r5Form(t, preview, "confirmation_id")
	if preview.Code != 200 || len(form) != 8 || form.Get("csrf") != session.CSRF || form.Get("connection_id") != connection.ID.String() || form.Get("revision") != connection.Revision.String() {
		t.Fatal("mapping preview did not issue the closed confirmation form")
	}
	post := func(handle, bearer string, form url.Values) *httptest.ResponseRecorder {
		res := r5ConsoleRequest(f, "POST", path, handle, bearer, form)
		connectSecurityHeaders(t, res)
		return res
	}
	for _, request := range []struct {
		method, path string
		form         url.Values
	}{
		{"GET", path + query, nil}, {"POST", path, form},
	} {
		res := r5ConsoleRequest(f, request.method, request.path, cookie, connection.Token, request.form)
		connectSecurityHeaders(t, res)
		if res.Code != 403 {
			t.Errorf("agent bearer reached console mapping %s: HTTP %d", request.method, res.Code)
		}
		res = r5ConsoleOriginRequest(f, request.method, request.path, cookie, "", request.form, "cross-site")
		connectSecurityHeaders(t, res)
		if res.Code != 403 {
			t.Errorf("cross-site request reached console mapping %s: HTTP %d", request.method, res.Code)
		}
	}
	if res := post(cookie, "", url.Values{"csrf": {"invalid"}}); res.Code != 403 {
		t.Errorf("mapping accepted substituted CSRF: HTTP %d", res.Code)
	}
	otherCookie, otherSession := r5Session(t, f, f.human.Principal.ID)
	form.Set("csrf", otherSession.CSRF)
	if res := post(otherCookie, "", form); res.Code != 409 {
		t.Errorf("mapping challenge crossed sessions: HTTP %d", res.Code)
	}
	form.Set("csrf", session.CSRF)
	for _, field := range []string{"confirmation_id", "org_id", "connection_id", "revision", "host_id", "runner_id", "confirmation_hash"} {
		value := form.Get(field)
		changed := uuid.NewString()
		if field == "confirmation_hash" {
			changed = strings.Repeat("0", 64)
		}
		form.Set(field, changed)
		res := post(cookie, "", form)
		if res.Code != 409 && res.Code != 410 {
			t.Errorf("mapping accepted substituted %s: HTTP %d", field, res.Code)
		}
		form.Set(field, value)
	}
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { results <- r5ConsoleRequest(f, "POST", path, cookie, "", form) }()
	}
	statuses := map[int]int{}
	for range 2 {
		res := <-results
		connectSecurityHeaders(t, res)
		statuses[res.Code]++
	}
	if statuses[200] != 1 || statuses[409] != 1 {
		t.Fatalf("concurrent confirmation must succeed once: %v", statuses)
	}

	readPath := "/orgs/" + f.org.ID.String() + "/connections/" + connection.ID.String() + "/mappings?host_id=workstation-1&revision="
	res := f.do("GET", readPath+connection.Revision.String(), connection.Token, nil)
	bbCache(t, res)
	var fields map[string]any
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &fields) != nil || len(fields) != 7 {
		t.Fatalf("positive control for closed mapping DTO: HTTP %d, %d fields", res.Code, len(fields))
	}
	for name, want := range map[string]string{
		"org_id": f.org.ID.String(), "connection_id": connection.ID.String(),
		"revision": connection.Revision.String(), "host_id": "workstation-1",
		"runner_id": runner.String(), "runner_status": "offline",
	} {
		if fields[name] != want {
			t.Errorf("mapping DTO field %s differs from binding", name)
		}
	}
	stamp, _ := fields["confirmed_at"].(string)
	if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
		t.Error("mapping DTO lacks a valid confirmation timestamp")
	}
	if probe.In(everything(res)+f.logbuf.String()) || canary.Of(connection.Token).In(everything(res)+f.logbuf.String()) {
		t.Error("mapping returned or logged a credential or private runner metadata")
	}
	if res := f.do("GET", readPath+uuid.NewString(), connection.Token, nil); res.Code != 409 {
		t.Errorf("stale revision: HTTP %d", res.Code)
	}
	if res := f.do("GET", strings.Replace(readPath, connection.ID.String(), uuid.NewString(), 1)+connection.Revision.String(), connection.Token, nil); res.Code != 404 {
		t.Errorf("foreign connection: HTTP %d", res.Code)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE runners SET revoked_at=clock_timestamp() WHERE id=$1`, runner); err != nil {
		t.Fatal("revoke mapping test runner")
	}
	if res := f.do("GET", readPath+connection.Revision.String(), connection.Token, nil); res.Code != 404 {
		t.Errorf("revoked runner: HTTP %d", res.Code)
	}
	if res := f.do("DELETE", "/v1/tokens/self", connection.Token, nil); res.Code != 200 {
		t.Fatalf("self revoke failed: HTTP %d", res.Code)
	}
	adminBearer := f.mustToken(identity.KindUser, f.human.Principal.ID, tenancy.Org(f.org.ID).String())
	for _, bearer := range []string{connection.Token, adminBearer} {
		if res := f.do("GET", readPath+connection.Revision.String(), bearer, nil); res.Code != 410 {
			t.Errorf("revoked connection read: HTTP %d", res.Code)
		}
	}
}

func TestIntegrationMappingChallengeInvalidation(t *testing.T) {
	for _, name := range []string{"expiry", "logout", "aal-loss", "role-loss", "connection-revoke", "admin-revoke", "sponsor-role-loss", "revision-change", "runner-revoke"} {
		t.Run(name, func(t *testing.T) {
			f := newBBDeviceFixture(t)
			device, code := f.start()
			f.approve(code)
			connection := r5Issued(t, f.poll(device, "approved"))
			runner := seedMetadataRunner(t, f.routeFixture, map[string]any{}, false)
			path := "/console/connections/" + connection.ID.String() + "/mappings"
			admin := f.mustUser("mapping-admin")
			if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, admin.ID, tenancy.Org(f.org.ID), string(identity.RoleAdmin)); err != nil {
				t.Fatal("set mapping admin role")
			}
			cookie, _ := r5Session(t, f, admin.ID)
			preview := r5ConsoleRequest(f, "GET", path+"?host_id=workstation&runner_id="+runner.String(), cookie, "", nil)
			form := r5Form(t, preview, "confirmation_id")
			want := 410
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := f.pool.Exec(f.ctx, sql, args...); err != nil {
					t.Fatal("change challenge fixture state")
				}
			}
			switch name {
			case "expiry":
				var correctTTL bool
				if err := f.pool.QueryRow(f.ctx, `SELECT expires_at-clock_timestamp() BETWEEN interval '295 seconds' AND interval '300 seconds'
					FROM integration_mapping_challenges WHERE id=$1`, form.Get("confirmation_id")).Scan(&correctTTL); err != nil || !correctTTL {
					t.Fatal("confirmation challenge TTL is not 300 seconds")
				}
				exec(`UPDATE integration_mapping_challenges SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, form.Get("confirmation_id"))
			case "logout":
				if err := f.ir.CloseSession(f.ctx, cookie); err != nil {
					t.Fatal("close challenge test session")
				}
				want = 403
			case "aal-loss":
				exec(`UPDATE console_sessions SET aal=1`)
				exec(`UPDATE console_sessions SET aal=2`) // Prior challenge must stay invalid.
			case "role-loss":
				exec(`UPDATE memberships SET role='viewer' WHERE scope=$1 AND user_id=$2`, tenancy.Org(f.org.ID).String(), admin.ID)
				exec(`UPDATE memberships SET role='admin' WHERE scope=$1 AND user_id=$2`, tenancy.Org(f.org.ID).String(), admin.ID)
			case "connection-revoke":
				if res := f.do("DELETE", "/v1/tokens/self", connection.Token, nil); res.Code != 200 {
					t.Fatal("revoke challenge's connection")
				}
			case "admin-revoke":
				principal, err := f.ir.Authenticate(f.ctx, identity.NewToken(connection.Token))
				if err != nil {
					t.Fatal("look up connection token identifier")
				}
				bearer := f.mustToken(identity.KindUser, admin.ID, tenancy.Org(f.org.ID).String())
				revoke := "/orgs/" + f.org.ID.String() + "/tokens/" + principal.TokenID.String() + "/revoke"
				if res := f.do("POST", revoke, bearer, nil); res.Code != 200 {
					t.Fatalf("admin revoke connection: HTTP %d", res.Code)
				}
			case "sponsor-role-loss":
				exec(`UPDATE memberships SET role='viewer' WHERE scope=$1 AND user_id=$2`, tenancy.Org(f.org.ID).String(), f.human.Principal.ID)
				exec(`UPDATE memberships SET role='admin' WHERE scope=$1 AND user_id=$2`, tenancy.Org(f.org.ID).String(), f.human.Principal.ID)
			case "revision-change":
				exec(`UPDATE integration_connections SET revision=$2 WHERE id=$1`, connection.ID, uuid.New())
				want = 409
			case "runner-revoke":
				exec(`UPDATE runners SET revoked_at=clock_timestamp() WHERE id=$1`, runner)
				want = 409
			}
			res := r5ConsoleRequest(f, "POST", path, cookie, "", form)
			if res.Code != want {
				t.Fatalf("invalidated challenge: HTTP %d, want %d", res.Code, want)
			}
		})
	}
}

func TestIntegrationReconnectAuthority(t *testing.T) {
	for _, name := range []string{"sponsor", "org-admin", "unrelated-member", "admin-demoted-before-poll"} {
		t.Run(name, func(t *testing.T) {
			f := newBBDeviceFixture(t)
			if name == "sponsor" {
				if _, err := f.pool.Exec(f.ctx, `UPDATE memberships SET role='member' WHERE user_id=$1`, f.human.Principal.ID); err != nil {
					t.Fatal("set original sponsor's member role")
				}
			}
			device, code := f.start()
			f.approve(code)
			previous := r5Issued(t, f.poll(device, "approved"))
			device, code = f.start()
			f.approve(code)
			independent := r5Issued(t, f.poll(device, "approved"))
			confirmer := f.human.Principal.ID
			if name != "sponsor" {
				role := identity.RoleAdmin
				if name == "unrelated-member" {
					role = identity.RoleMember
				}
				u := f.mustUser("reconnector")
				if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, u.ID, tenancy.Org(f.org.ID), string(role)); err != nil {
					t.Fatal("set reconnector role")
				}
				confirmer = u.ID
			}
			cookie, _ := r5Session(t, f, confirmer)
			start := f.do("POST", "/v1/auth/device/start", "", map[string]string{
				"client": "bb-plugin", "label": "Reconnect", "reconnect_connection_id": previous.ID.String(),
			})
			var wire struct {
				Device string `json:"device_code"`
				Human  string `json:"user_code"`
			}
			if start.Code != 200 || json.Unmarshal(start.Body.Bytes(), &wire) != nil || wire.Device == "" || wire.Human == "" {
				t.Fatalf("valid reconnect hint refused: HTTP %d", start.Code)
			}
			page := r5ConsoleRequest(f, "GET", "/console/connect?code="+wire.Human, cookie, "", nil)
			if name == "unrelated-member" {
				if page.Code != 403 {
					t.Fatalf("unrelated member can preview reconnect: HTTP %d", page.Code)
				}
				f.poll(wire.Device, "authorization_pending")
			} else {
				scope := "org:"
				if name == "admin-demoted-before-poll" {
					// The personal scope survives org admin demotion. Only
					// the authority to replace another person's connection is lost.
					scope = "user:" + confirmer.String()
				}
				form := connectFormForScope(t, page, scope)
				if form.Get("supersedes_connection_id") != previous.ID.String() {
					t.Fatal("console confirmation omitted the target connection")
				}
				post := r5ConsoleRequest(f, "POST", "/console/connect", cookie, "", form)
				if post.Code != 200 {
					t.Fatalf("authorized confirmation failed: HTTP %d", post.Code)
				}
				if name == "admin-demoted-before-poll" {
					if _, err := f.pool.Exec(f.ctx, `UPDATE memberships SET role='member' WHERE user_id=$1`, confirmer); err != nil {
						t.Fatal("demote confirmer")
					}
					f.poll(wire.Device, "access_denied")
				} else {
					next := r5Issued(t, f.poll(wire.Device, "approved"))
					if next.ID == previous.ID || next.Revision == previous.Revision {
						t.Fatal("reconnect reused a connection ID or revision")
					}
				}
			}
			_, err := f.ir.Authenticate(f.ctx, identity.NewToken(previous.Token))
			wantRevoked := name == "sponsor" || name == "org-admin"
			if wantRevoked && err != identity.ErrTokenRevoked || !wantRevoked && err != nil {
				t.Fatal("prior credential did not follow authorized reconnect lifecycle")
			}
			if _, err := f.ir.Authenticate(f.ctx, identity.NewToken(independent.Token)); err != nil {
				t.Fatal("reconnect affected an independent connection")
			}
		})
	}
}

func TestIntegrationDeviceRejectsConnectionOverrides(t *testing.T) {
	f := newBBDeviceFixture(t)
	for _, field := range []string{"connection_id", "revision", "supersedes_connection_id"} {
		res := f.do("POST", "/v1/auth/device/start", "", map[string]string{
			"client": "bb-plugin", "label": "Override test", field: uuid.NewString(),
		})
		if res.Code != 400 {
			t.Errorf("client-owned %s accepted: HTTP %d", field, res.Code)
		}
	}
}
