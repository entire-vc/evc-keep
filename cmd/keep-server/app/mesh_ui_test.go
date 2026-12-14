package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/api"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/internal/testutil/meshfake"
	"github.com/entire-vc/evc-keep/pkg/provider"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
)

// fakeKeyLevels stands in for the audit-backed change side, which the server
// does not wire yet. It records every call so a refusal can be shown to have
// reached nothing.
// fakeChangedAfter is the time Change records, far from the seeded one.
var fakeChangedAfter = time.Date(2031, 3, 4, 5, 6, 0, 0, time.UTC)

type fakeKeyLevels struct {
	mu      sync.Mutex
	level   string
	calls   int
	weaken  bool
	changed time.Time
	by      string
}

func (k *fakeKeyLevels) Get(context.Context, uuid.UUID) (api.KeyLevelState, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return api.KeyLevelState{Level: k.level, ChangedAt: k.changed, ChangedBy: k.by}, nil
}

func (k *fakeKeyLevels) Change(_ context.Context, _, _ uuid.UUID, to string, confirm bool) (api.KeyLevelChange, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls++
	if to != "user" && to != "project" && to != "workspace" && to != "organization" {
		return api.KeyLevelChange{}, api.ErrKeyLevelInvalid
	}
	if k.weaken && !confirm {
		return api.KeyLevelChange{}, api.ErrKeyLevelWeakening
	}
	k.level, k.changed, k.by = to, fakeChangedAfter, "actor-after"
	return api.KeyLevelChange{Level: to, Rewrapped: 3, Unchanged: 1, Retired: 2}, nil
}

type uiFixture struct {
	*sessionFixture
	kl *fakeKeyLevels
}

func newUIFixture(t *testing.T) *uiFixture {
	t.Helper()
	return newUIFixtureInput(t, "")
}

// newUIFixtureInput is newUIFixture with input links served at inputOrigin.
func newUIFixtureInput(t *testing.T, inputOrigin string) *uiFixture {
	t.Helper()
	kl := &fakeKeyLevels{level: "user", by: "actor-before", changed: time.Now().Add(-time.Hour)}
	f := newMeshFixtureInput(t, testPool(t), true, inputOrigin, func(d *api.MeshDeps) { d.KeyLevels = kl })
	m := meshfake.New(meshfake.NewKey("k1"))
	t.Cleanup(m.Close)
	ws := uuid.New()
	cn := canary.New()
	b, _ := json.Marshal(map[string]string{"mesh_url": m.URL(), "workspace_id": ws.String(),
		"extension_token": cn.Value(8), "events_endpoint_secret": cn.Value(9), "mode": "extension"})
	if rec := f.post("/mesh/install", f.admin, b, nil); rec.Code != http.StatusOK {
		t.Fatalf("install: %d", rec.Code)
	}
	return &uiFixture{sessionFixture: &sessionFixture{meshFixture: f, mesh: m, ws: ws}, kl: kl}
}

const uiCookie = "keep_mesh_ui"

func (f *uiFixture) get(path string, cookie string, hdr map[string]string, tlsOn bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if tlsOn {
		r.TLS = &tls.ConnectionState{}
	}
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: uiCookie, Value: cookie}) //nolint:gosec // G124: test client cookie, attributes are the server's concern
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	return rec
}

func (f *uiFixture) postForm(path, cookie string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: uiCookie, Value: cookie}) //nolint:gosec // G124: test client cookie, attributes are the server's concern
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	return rec
}

// login exchanges the Mesh context token via POST /mesh/ui/session and returns the cookie.
func (f *uiFixture) login(sub, email string) string {
	f.t.Helper()
	b, _ := json.Marshal(map[string]string{"token": f.token(sub, email)})
	rec := f.post("/mesh/ui/session", "", b, sameOriginJSON)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("login via /mesh/ui/session: %d", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == uiCookie {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteNoneMode || !c.Partitioned || c.Path != "/mesh/ui" {
				f.t.Fatalf("cookie attributes: %+v", c)
			}
			return c.Value
		}
	}
	f.t.Fatal("no screen cookie")
	return ""
}

func (f *uiFixture) grant(sub string, role identity.Role) {
	f.t.Helper()
	var id uuid.UUID
	if err := f.pool.QueryRow(context.Background(), `SELECT id FROM users WHERE org_id=$1 AND external_ref LIKE $2`, f.org.ID, "%:"+meshSub(sub)).Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	if _, err := tenancy.New(f.pool).CreateMembership(context.Background(), f.org.ID, id, tenancy.Org(f.org.ID), string(role)); err != nil {
		f.t.Fatal(err)
	}
}

// directive returns the source list of one CSP directive.
func directive(csp, name string) []string {
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(d)
		if len(f) > 0 && f[0] == name {
			return f[1:]
		}
	}
	return nil
}

func hostOrigin(t *testing.T, raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Scheme + "://" + u.Host
}

func TestMeshUIFrameAncestorsAreOnlyTheInstalledMesh(t *testing.T) {
	f := newUIFixture(t)
	ck := f.login("u1", "u1@example.test")
	want := hostOrigin(t, f.mesh.URL())
	// The request cannot move the policy: hostile headers are ignored.
	hostile := []map[string]string{nil,
		{"Origin": "https://evil.example.test", "Referer": "https://evil.example.test/x"},
		{"X-Forwarded-Host": "evil.example.test", "X-Forwarded-Proto": "https", "Forwarded": "host=evil.example.test"},
		{"Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "cross-site", "Origin": want + ".evil.example.test"}}
	for _, p := range []string{"/mesh/ui/secrets", "/mesh/ui/settings"} {
		for i, h := range hostile {
			rec := f.get(p, ck, h, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s #%d: %d", p, i, rec.Code)
			}
			csp := rec.Header().Get("Content-Security-Policy")
			if got := directive(csp, "frame-ancestors"); len(got) != 1 || got[0] != want {
				t.Fatalf("%s #%d: frame-ancestors = %v, want only %s (csp %q)", p, i, got, want, csp)
			}
			if strings.Contains(csp, "evil") || strings.Contains(csp, "unsafe") || strings.Contains(csp, "*") {
				t.Fatalf("csp is loose: %q", csp)
			}
			if got := directive(csp, "script-src"); len(got) != 1 || got[0] != "'self'" {
				t.Fatalf("script-src = %v", got)
			}
			if rec.Header().Get("X-Frame-Options") != "" {
				t.Fatal("X-Frame-Options would block the Mesh frame")
			}
		}
	}
	// Positive control for the harness: the directive reader sees a planted second origin.
	if got := directive("default-src 'none'; frame-ancestors "+want+" https://evil.example.test", "frame-ancestors"); len(got) != 2 {
		t.Fatal("directive reader is blind")
	}
}

func TestMeshUIRefusesWithoutAValidContext(t *testing.T) {
	f := newUIFixture(t)
	good := f.token("u1", "u1@example.test")
	parts := strings.Split(good, ".")
	other := sign(f.mesh.Key0(0), nil, f.mesh.Valid(uuid.NewString(), meshSub("u1"), "u1@example.test")) // workspace not installed
	noHintCases := map[string]string{                                                                    //nolint:gosec // G101: a URL path, not a credential
		"no token":       "/mesh/ui/secrets",
		"garbage":        "/mesh/ui/secrets?token=x.y.z",
		"uninstalled ws": "/mesh/ui/secrets?token=" + other,
		"settings":       "/mesh/ui/settings",
	}
	for name, p := range noHintCases {
		rec := f.get(p, "", nil, true)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, rec.Code)
		}
		for _, c := range rec.Result().Cookies() {
			t.Errorf("%s: set cookie %s", name, c.Name)
		}
		if strings.Contains(rec.Body.String(), "<table") {
			t.Errorf("%s: secrets table in a refusal", name)
		}
		if !strings.Contains(rec.Body.String(), "<h1>Keep</h1>") {
			t.Errorf("%s: signed-out screen does not say Keep", name)
		}
		anc := directive(rec.Header().Get("Content-Security-Policy"), "frame-ancestors")
		if len(anc) != 1 || anc[0] != "'none'" {
			t.Errorf("%s: frame-ancestors = %v, want 'none'", name, anc)
		}
		if strings.Contains(rec.Body.String(), `data-login="1"`) {
			t.Errorf("%s: signed-out screen unexpectedly set data-login=1", name)
		}
	}
	// Backwards-compatible Mesh v1 ?token= mounts expose ONLY the installed workspace framing origin
	// for postMessage -> POST /mesh/ui/session; they never authenticate or issue cookies on GET.
	v1HintCases := map[string]string{ //nolint:gosec // G101: a URL path, not a credential
		"query token": "/mesh/ui/secrets?token=" + url.QueryEscape(good),
		"foreign key": "/mesh/ui/secrets?token=" + sign(meshfake.NewKey("k1"), nil, f.mesh.Valid(f.ws.String(), meshSub("u1"), "u1@example.test")),
		"alg none":    "/mesh/ui/secrets?token=" + parts[0] + "." + parts[1] + ".",
	}
	for name, p := range v1HintCases {
		rec := f.get(p, "", nil, true)
		if rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s: status=%d cookies=%d, want 401 and 0 cookies", name, rec.Code, len(rec.Result().Cookies()))
		}
		if strings.Contains(rec.Body.String(), "<table") {
			t.Errorf("%s: secrets table in a refusal", name)
		}
		anc := directive(rec.Header().Get("Content-Security-Policy"), "frame-ancestors")
		if len(anc) != 1 || anc[0] != hostOrigin(t, f.mesh.URL()) {
			t.Errorf("%s: frame-ancestors = %v, want %s", name, anc, hostOrigin(t, f.mesh.URL()))
		}
		if !strings.Contains(rec.Body.String(), `data-login="1"`) {
			t.Errorf("%s: missing data-login=1 for postMessage login", name)
		}
	}
	// An installed workspace hint permits Mesh framing for postMessage -> POST /mesh/ui/session, without signing in.
	hinted := f.get("/mesh/ui/secrets?workspace="+f.ws.String(), "", nil, true)
	if hinted.Code != http.StatusUnauthorized || len(hinted.Result().Cookies()) != 0 {
		t.Fatalf("workspace hint without cookie: status=%d cookies=%d", hinted.Code, len(hinted.Result().Cookies()))
	}
	if anc := directive(hinted.Header().Get("Content-Security-Policy"), "frame-ancestors"); len(anc) != 1 || anc[0] != hostOrigin(t, f.mesh.URL()) {
		t.Fatalf("workspace hint frame-ancestors = %v, want %s", anc, hostOrigin(t, f.mesh.URL()))
	}
	if !strings.Contains(hinted.Body.String(), `data-login="1"`) {
		t.Fatal("workspace hint missing data-login=1 for postMessage login")
	}
	// Cookies that are not this screen's session: a random one and the console's.
	if rec := f.get("/mesh/ui/secrets", "not-a-session-handle-0000", nil, true); rec.Code != http.StatusUnauthorized {
		t.Errorf("forged cookie: %d", rec.Code)
	}
	console := sessionCookie(f.signIn(good))
	if rec := f.get("/mesh/ui/secrets", console.Value+"x", nil, true); rec.Code != http.StatusUnauthorized {
		t.Errorf("tampered handle: %d", rec.Code)
	}
	// Positive control: exchange via POST /mesh/ui/session sets the cookie and opens the secrets screen.
	ck := f.login("u1", "u1@example.test")
	if rec := f.get("/mesh/ui/secrets", ck, nil, true); rec.Code != http.StatusOK {
		t.Fatalf("session exchange cookie refused on /mesh/ui/secrets: %d", rec.Code)
	}
	// Existing session receiving a v1 ?token= iframe URL drops ?token= via 303 while keeping installed frame-ancestors.
	if rec := f.get("/mesh/ui/secrets?token="+url.QueryEscape(good), ck, nil, true); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/mesh/ui/secrets" {
		t.Fatalf("authed ?token= status=%d location=%q, want 303 /mesh/ui/secrets", rec.Code, rec.Header().Get("Location"))
	} else if anc := directive(rec.Header().Get("Content-Security-Policy"), "frame-ancestors"); len(anc) != 1 || anc[0] != hostOrigin(t, f.mesh.URL()) {
		t.Fatalf("authed ?token= frame-ancestors = %v, want %s", anc, hostOrigin(t, f.mesh.URL()))
	}
	// A session handle that came from the agent kind, not a person, is no session of this screen.
	if f.count(`SELECT count(*) FROM users WHERE external_ref LIKE 'mesh:%' AND org_id=$1`, f.org.ID) != 1 {
		t.Fatal("refusals created users")
	}
}

func TestMeshUISessionRouteRefusesForeignOriginAndPlainHTTP(t *testing.T) {
	f := newUIFixture(t)
	body, _ := json.Marshal(map[string]string{"token": f.token("u1", "u1@example.test")})
	ok := map[string]string{"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
	if rec := f.post("/mesh/ui/session", "", body, ok); rec.Code != http.StatusOK {
		t.Fatalf("same-origin JSON refused: %d", rec.Code)
	}
	for name, h := range map[string]map[string]string{
		"cross-site":     {"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
		"foreign Origin": {"Origin": "https://evil.example.test", "Content-Type": "application/json"},
		"form post":      {"Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"},
		"no headers":     {"Content-Type": "application/json"},
	} {
		rec := f.post("/mesh/ui/session", "", body, h)
		if rec.Code != http.StatusForbidden || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: %d cookies=%d", name, rec.Code, len(rec.Result().Cookies()))
		}
	}
	if rec := f.send("/mesh/ui/session", "", body, ok, false); rec.Code != http.StatusNotFound {
		t.Errorf("plain HTTP: %d", rec.Code)
	}
	if rec := f.post("/mesh/ui/session", "", []byte(`{"token":"x.y.z"}`), ok); rec.Code != http.StatusUnauthorized {
		t.Errorf("bad token: %d", rec.Code)
	}
	if rec := f.post("/mesh/ui/session", "", []byte(`{"token":"`+f.token("u1", "u1@example.test")+`","extra":1}`), ok); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", rec.Code)
	}
}

func TestMeshUIAbsentWhenExtensionOffOrPlainHTTP(t *testing.T) {
	f := newUIFixture(t)
	if rec := f.get("/mesh/ui/secrets", "", nil, false); rec.Code != http.StatusNotFound {
		t.Fatalf("plain HTTP served the screen: %d", rec.Code)
	}
	off := newMeshFixture(t, false)
	for _, p := range []string{"/mesh/ui/secrets", "/mesh/ui/settings", "/mesh/ui/app.js", "/mesh/ui/app.css", "/mesh/ui/fonts/inter-latin-400-normal.woff2"} {
		if rec := (&uiFixture{sessionFixture: &sessionFixture{meshFixture: off}}).get(p, "", nil, true); rec.Code != http.StatusNotFound {
			t.Fatalf("%s exists with the extension off: %d", p, rec.Code)
		}
	}
}

// seedSecret registers a secret whose value really sits sealed in the store,
// so a leak has something to leak. It returns the catalog id and the version.
func (f *uiFixture) seedSecret(name string, value string) (uuid.UUID, string) {
	f.t.Helper()
	ctx := context.Background()
	local := f.local
	cat := catalog.New(f.pool)
	org := tenancy.Org(f.org.ID)
	storeID, err := cat.ResolveStore(ctx, f.org.ID, []tenancy.Scope{org})
	if err != nil { // the first secret of the org: bind a store
		st, err := cat.CreateStore(ctx, f.org.ID, "builtin", "ui-store", org)
		if err != nil {
			f.t.Fatal(err)
		}
		if _, err := cat.CreateStoreBinding(ctx, f.org.ID, org, st.ID); err != nil {
			f.t.Fatal(err)
		}
		storeID = st.ID
	}
	ref, err := cat.CreateRef(ctx, catalog.CreateRefInput{Org: f.org.ID, Scope: org, Name: name, Class: "api_token", Type: "token", ProviderRef: "builtin://default/" + name, StoreID: storeID})
	if err != nil {
		f.t.Fatal(err)
	}
	meta, err := local.Provider(f.org.ID.String(), "", "", "").Write(ctx, provider.Ref{Path: "builtin://default/" + name}, secret.New([]byte(value)))
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := cat.AddVersion(ctx, f.org.ID, ref.ID, meta.Version, "kfp1:k1:ABCDEFGHIJKLMNOP", len(value)); err != nil {
		f.t.Fatal(err)
	}
	return ref.ID, meta.Version
}

// seedCarrier records that host holds version of the secret at path, in
// state (registered, stale or unknown), as a runner's report would.
func (f *uiFixture) seedCarrier(id uuid.UUID, version, host, path, state string) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO carriers(org_id,id,secret_id,version,host,target_kind,target_path,consumer,last_fp,state,last_verified_at)
 VALUES($1,$2,$3,$4,$5,'file',$6,'api.service',$7,$8,now())`, f.org.ID, uuid.New(), id, version, host, path, "kfp1:k1:abcdefghijklmnop", state); err != nil {
		f.t.Fatal(err)
	}
}

func TestMeshUIListsOnlyTheClosedFieldsAndNeverTheValue(t *testing.T) {
	f := newUIFixture(t)
	cn := canary.New()
	if !cn.In("x"+cn.Value(1)) || !cn.In(strings.ToUpper(cn.Value(1))) {
		t.Fatal("canary detector is blind")
	}
	f.seedSecret("deploy-token", cn.Value(1))
	f.seedSecret("<script>hostile</script>", cn.Value(2))
	f.seedSecret("db-password", cn.Value(2))
	ck := f.login("viewer", "viewer@example.test")
	// A person with no role at the org sees nothing, whatever the table holds.
	if rec := f.get("/mesh/ui/secrets", ck, nil, true); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "deploy-token") {
		t.Fatalf("a person with no role saw the catalog: %d", rec.Code)
	}
	f.grant("viewer", identity.RoleViewer)

	surfaces := map[string]*httptest.ResponseRecorder{}
	for name, p := range map[string]string{ //nolint:gosec // G101: URL paths, not credentials
		"secrets": "/mesh/ui/secrets", "filtered": "/mesh/ui/secrets?q=deploy", "class": "/mesh/ui/secrets?class=api_token",
		"nomatch": "/mesh/ui/secrets?q=zzz", "settings": "/mesh/ui/settings", "js": "/mesh/ui/app.js", "css": "/mesh/ui/app.css",
	} {
		surfaces[name] = f.get(p, ck, nil, true)
		if surfaces[name].Code != http.StatusOK {
			t.Fatalf("%s: %d", name, surfaces[name].Code)
		}
	}
	page := surfaces["secrets"].Body.String()
	for _, w := range []string{"deploy-token", "db-password", "kfp1:k1:ABCDEFGHIJKLMNOP", "api_token"} {
		if !strings.Contains(page, w) {
			t.Fatalf("closed field %q missing from the list", w)
		}
	}
	if strings.Contains(surfaces["filtered"].Body.String(), "db-password") || !strings.Contains(surfaces["filtered"].Body.String(), "deploy-token") {
		t.Fatal("the name filter does not filter")
	}
	if !strings.Contains(surfaces["nomatch"].Body.String(), "No secret matches") {
		t.Fatal("empty filter state missing")
	}
	// The raw form of a hostile name is escaped, not interpreted.
	if !strings.Contains(page, "&lt;script&gt;hostile") || strings.Contains(page, "<script>hostile") {
		t.Fatal("a hostile secret name is not escaped on the list")
	}
	for name, rec := range surfaces {
		all := rec.Body.String()
		for k, v := range rec.Header() {
			all += "\n" + k + ": " + strings.Join(v, ",")
		}
		if cn.In(all) {
			t.Fatalf("canary on the %s surface", name)
		}
		if name != "js" && name != "css" && strings.Contains(all, "<script>") {
			t.Fatalf("inline script on %s", name)
		}
	}
	if cn.In(f.logbuf.String()) {
		t.Fatal("canary in the log")
	}
	if f.logbuf.Len() == 0 {
		t.Fatal("logger captured nothing; the log check proves nothing")
	}
	// The stored session holds a hash, not the cookie handle.
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM console_sessions t WHERE row_to_json(t)::text LIKE '%'||$1||'%'`, ck).Scan(&n); err != nil || n != 0 {
		t.Fatalf("session handle stored in the clear (%v, %d)", err, n)
	}
}

// The Secrets list and the page of one secret on the real store: values sealed
// by the builtin provider, carriers in their table. No value reaches a page,
// a header or the log, and a secret of another organization, an unknown id and
// a secret the person holds no role for give one and the same 404.
func TestMeshUISecretPageLeakOnRealStore(t *testing.T) {
	f := newUIFixture(t)
	cn := canary.New()
	if !cn.In("x"+cn.Value(1)) || !cn.In(strings.ToUpper(cn.Value(2))) {
		t.Fatal("canary detector is blind")
	}
	token, tokenV := f.seedSecret("deploy-token", cn.Value(1))
	db, dbV := f.seedSecret("db-password", cn.Value(2))
	f.seedCarrier(token, tokenV, "web-1.example.test", "/etc/app/token", "registered")
	f.seedCarrier(token, tokenV, "web-2.example.test", "/etc/app/token", "unknown")
	f.seedCarrier(db, dbV, "db-1.example.test", "/etc/app/db.env", "stale")

	// A secret of another organization, by id.
	ctx := context.Background()
	other, err := tenancy.New(f.pool).CreateOrganization(ctx, t.Name()+"-other", "")
	if err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(f.pool)
	st, err := cat.CreateStore(ctx, other.ID, "builtin", "other-store", tenancy.Org(other.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.CreateStoreBinding(ctx, other.ID, tenancy.Org(other.ID), st.ID); err != nil {
		t.Fatal(err)
	}
	foreign, err := cat.CreateRef(ctx, catalog.CreateRefInput{Org: other.ID, Scope: tenancy.Org(other.ID), Name: "foreign-token", Class: "api_token", Type: "token", ProviderRef: "builtin://default/foreign-token", StoreID: st.ID})
	if err != nil {
		t.Fatal(err)
	}

	// A personal secret of another person in the same organization.
	otherUser, err := tenancy.New(f.pool).CreateUser(ctx, f.org.ID, "other@example.test")
	if err != nil {
		t.Fatal(err)
	}
	personal := tenancy.Scope{Level: tenancy.LevelUser, ID: otherUser.ID}
	pst, err := cat.CreateStore(ctx, f.org.ID, "builtin", "other-personal", personal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.CreateStoreBinding(ctx, f.org.ID, personal, pst.ID); err != nil {
		t.Fatal(err)
	}
	theirs, err := cat.CreateRef(ctx, catalog.CreateRefInput{Org: f.org.ID, Scope: personal, Name: "their-token", Class: "api_token", Type: "token", ProviderRef: "builtin://default/their-token", StoreID: pst.ID})
	if err != nil {
		t.Fatal(err)
	}

	nobody := f.login("nobody", "nobody@example.test")
	ck := f.login("viewer", "viewer@example.test")
	f.grant("viewer", identity.RoleViewer)

	surfaces := map[string]*httptest.ResponseRecorder{}
	for name, p := range map[string]string{
		"list": "/mesh/ui/secrets", "attention": "/mesh/ui/secrets?state=attention", "by-state": "/mesh/ui/secrets?sort=state",
		"token": "/mesh/ui/secrets/" + token.String(), "db": "/mesh/ui/secrets/" + db.String(),
	} {
		surfaces[name] = f.get(p, ck, nil, true)
		if surfaces[name].Code != http.StatusOK {
			t.Fatalf("%s: %d", name, surfaces[name].Code)
		}
	}
	missing := map[string]*httptest.ResponseRecorder{
		"unknown":    f.get("/mesh/ui/secrets/"+uuid.NewString(), ck, nil, true),
		"foreign":    f.get("/mesh/ui/secrets/"+foreign.ID.String(), ck, nil, true),
		"other-user": f.get("/mesh/ui/secrets/"+theirs.ID.String(), ck, nil, true),
		"malformed":  f.get("/mesh/ui/secrets/not-an-id", ck, nil, true),
		"no-role":    f.get("/mesh/ui/secrets/"+token.String(), nobody, nil, true),
	}
	for name, rec := range missing {
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "Secret not found") {
			t.Fatalf("%s: %d, want the not-found page", name, rec.Code)
		}
		if rec.Body.String() != missing["unknown"].Body.String() {
			t.Fatalf("%s: the 404 differs from the one for an unknown id", name)
		}
		for _, hdr := range []string{"Content-Security-Policy", "Content-Type", "Cache-Control"} {
			if rec.Header().Get(hdr) != missing["unknown"].Header().Get(hdr) {
				t.Fatalf("%s: header %s differs from the one for an unknown id", name, hdr)
			}
		}
		surfaces["404-"+name] = rec
	}
	for name, rec := range missing {
		if strings.Contains(rec.Body.String(), "foreign-token") || strings.Contains(rec.Body.String(), "their-token") {
			t.Fatalf("the %s 404 names a secret", name)
		}
	}
	// Positive control: the viewer does read an org secret, so the 404s above
	// are about the id, not a broken session.
	if !strings.Contains(surfaces["token"].Body.String(), "deploy") {
		t.Fatal("the viewer cannot read an org secret; the 404 checks prove nothing")
	}

	list := surfaces["list"].Body.String()
	for _, w := range []string{"deploy-token", "db-password", "1 / 2", "0 / 1", "/mesh/ui/secrets/" + token.String(), "Need attention"} {
		if !strings.Contains(list, w) {
			t.Fatalf("list lacks %q", w)
		}
	}
	// Names, hosts and paths carry <wbr> break points; the text is read without them.
	page := strings.ReplaceAll(surfaces["token"].Body.String(), "<wbr>", "")
	for _, w := range []string{"<h1>deploy-token</h1>", "web-1.example.test", "web-2.example.test", "/etc/app/token", "In sync", "Not verified",
		"kfp1:k1:ABCDEFGHIJKLMNOP", tokenV, "ui-store"} {
		if !strings.Contains(page, w) {
			t.Fatalf("secret page lacks %q", w)
		}
	}
	dbPage := strings.ReplaceAll(surfaces["db"].Body.String(), "<wbr>", "")
	// The db carrier is registered at the current version and its last check
	// saw a fingerprint of no version: drift, never an old version it holds.
	cur := dbV // drawn as the page draws a version: a bare number gets a v
	if strings.Trim(dbV, "0123456789") == "" {
		cur = "v" + dbV
	}
	for _, w := range []string{"Drift · not " + cur, "1 of 1 carriers are not on the current version (" + cur + ").",
		"no longer matches " + cur + " by fingerprint.", "keep deploy db-password"} {
		if !strings.Contains(dbPage, w) {
			t.Fatalf("drifted secret page lacks %q", w)
		}
	}
	if strings.Contains(dbPage, "old version") || strings.Contains(dbPage, "holds "+cur) {
		t.Fatal("drifted secret page names a version the carrier does not hold")
	}
	for name, rec := range surfaces {
		all := rec.Body.String()
		for k, v := range rec.Header() {
			all += "\n" + k + ": " + strings.Join(v, ",")
		}
		if cn.In(all) {
			t.Fatalf("canary on the %s surface", name)
		}
		if strings.Contains(all, "<script>") {
			t.Fatalf("inline script on %s", name)
		}
	}
	if f.logbuf.Len() == 0 {
		t.Fatal("logger captured nothing; the log check proves nothing")
	}
	if cn.In(f.logbuf.String()) {
		t.Fatal("canary in the log")
	}
}

func TestMeshUIKeyLevelSettings(t *testing.T) {
	f := newUIFixture(t)
	member := f.login("member", "m@example.test")
	f.grant("member", identity.RoleMember)
	admin := f.login("boss", "b@example.test")
	f.grant("boss", identity.RoleAdmin)

	csrfOf := func(body string) string {
		const mark = `name="csrf" value="`
		i := strings.Index(body, mark)
		if i < 0 {
			return ""
		}
		rest := body[i+len(mark):]
		return rest[:strings.Index(rest, `"`)]
	}
	form := func(csrf, level string, confirm bool) url.Values {
		v := url.Values{"csrf": {csrf}, "level": {level}}
		if confirm {
			v.Set("confirm_weakening", "yes")
		}
		return v
	}
	// A member reads the level and gets no form.
	mp := f.get("/mesh/ui/settings", member, nil, true)
	if mp.Code != http.StatusOK || !strings.Contains(mp.Body.String(), "<strong>user</strong>") || strings.Contains(mp.Body.String(), "<form") {
		t.Fatalf("member page: %d form=%v", mp.Code, strings.Contains(mp.Body.String(), "<form"))
	}
	ap := f.get("/mesh/ui/settings", admin, nil, true)
	csrf := csrfOf(ap.Body.String())
	if csrf == "" {
		t.Fatal("admin gets no form")
	}
	// The member has a valid session and CSRF token: only the role refuses.
	memberCSRF, err := identity.NewRepo(f.pool).LookupSession(context.Background(), member)
	if err != nil || memberCSRF.CSRF == "" {
		t.Fatalf("member session: %v", err)
	}
	// Refusals that must not reach the change.
	f.kl.weaken = true
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"member":       f.postForm("/mesh/ui/settings/key-level", member, form(memberCSRF.CSRF, "organization", true), nil),
		"no csrf":      f.postForm("/mesh/ui/settings/key-level", admin, form("", "organization", true), nil),
		"wrong csrf":   f.postForm("/mesh/ui/settings/key-level", admin, form("x"+csrf, "organization", true), nil),
		"member csrf":  f.postForm("/mesh/ui/settings/key-level", admin, form(csrfOf(mp.Body.String()), "organization", true), nil),
		"foreign site": f.postForm("/mesh/ui/settings/key-level", admin, form(csrf, "organization", true), map[string]string{"Sec-Fetch-Site": "cross-site"}),
		"foreign orig": f.postForm("/mesh/ui/settings/key-level", admin, form(csrf, "organization", true), map[string]string{"Origin": "https://evil.example.test"}),
		"no session":   f.postForm("/mesh/ui/settings/key-level", "", form(csrf, "organization", true), nil),
	} {
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}
	if f.kl.calls != 0 {
		t.Fatalf("a refused request reached the change (%d calls)", f.kl.calls)
	}
	// Weakening needs its own confirmation; a bad level is refused.
	if rec := f.postForm("/mesh/ui/settings/key-level", admin, form(csrf, "organization", false), nil); rec.Code != http.StatusConflict || f.kl.level != "user" {
		t.Fatalf("unconfirmed weakening: %d level=%s", rec.Code, f.kl.level)
	}
	if rec := f.postForm("/mesh/ui/settings/key-level", admin, form(csrf, "everyone", true), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid level: %d", rec.Code)
	}
	rec := f.postForm("/mesh/ui/settings/key-level", admin, form(csrf, "organization", true), nil)
	if rec.Code != http.StatusOK || f.kl.level != "organization" || !strings.Contains(rec.Body.String(), "Re-wrapped 3, unchanged 1, retired 2") {
		t.Fatalf("confirmed change: %d level=%s", rec.Code, f.kl.level)
	}
	if body := rec.Body.String(); !strings.Contains(body, "actor-after") || strings.Contains(body, "actor-before") {
		t.Fatal("the success page shows the previous change's actor, not the new one")
	}
	// The time must be the new change's, not the one read before it.
	if body := rec.Body.String(); !strings.Contains(body, "2031-03-04 05:06 UTC") || strings.Contains(body, time.Now().Add(-time.Hour).UTC().Format("2006-01-02 15:04")+" UTC") {
		t.Fatal("the success page shows the previous change's time, not the new one")
	}
	if !strings.Contains(rec.Body.String(), `data-toast="Key level changed to organization"`) {
		t.Fatal("success toast missing")
	}
}

// readOnlyLevels hides the change side of a key-level service.
type readOnlyLevels struct{ api.KeyLevelService }

func TestMeshUIKeyLevelReadOnlyWhenChangeIsNotWired(t *testing.T) {
	f := newMeshFixtureOn(t, testPool(t), true, func(d *api.MeshDeps) { d.KeyLevels = readOnlyLevels{d.KeyLevels} })
	m := meshfake.New(meshfake.NewKey("k1"))
	t.Cleanup(m.Close)
	ws := uuid.New()
	b, _ := json.Marshal(map[string]string{"mesh_url": m.URL(), "workspace_id": ws.String(), "extension_token": canary.New().Value(1), "events_endpoint_secret": canary.New().Value(2), "mode": "extension"})
	if rec := f.post("/mesh/install", f.admin, b, nil); rec.Code != http.StatusOK {
		t.Fatalf("install: %d", rec.Code)
	}
	u := &uiFixture{sessionFixture: &sessionFixture{meshFixture: f, mesh: m, ws: ws}}
	ck := u.login("boss", "b@example.test")
	u.grant("boss", identity.RoleAdmin)
	rec := u.get("/mesh/ui/settings", ck, nil, true)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<form") || !strings.Contains(rec.Body.String(), "<strong>user</strong>") {
		t.Fatalf("read-only page: %d", rec.Code)
	}
	_, err := f.pool.Exec(context.Background(), `INSERT INTO keep_org_key_level(org_id, level, updated_by) VALUES ($1,'project','actor-9')`, f.org.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	if rec := u.get("/mesh/ui/settings", ck, nil, true); !strings.Contains(rec.Body.String(), "<strong>project</strong>") || !strings.Contains(rec.Body.String(), "actor-9") {
		t.Fatal("persisted level not shown")
	}
}

// Production wiring: an admin changes the level through the page, and the
// request and the outcome land in the audit journal.
func TestMeshUIKeyLevelChangeWiredInProduction(t *testing.T) {
	f := newMeshFixtureOn(t, testPool(t), true)
	m := meshfake.New(meshfake.NewKey("k1"))
	t.Cleanup(m.Close)
	ws := uuid.New()
	b, _ := json.Marshal(map[string]string{"mesh_url": m.URL(), "workspace_id": ws.String(), "extension_token": canary.New().Value(1), "events_endpoint_secret": canary.New().Value(2), "mode": "extension"})
	if rec := f.post("/mesh/install", f.admin, b, nil); rec.Code != http.StatusOK {
		t.Fatalf("install: %d", rec.Code)
	}
	u := &uiFixture{sessionFixture: &sessionFixture{meshFixture: f, mesh: m, ws: ws}}
	ck := u.login("boss", "b@example.test")
	u.grant("boss", identity.RoleAdmin)
	sess, err := identity.NewRepo(f.pool).LookupSession(context.Background(), ck)
	if err != nil || sess.CSRF == "" {
		t.Fatalf("session: %v", err)
	}
	// A canary secret sealed at the default level (user).
	c := canary.New()
	seedSecret(t, f, c.Value(1))
	type sealed struct{ ct, dek []byte }
	snap := func() map[string]sealed {
		rows, err := f.pool.Query(context.Background(), `SELECT secret_id || '/' || version, ciphertext, wrapped_dek FROM keep_envelope WHERE store_org = $1`, f.org.ID.String())
		if err != nil {
			t.Fatalf("read envelopes: %v", err)
		}
		defer rows.Close()
		out := map[string]sealed{}
		for rows.Next() {
			var k string
			var e sealed
			if err := rows.Scan(&k, &e.ct, &e.dek); err != nil {
				t.Fatal("scan envelope")
			}
			out[k] = e
		}
		return out
	}
	before := snap()
	if len(before) < 1 {
		t.Fatal("no sealed row to observe")
	}
	form := url.Values{"csrf": {sess.CSRF}, "level": {"organization"}, "confirm_weakening": {"yes"}}
	rec := u.postForm("/mesh/ui/settings/key-level", ck, form, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Key level changed to organization") {
		t.Fatalf("change: %d", rec.Code)
	}
	if got := strings.Join(actionsOf(t, f), ","); got != "org.key_level.requested,org.key_level.changed" {
		t.Fatalf("journal actions = %s", got)
	}
	if lvl := keyLevelOf(t, f); lvl != "organization" {
		t.Fatalf("level = %s", lvl)
	}
	// The data key is re-wrapped under the new key; the ciphertext is untouched.
	after := snap()
	rewrapped := 0
	for k, e := range before {
		n, ok := after[k]
		if !ok || !bytes.Equal(e.ct, n.ct) {
			t.Fatal("ciphertext changed or a sealed row vanished")
		}
		if !bytes.Equal(e.dek, n.dek) {
			rewrapped++
		}
	}
	if rewrapped < 1 {
		t.Fatal("no wrapped data key was re-wrapped")
	}
	// The actor is the session's user, in the journal and in the level record.
	var requested, changed int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE action = 'org.key_level.requested'), count(*) FILTER (WHERE action = 'org.key_level.changed') FROM audit_records WHERE org_id = $1 AND actor_type = 'user' AND actor_id = $2`, f.org.ID, sess.Principal.ID.String()).Scan(&requested, &changed); err != nil || requested != 1 || changed != 1 {
		t.Fatalf("journal actor: requested=%d changed=%d err=%v", requested, changed, err)
	}
	var by string
	if err := f.pool.QueryRow(context.Background(), `SELECT updated_by FROM keep_org_key_level WHERE org_id = $1`, f.org.ID.String()).Scan(&by); err != nil || by != sess.Principal.ID.String() {
		t.Fatalf("level changed by %q err=%v", by, err)
	}
	// No value on any outward surface: page, log, journal.
	var dump strings.Builder
	dump.WriteString(rec.Body.String())
	dump.WriteString(f.logbuf.String())
	rows, err := f.pool.Query(context.Background(), `SELECT to_jsonb(a)::text FROM audit_records a WHERE org_id = $1`, f.org.ID)
	if err != nil {
		t.Fatalf("dump journal: %v", err)
	}
	for rows.Next() {
		var j string
		if err := rows.Scan(&j); err != nil {
			t.Fatal("scan journal")
		}
		dump.WriteString(j)
	}
	rows.Close()
	if !strings.Contains(dump.String(), "org.key_level.changed") || !c.In(dump.String()+c.Value(1)) {
		t.Fatal("positive control failed: dump misses the journal or the scan is blind")
	}
	if c.In(dump.String()) {
		t.Fatal("canary reached the page, the log or the journal")
	}
}

func TestMeshUIKeyLevelRequiresAAL2WhenRequire2FAEnabled(t *testing.T) {
	f := newUIFixture(t)
	admin := f.login("boss", "b@example.test")
	f.grant("boss", identity.RoleAdmin)

	ir := identity.NewRepo(f.pool)
	if err := ir.SetRequire2FA(context.Background(), f.org.ID, true, "test"); err != nil {
		t.Fatalf("SetRequire2FA: %v", err)
	}
	sess, err := ir.LookupSession(context.Background(), admin)
	if err != nil {
		t.Fatalf("LookupSession: %v", err)
	}
	f.kl.weaken = true
	form := url.Values{"csrf": {sess.CSRF}, "level": {"organization"}, "confirm_weakening": {"yes"}}
	rec := f.postForm("/mesh/ui/settings/key-level", admin, form, nil)
	if rec.Code != http.StatusForbidden || f.kl.calls != 0 || f.kl.level != "user" {
		t.Fatalf("AAL1 under console_require_2fa: code=%d calls=%d level=%s, want 403/0/user", rec.Code, f.kl.calls, f.kl.level)
	}

	raisedCookie, raisedSess, err := ir.RaiseSession(context.Background(), admin, identity.MethodTOTP)
	if err != nil {
		t.Fatalf("RaiseSession: %v", err)
	}
	form.Set("csrf", raisedSess.CSRF)
	okRec := f.postForm("/mesh/ui/settings/key-level", raisedCookie, form, nil)
	if okRec.Code != http.StatusOK || f.kl.level != "organization" {
		t.Fatalf("AAL2 under console_require_2fa: code=%d level=%s, want 200/organization", okRec.Code, f.kl.level)
	}
}

func TestMeshUISessionPreauthRateLimit(t *testing.T) {
	f := newMeshFixtureOn(t, testPool(t), true, tightLimits)
	m := meshfake.New(meshfake.NewKey("k1"))
	t.Cleanup(m.Close)
	ws := uuid.New()
	b, _ := json.Marshal(map[string]string{"mesh_url": m.URL(), "workspace_id": ws.String(),
		"extension_token": canary.New().Value(1), "events_endpoint_secret": canary.New().Value(2), "mode": "extension"})
	if rec := f.post("/mesh/install", f.admin, b, nil); rec.Code != http.StatusOK {
		t.Fatalf("install: %d", rec.Code)
	}
	uf := &uiFixture{sessionFixture: &sessionFixture{meshFixture: f, mesh: m, ws: ws}}
	uf.peer = attackerPeer
	badBody := []byte(`{"token":"x.y.z"}`)
	for i, want := range []int{http.StatusUnauthorized, http.StatusUnauthorized, http.StatusTooManyRequests} {
		rec := uf.post("/mesh/ui/session", "", badBody, sameOriginJSON)
		if rec.Code != want {
			t.Fatalf("bad /mesh/ui/session #%d: code=%d, want %d", i+1, rec.Code, want)
		}
		if want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
			t.Fatal("429 response missing Retry-After")
		}
	}
	uf.peer = meshPeer
	for i := 0; i < 3; i++ {
		goodBody, _ := json.Marshal(map[string]string{"token": uf.token("u1", "u1@example.test")})
		if rec := uf.post("/mesh/ui/session", "", goodBody, sameOriginJSON); rec.Code != http.StatusOK {
			t.Fatalf("valid /mesh/ui/session #%d over budget=2: code=%d", i+1, rec.Code)
		}
	}
}
