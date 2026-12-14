package security

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/api"
	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/builtin"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"
)

const consoleTestOrigin = "https://keep.example.test"

var consoleRecoveryPattern = regexp.MustCompile(`\b[a-z2-7]{4}(?:-[a-z2-7]{4}){3}\b`)
var consoleURIPattern = regexp.MustCompile(`otpauth://[^\s<>"']+`)
var consoleFormActionPattern = regexp.MustCompile(`(?is)<form\b[^>]*\baction\s*=\s*["']([^"']+)["']`)

type consoleApproval struct {
	id      uuid.UUID
	binding string
}

func (a consoleApproval) path() string { return "/console/approvals/" + a.id.String() }

type console2FAFixture struct {
	ctx                              context.Context
	w                                world
	svc                              *deployment.Repo
	vault                            *builtin.TOTPVault
	alerts                           api.ConsoleAlertChannels
	router                           http.Handler
	logs                             bytes.Buffer
	dataDir                          string
	dataRoot                         *os.Root
	runner                           uuid.UUID
	userToken, agentToken, tokenPath string
	sensitive                        []string
}

func newConsole2FAFixture(t *testing.T) *console2FAFixture {
	t.Helper()
	// This criterion must not silently pass without persistence.
	if os.Getenv("KEEP_DATABASE_URL") == "" {
		t.Fatal("console 2FA criterion requires KEEP_DATABASE_URL")
	}
	f := &console2FAFixture{ctx: context.Background(), w: newWorld(t, attackDB(t)), dataDir: t.TempDir()}
	var err error
	f.dataRoot, err = os.OpenRoot(f.dataDir)
	if err != nil {
		t.Fatal("open fixture data root")
	}
	t.Cleanup(func() { _ = f.dataRoot.Close() })
	f.w.setMembership(t, "org:"+f.w.org.String(), "admin")
	// Deploy is an implicit default; agent_grants accepts rotate/create_ref only.
	f.userToken = f.w.issue(t, identity.KindUser, nil).Token
	f.agentToken = f.w.issue(t, identity.KindAgent, nil).Token
	f.sensitive = []string{f.userToken, f.agentToken}
	f.tokenPath = filepath.Join(t.TempDir(), "sponsor-token")
	if err := os.WriteFile(f.tokenPath, []byte(f.userToken), 0600); err != nil {
		t.Fatal("write token fixture")
	}
	root := make([]byte, 32)
	if _, err := rand.Read(root); err != nil {
		t.Fatal("generate local root")
	}
	rootPath := filepath.Join(f.dataDir, "root.key")
	if err := os.WriteFile(rootPath, []byte(base64.StdEncoding.EncodeToString(root)), 0600); err != nil {
		t.Fatal("write local root")
	}
	clear(root)
	// Read back the fixture's config instead of scanning a disconnected file.
	configPath := filepath.Join(f.dataDir, "config.json")
	config, err := json.Marshal(struct {
		Root string `json:"root"`
	}{rootPath})
	if err != nil || os.WriteFile(configPath, config, 0600) != nil {
		t.Fatal("write fixture config")
	}
	config, err = f.dataRoot.ReadFile("config.json")
	var cfg struct {
		Root string `json:"root"`
	}
	if err != nil || json.Unmarshal(config, &cfg) != nil {
		t.Fatal("read fixture config")
	}
	logFile, err := os.OpenFile(filepath.Join(f.dataDir, "server.log"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("open log capture")
	}
	t.Cleanup(func() { _ = logFile.Close() })
	logger := obs.New(io.MultiWriter(&f.logs, logFile))
	local, err := builtin.OpenLocal(f.w.db, cfg.Root, logger, func(e builtin.KeyEvent) {
		logger.Info("key event", slog.String("action", e.Action))
	})
	if err != nil {
		t.Fatal("open real local backend")
	}
	f.vault = local.TOTPVault()
	f.alerts = local.AlertChannels()
	f.svc = deployment.NewRepo(f.w.db, audit.NewJournal(f.w.db).WithLogger(logger))
	f.router = console2FAContractRouter(t, logger, f)
	f.seedCatalog(t)
	return f
}

func console2FAContractRouter(t *testing.T, log *slog.Logger, f *console2FAFixture) http.Handler {
	t.Helper()
	return api.NewRouter(log, f.w.db, api.Deps{Identity: f.w.repo, Deployments: f.svc, Approvals: f.svc, ConsoleTOTP: f.vault, ConsoleAlerts: f.alerts, PublicURL: consoleTestOrigin})
}

func (f *console2FAFixture) seedCatalog(t *testing.T) {
	t.Helper()
	store, secret, version := mustID(t), mustID(t), mustID(t)
	f.runner = mustID(t)
	exec(t, f.w.db, `INSERT INTO stores(id,org_id,provider,name,owner_scope_level,owner_scope_id) VALUES($1,$2,'builtin','console-test','org',$2)`, store, f.w.org)
	exec(t, f.w.db, `INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref) VALUES($1,$2,'org',$2,'CONSOLE_TEST','prod','generic',$3,'builtin://console-test')`, secret, f.w.org, store)
	exec(t, f.w.db, `INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES($1,$2,$3,'v1','kfp1:k1:abcdefghijklmnop',12)`, version, f.w.org, secret)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate delivery key")
	}
	exec(t, f.w.db, `INSERT INTO runners(id,org_id,host,cert_serial,cert_not_after,hpke_public_key,uid_shared,host_labels,attrs_source) VALUES($1,$2,'test-host','test-serial',$3,$4,false,'{}','enroll_token')`, f.runner, f.w.org, time.Now().Add(time.Hour), key.PublicKey().Bytes())
}

func (f *console2FAFixture) request(t *testing.T, method, path, body, bearer string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, consoleTestOrigin+path, strings.NewReader(body))
	r.Header.Set("Origin", consoleTestOrigin)
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if bearer != "" {
			r.Header.Set("Content-Type", "application/json")
		}
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	for _, value := range f.sensitive {
		det := canary.Of(value)
		if det.In(rec.Body.String()) || det.In(f.logs.String()) {
			t.Fatal("credential leaked in HTTP body or server log")
		}
		for _, values := range rec.Header() {
			for _, header := range values {
				if det.In(header) {
					t.Fatal("credential leaked in HTTP header")
				}
			}
		}
	}
	return rec
}
func (f *console2FAFixture) get(t *testing.T, path string, ck *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	return f.request(t, "GET", path, "", "", ck)
}
func (f *console2FAFixture) session(t *testing.T, ck *http.Cookie) identity.Session {
	t.Helper()
	s, err := f.w.repo.LookupSession(f.ctx, ck.Value)
	if err != nil || s.CSRF == "" {
		t.Fatal("session lookup or CSRF missing")
	}
	return s
}
func (f *console2FAFixture) post(t *testing.T, path string, ck *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	if form == nil {
		form = make(url.Values)
	}
	form.Set("csrf", f.session(t, ck).CSRF)
	return f.request(t, "POST", path, form.Encode(), "", ck)
}
func wantConsoleHTTP(t *testing.T, r *httptest.ResponseRecorder, status int, location string) {
	t.Helper()
	if r.Code != status || r.Header().Get("Location") != location {
		// Never dump the response or its Location: either can contain a seed.
		t.Fatalf("console HTTP=%d want=%d; expected Location matches=%t", r.Code, status, r.Header().Get("Location") == location)
	}
}
func wantNoStore(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	if !strings.Contains(r.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("sensitive enrollment response is cacheable")
	}
}
func consoleCookie(t *testing.T, r *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, ck := range r.Result().Cookies() {
		if ck.Name == "keep_console" && ck.Value != "" && ck.MaxAge >= 0 {
			return ck
		}
	}
	t.Fatal("console did not set a session handle")
	return nil
}
func (f *console2FAFixture) login(t *testing.T, location string) *http.Cookie {
	t.Helper()
	fileToken, err := os.ReadFile(f.tokenPath)
	if err != nil || string(fileToken) != f.userToken {
		t.Fatal("read sponsor token file")
	}
	r := f.request(t, "POST", "/console/login", url.Values{"token": {string(fileToken)}}.Encode(), "", nil)
	clear(fileToken)
	wantConsoleHTTP(t, r, 303, location)
	ck := consoleCookie(t, r)
	f.assertAAL(t, ck, identity.AAL1)
	return ck
}
func (f *console2FAFixture) assertAAL(t *testing.T, ck *http.Cookie, want int) {
	t.Helper()
	s := f.session(t, ck)
	if s.AAL != want || s.Principal.ID != f.w.user || s.Principal.OrgID != f.w.org {
		t.Fatal("wrong persisted assurance or principal")
	}
}
func (f *console2FAFixture) raise(t *testing.T, low *http.Cookie, form url.Values) *http.Cookie {
	t.Helper()
	r := f.post(t, "/console/login/2fa", low, form)
	wantConsoleHTTP(t, r, 303, "/console/approvals")
	high := consoleCookie(t, r)
	if high.Value == low.Value {
		t.Fatal("second factor did not rotate handle")
	}
	f.assertAAL(t, high, identity.AAL2)
	wantConsoleHTTP(t, f.get(t, "/console/approvals", high), 200, "")
	return high
}
func (f *console2FAFixture) pendingApproval(t *testing.T) consoleApproval {
	t.Helper()
	body, err := json.Marshal(map[string]any{"secret": "CONSOLE_TEST", "runner_id": f.runner.String(), "target": map[string]any{"kind": "file", "path": "/srv/app/console-test", "mode": "0600", "uid": 1001, "gid": 1001}})
	if err != nil {
		t.Fatal("encode deployment")
	}
	r := f.request(t, "POST", "/v1/deployments", string(body), f.agentToken, nil)
	var result api.DeployResult
	if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &result) != nil || result.Approval == nil || result.Approval.Status != "requested" {
		t.Fatalf("pending deployment HTTP=%d; want 202/requested", r.Code)
	}
	id, err := uuid.Parse(result.Approval.ID)
	if err != nil {
		t.Fatal("invalid approval id")
	}
	a, err := f.svc.GetApproval(f.ctx, f.w.org, id)
	if err != nil || a.Requester.Type != audit.ActorAgent || a.Requester.ID != f.w.agent.String() || a.Requester.SponsorID != f.w.user.String() {
		t.Fatal("approval lost authenticated agent/sponsor")
	}
	return consoleApproval{id: id, binding: a.BindingHash}
}
func (f *console2FAFixture) approvalStatus(t *testing.T, card consoleApproval, want string) {
	t.Helper()
	a, err := f.svc.GetApproval(f.ctx, f.w.org, card.id)
	if err != nil {
		t.Fatal("read persisted approval")
	}
	if a.Status != want {
		t.Fatalf("persisted approval=%s want=%s", a.Status, want)
	}
}
func (f *console2FAFixture) decide(t *testing.T, ck *http.Cookie, card consoleApproval, status int, state string) {
	t.Helper()
	r := f.post(t, card.path()+"/decision", ck, url.Values{"binding": {card.binding}, "decision": {"approve"}})
	a, err := f.svc.GetApproval(f.ctx, f.w.org, card.id)
	if err != nil {
		t.Fatal("read decision result")
	}
	if r.Code != status || a.Status != state {
		t.Fatalf("decision HTTP=%d status=%s; want HTTP=%d status=%s", r.Code, a.Status, status, state)
	}
	if status == 303 {
		wantConsoleHTTP(t, r, status, card.path())
	}
}
func consoleTOTP(t *testing.T, seed string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(seed, at)
	if err != nil {
		t.Fatal("generate authenticator code")
	}
	return code
}
func consoleSeed(t *testing.T, uri string) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" {
		t.Fatal("enrollment lacks an otpauth URI")
	}
	seed := u.Query().Get("secret")
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	if err != nil || len(raw) != 20 {
		t.Fatal("invalid enrollment seed")
	}
	clear(raw)
	return seed
}
func (f *console2FAFixture) enrolledFactor(t *testing.T) string {
	t.Helper()
	uri, err := f.vault.Begin(f.ctx, f.w.org, f.w.user, "fixture@example.test", "Keep")
	if err != nil {
		t.Fatal("begin factor fixture")
	}
	seed := consoleSeed(t, uri)
	f.sensitive = append(f.sensitive, seed)
	// Confirm in a previous step so current-step HTTP login needs no sleep or
	// replay-state edits. The actual replay case uses one HTTP code twice.
	past := time.Now().Add(-2 * time.Minute)
	if ok, err := f.vault.Confirm(f.ctx, f.w.org, f.w.user, consoleTOTP(t, seed, past), past); err != nil || !ok {
		t.Fatal("confirm factor fixture")
	}
	return seed
}
func (f *console2FAFixture) begin(t *testing.T, ck *http.Cookie) string {
	t.Helper()
	r := f.post(t, "/console/2fa/begin", ck, nil)
	wantConsoleHTTP(t, r, 200, "")
	wantNoStore(t, r)
	uri := consoleURIPattern.FindString(html.UnescapeString(r.Body.String()))
	seed := consoleSeed(t, uri)
	// The one authorized seed response has been inspected; subsequent
	// responses and every log must keep it private.
	f.sensitive = append(f.sensitive, seed)
	return seed
}

type consoleEnrollmentState struct {
	versions     int
	recoveryRows string
}

func (f *console2FAFixture) enrollmentState(t *testing.T) consoleEnrollmentState {
	t.Helper()
	var state consoleEnrollmentState
	if err := f.w.db.QueryRow(f.ctx, `SELECT count(*) FROM keep_envelope WHERE store_org=$1 AND secret_id LIKE $2`, f.w.org.String(), "identity/"+f.w.user.String()+"/totp/%").Scan(&state.versions); err != nil {
		t.Fatal("count factor versions")
	}
	// Compare the actual hashes and redemption state, not just the count:
	// replacing one ten-code set with another must also be detected.
	if err := f.w.db.QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY code_hash), '[]'::jsonb)::text FROM recovery_codes c WHERE org_id=$1 AND user_id=$2`, f.w.org.String(), f.w.user.String()).Scan(&state.recoveryRows); err != nil {
		t.Fatal("read recovery code state")
	}
	return state
}

func (f *console2FAFixture) statusWithoutEnrollment(t *testing.T, ck *http.Cookie) {
	t.Helper()
	r := f.get(t, "/console/2fa", ck)
	wantConsoleHTTP(t, r, 200, "")
	wantNoStore(t, r)
	body := html.UnescapeString(r.Body.String())
	forms := consoleFormActionPattern.FindAllStringSubmatch(body, -1)
	if len(forms) == 0 {
		t.Fatal("positive control: status page has no parsed forms")
	}
	for _, form := range forms {
		switch form[1] {
		case "/console/2fa/begin", "/console/2fa/confirm", "/console/2fa/recovery-codes":
			t.Fatal("status page exposes a forbidden enrollment operation")
		}
	}
	if strings.Contains(body, "otpauth://") || strings.Contains(body, "<svg") || consoleRecoveryPattern.MatchString(body) {
		t.Fatal("status page exposes enrollment material")
	}
}

// Reuse the shared six-encoding detector for both seed bytes and their
// otpauth/base32 spelling. Values and row contents never enter diagnostics.
type consoleSeedDetector struct{ raw, b32 canary.Canary }

func (d consoleSeedDetector) in(s string) bool { return d.raw.In(s) || d.b32.In(s) }
func newConsoleSeedDetector(t *testing.T, seed string) consoleSeedDetector {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	if err != nil {
		t.Fatal("decode leak probe")
	}
	d := consoleSeedDetector{canary.Of(string(raw)), canary.Of(seed)}
	reversed := []rune(seed)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	controls := []string{seed, hex.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw), url.QueryEscape(string(raw)), string(reversed)}
	for i, control := range controls {
		if !d.in(control) {
			t.Fatalf("seed detector blind to control encoding %d", i)
		}
	}
	clear(raw)
	return d
}
func (f *console2FAFixture) assertNoSeed(t *testing.T, d consoleSeedDetector) {
	t.Helper()
	if f.logs.Len() == 0 {
		t.Fatal("positive control: log capture is empty")
	}
	if d.in(f.logs.String()) {
		t.Fatal("seed leaked in server log")
	}
	files := 0
	err := fs.WalkDir(f.dataRoot.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := f.dataRoot.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		if d.in(string(data)) {
			t.Fatal("seed leaked in data directory/config/log file")
		}
		return nil
	})
	if err != nil || files < 3 {
		t.Fatal("data directory surfaces not fully read")
	}
	if locations := f.databaseSeedLeaks(t, d); len(locations) != 0 {
		t.Fatalf("seed leaked in database tables: %v", locations)
	}
}
func (f *console2FAFixture) databaseSeedLeaks(t *testing.T, d consoleSeedDetector) []string {
	t.Helper()
	inventory, err := f.w.db.Query(f.ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename`)
	if err != nil {
		t.Fatal("read schema inventory")
	}
	var tables []string
	for inventory.Next() {
		var name string
		if err := inventory.Scan(&name); err != nil {
			t.Fatal("read table name")
		}
		tables = append(tables, name)
	}
	inventory.Close()
	if inventory.Err() != nil || len(tables) == 0 {
		t.Fatal("database inventory empty or unreadable")
	}
	var leaks []string
	read := 0
	for _, table := range tables {
		func() {
			rows, err := f.w.db.Query(f.ctx, "SELECT row_to_json(r)::text FROM "+pgx.Identifier{"public", table}.Sanitize()+" r")
			if err != nil {
				t.Fatal("read leak surface: " + table)
			}
			defer rows.Close()
			for rows.Next() {
				var row string
				if err := rows.Scan(&row); err != nil {
					t.Fatal("scan leak surface: " + table)
				}
				read++
				if d.in(row) {
					leaks = append(leaks, table)
				}
			}
			if rows.Err() != nil {
				t.Fatal("iterate leak surface: " + table)
			}
		}()
	}
	if read == 0 {
		t.Fatal("positive control: database scan read no rows")
	}
	return leaks
}
func (f *console2FAFixture) seedDatabaseControl(t *testing.T, d consoleSeedDetector, seed string) {
	t.Helper()
	// Exercise the actual schema-driven scan, including metadata outside vault.
	// Do not use exec(t): its error diagnostic may echo credential parameters.
	if _, err := f.w.db.Exec(f.ctx, `UPDATE organizations SET name=$1 WHERE id=$2`, seed, f.w.org); err != nil {
		t.Fatal("plant metadata detector control")
	}
	t.Cleanup(func() {
		_, _ = f.w.db.Exec(f.ctx, `UPDATE organizations SET name='console fixture' WHERE id=$1`, f.w.org)
	})
	locations := f.databaseSeedLeaks(t, d)
	if len(locations) != 1 || locations[0] != "organizations" {
		t.Fatal("database scan missed metadata positive control")
	}
	if _, err := f.w.db.Exec(f.ctx, `UPDATE organizations SET name='console fixture' WHERE id=$1`, f.w.org); err != nil {
		t.Fatal("clear metadata detector control")
	}
	f.assertNoSeed(t, d)
}
