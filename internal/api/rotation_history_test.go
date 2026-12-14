package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

// Keep diagnostics value-free even when this test detects a deliberate leak.
func TestBBRotationHistoryLeak(t *testing.T) {
	c := canary.New()
	v := c.Value(1)
	reversed := []rune(v)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	forms := []string{v, hex.EncodeToString([]byte(v)), base64.StdEncoding.EncodeToString([]byte(v)),
		base64.RawURLEncoding.EncodeToString([]byte(v)), url.QueryEscape(v), string(reversed)}
	var logs bytes.Buffer
	h := NewRouter(obs.New(&logs), nil, Deps{})
	// Auth rejects these credentials before the route's request logger. A
	// public probe provides the positive control for the same logger sink.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	for i, form := range forms {
		if !c.In(form) {
			t.Fatalf("canary positive control %d failed", i)
		}
		path := "/orgs/" + uuid.NewString() + "/secrets/" + uuid.NewString() + "/rotations?value=" + url.QueryEscape(form)
		r := httptest.NewRequest(http.MethodGet, path, strings.NewReader(`{"value":"`+form+`"}`))
		r.Header.Set("Authorization", "Bearer "+form)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		surface := rec.Body.String() + logs.String()
		for _, values := range rec.Header() {
			surface += strings.Join(values, " ")
		}
		if c.In(surface) {
			t.Fatalf("rotation history leaked on response/log surface %d", i)
		}
	}
	if logs.Len() == 0 {
		t.Fatal("log capture was not exercised")
	}
}

func TestBBRotationHistoryReadMetadata(t *testing.T) {
	pool := testPool(t)
	svc := rotation.NewService(rotation.New(pool, rotation.Deps{}))
	f := newRotateFixture(t, svc, nil)
	path := strings.TrimSuffix(f.path, "/rotate") + "/rotations"
	sponsor := f.mustUser("sponsor")
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, sponsor.ID, f.secret.Scope, string(identity.RoleViewer)); err != nil {
		t.Fatal("grant metadata-only sponsor failed")
	}
	agent := f.mustAgent(sponsor, "integration")
	bearer := f.mustToken(identity.KindAgent, agent.ID, f.secret.Scope.String())
	var ids []string
	at := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	seed := func(org, secret uuid.UUID, id string, created time.Time) {
		t.Helper()
		_, err := pool.Exec(f.ctx, `INSERT INTO rotation_runs
			(id,org_id,secret_id,state,new_version,expected_fp,created_at,updated_at)
			VALUES ($1,$2,$3,'done','2',$4,$5,$5)`, id, org, secret, rotFP, created)
		if err != nil {
			t.Fatal("seed rotation failed")
		}
	}
	// Ties are deliberately inserted in ascending id order. The newest
	// timestamp wins first; within a tie, request_id is descending.
	for i := 1; i <= 25; i++ {
		id := uuid.NewSHA1(f.org.ID, []byte{byte(i)}).String()
		ids = append(ids, id)
		created := at
		if i == 25 {
			created = at.Add(time.Hour)
		}
		seed(f.org.ID, f.secret.ID, id, created)
	}
	foreign := newRouteFixture(t)
	seed(foreign.org.ID, f.secret.ID, uuid.NewString(), at.Add(2*time.Hour))
	seed(f.org.ID, uuid.New(), uuid.NewString(), at.Add(2*time.Hour))
	get := func(target, token string, body any) *httptest.ResponseRecorder {
		t.Helper()
		return f.do(http.MethodGet, target, token, body)
	}
	snapshot := func() string {
		t.Helper()
		var state string
		if pool.QueryRow(f.ctx, `SELECT json_agg(row_to_json(r) ORDER BY id)::text FROM rotation_runs r WHERE org_id=$1`, f.org.ID).Scan(&state) != nil {
			t.Fatal("rotation snapshot failed")
		}
		return state
	}
	before := snapshot()
	rec := get(path, bearer, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("read_metadata history: status %d", rec.Code)
	}
	schema := integrationSchema(t, integrationDocument(t), "RotationList")
	var wire any
	if json.Unmarshal(rec.Body.Bytes(), &wire) != nil || schema.Validate(wire) != nil {
		t.Fatal("history violates closed response schema")
	}
	var got struct {
		Items []RotationMetadata `json:"items"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &got) != nil || len(got.Items) != 20 {
		t.Fatal("history must contain exactly 20 latest results")
	}
	first := ids[24]
	sort.Sort(sort.Reverse(sort.StringSlice(ids[:24])))
	want := append([]string{first}, ids[:19]...)
	for i, row := range got.Items {
		if row.RequestID != want[i] || !row.OK || row.Version != "2" || row.Fingerprint != rotFP || row.Carriers == nil {
			t.Fatalf("history order/content mismatch at row %d", i)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("history must not be cached")
	}
	for _, request := range []struct {
		method, target string
		body           any
	}{
		{http.MethodPost, f.path, map[string]any{"mode": "generate"}},
		{http.MethodGet, f.path + "/" + first, nil},
	} {
		if r := f.do(request.method, request.target, bearer, request.body); r.Code != http.StatusNotFound {
			t.Fatalf("read_metadata gained rotate access: status %d", r.Code)
		}
	}
	nobody := f.mustUser("no-role")
	nobodyToken := f.mustToken(identity.KindUser, nobody.ID, f.secret.Scope.String())
	narrowToken := f.mustToken(identity.KindAgent, agent.ID, (tenancy.Scope{Level: tenancy.LevelUser, ID: sponsor.ID}).String())
	for _, probe := range []struct {
		path, token string
		code        int
	}{
		{path, "", http.StatusUnauthorized},
		{path, nobodyToken, http.StatusNotFound},
		{path, narrowToken, http.StatusNotFound},
		{strings.Replace(path, f.org.ID.String(), foreign.org.ID.String(), 1), bearer, http.StatusNotFound},
		{strings.Replace(path, f.secret.ID.String(), uuid.NewString(), 1), bearer, http.StatusNotFound},
	} {
		if r := get(probe.path, probe.token, nil); r.Code != probe.code {
			t.Fatalf("history isolation: status %d want %d", r.Code, probe.code)
		}
	}
	c := canary.New()
	for _, body := range []any{map[string]any{"value": c.Value(1)}, map[string]any{}} {
		if r := get(path, bearer, body); r.Code != http.StatusBadRequest || c.In(f.dump(r, r.Body.String())) {
			t.Fatal("history accepted or echoed request body")
		}
	}
	t.Run("unknown-length-http2-body", func(t *testing.T) {
		body, err := json.Marshal(map[string]any{"value": c.Value(1)})
		if err != nil {
			t.Fatal("encode history input failed")
		}
		r := httptest.NewRequest(http.MethodGet, path, bytes.NewReader(body))
		r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
		r.ContentLength = -1
		r.TransferEncoding = nil
		r.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, r)
		if rec.Code != http.StatusBadRequest || c.In(f.dump(rec, rec.Body.String())) {
			t.Fatal("history accepted or echoed unknown-length HTTP/2 body")
		}
	})
	if r := get(path+"?value="+url.QueryEscape(c.Value(2)), bearer, nil); r.Code != http.StatusBadRequest || c.In(f.dump(r, r.Body.String())) {
		t.Fatal("history accepted or echoed unknown query")
	}
	if strings.Contains(f.logbuf.String(), bearer) {
		t.Fatal("credential leaked to request log")
	}
	if snapshot() != before {
		t.Fatal("history or forbidden rotate mutated rotation state")
	}
}

func TestBBRotationHistoryReadMetadataScopes(t *testing.T) {
	pool := testPool(t)
	f := newRotateFixture(t, rotation.NewService(rotation.New(pool, rotation.Deps{})), nil)
	sponsor := f.mustUser("scope-sponsor")
	agent := f.mustAgent(sponsor, "scoped-integration")
	ws, err := f.tr.CreateWorkspace(f.ctx, f.org.ID, "history")
	if err != nil {
		t.Fatal("create workspace failed")
	}
	project, err := f.tr.CreateProject(f.ctx, f.org.ID, ws.ID, "history")
	if err != nil {
		t.Fatal("create project failed")
	}
	for _, scope := range []tenancy.Scope{{Level: tenancy.LevelWorkspace, ID: ws.ID}, {Level: tenancy.LevelProject, ID: project.ID}, {Level: tenancy.LevelUser, ID: sponsor.ID}} {
		t.Run(string(scope.Level), func(t *testing.T) {
			if scope.Level != tenancy.LevelUser {
				if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, sponsor.ID, scope, string(identity.RoleViewer)); err != nil {
					t.Fatal("grant scoped viewer failed")
				}
			}
			store := f.mustStore("history-"+string(scope.Level), scope)
			ref, err := f.cat.CreateRef(f.ctx, catalog.CreateRefInput{Org: f.org.ID, Scope: scope, Name: "history-" + string(scope.Level), Class: "dev", Type: "generic", ProviderRef: "builtin://history/key", StoreID: store.ID})
			if err != nil {
				t.Fatal("create scoped secret failed")
			}
			runID := uuid.New()
			if _, err := pool.Exec(f.ctx, `INSERT INTO rotation_runs(id,org_id,secret_id,state,new_version,expected_fp) VALUES ($1,$2,$3,'done','2',$4)`, runID, f.org.ID, ref.ID, rotFP); err != nil {
				t.Fatal("seed scoped rotation failed")
			}
			path := "/orgs/" + f.org.ID.String() + "/secrets/" + ref.ID.String() + "/rotations"
			token := f.mustToken(identity.KindAgent, agent.ID, scope.String())
			r := f.do(http.MethodGet, path, token, nil)
			var got RotationList
			if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &got) != nil || len(got.Items) != 1 || got.Items[0].RequestID != runID.String() {
				t.Fatal("scoped reader cannot read its populated history")
			}
			if scope != f.secret.Scope {
				other := strings.TrimSuffix(f.path, "/rotate") + "/rotations"
				if r := f.do(http.MethodGet, other, token, nil); r.Code != http.StatusNotFound {
					t.Fatal("scoped token read another scope")
				}
			}
			if r := f.do(http.MethodPost, strings.TrimSuffix(path, "/rotations")+"/rotate", token, map[string]any{"mode": "generate"}); r.Code != http.StatusNotFound {
				t.Fatal("scoped metadata token gained rotation rights")
			}
		})
	}
}

func TestBBRotationHistoryRealEngineLeak(t *testing.T) {
	c := canary.New()
	eng := &uiEngine{v: c.Value(1), failDeploy: true}
	pool := testPool(t)
	svc := rotation.NewService(rotation.New(pool, rotation.Deps{Versions: eng, Carriers: eng, Deployer: eng, Verifier: eng, Revoker: eng, Incident: eng})).WithJournal(audit.NewJournal(pool))
	f := newRotateFixture(t, svc, nil)
	startRun(t, f)
	svc.Wait()
	path := strings.TrimSuffix(f.path, "/rotate") + "/rotations"
	rec := f.do(http.MethodGet, path, f.bearer, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("real history: status %d", rec.Code)
	}
	var wire any
	if json.Unmarshal(rec.Body.Bytes(), &wire) != nil || integrationSchema(t, integrationDocument(t), "RotationList").Validate(wire) != nil {
		t.Fatal("real history violates closed schema")
	}
	var journal string
	if pool.QueryRow(f.ctx, `SELECT coalesce(json_agg(row_to_json(a))::text,'[]') FROM audit_records a WHERE org_id=$1`, f.org.ID).Scan(&journal) != nil {
		t.Fatal("read audit capture failed")
	}
	if c.In(f.dump(rec, rec.Body.String()) + journal) {
		t.Fatal("rotation history leaked to response/log/audit")
	}
	if !strings.Contains(rec.Body.String(), "deploy_failed") || journal == "[]" || f.logbuf.Len() == 0 {
		t.Fatal("real failure and output captures were not exercised")
	}
}
