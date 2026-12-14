package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/mcp"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func TestBBSecretExpiryMetadataLeak(t *testing.T) {
	c := canary.New()
	v := c.Value(1)
	runes := []rune(v)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	for _, encoded := range []string{v, hex.EncodeToString([]byte(v)), base64.StdEncoding.EncodeToString([]byte(v)), base64.RawURLEncoding.EncodeToString([]byte(v)), url.QueryEscape(v), string(runes)} {
		if !c.In(encoded) {
			t.Fatal("canary positive control failed")
		}
	}
	var logs bytes.Buffer
	s := secretRoutes{logger: obs.New(&logs)}
	for _, field := range []string{"value", "rotation_due_at"} {
		body, err := json.Marshal(map[string]any{field: v})
		if err != nil {
			t.Fatal("marshal rejection probe")
		}
		rec := httptest.NewRecorder()
		s.handleCreateSecret(rec, httptest.NewRequest(http.MethodPost, "/secrets", bytes.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatal("client-controlled value or computed deadline accepted")
		}
		assertExpirySurfacesClean(t, c, rec, logs.String())
	}
	if logs.Len() == 0 {
		t.Fatal("rejection logger was not exercised")
	}
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, newSecret(tenancy.SecretRef{}, catalog.Store{}))
	assertExpirySurfacesClean(t, c, rec, logs.String())
}

func TestBBSecretExpiryMetadata(t *testing.T) {
	f := newRouteFixture(t)
	admin := f.mustAdmin("expiry-admin")
	bearer := f.mustToken(identity.KindUser, admin.ID, "org:"+f.org.ID.String())
	server := httptest.NewServer(f.router)
	defer server.Close()
	bridge, err := mcp.New(mcp.Config{BaseURL: server.URL, Org: f.org.ID.String(), Token: bearer})
	if err != nil {
		t.Fatal("create MCP bridge failed")
	}
	f.mustStore("expiry", tenancy.Org(f.org.ID))
	path := "/orgs/" + f.org.ID.String() + "/secrets"
	base := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		expiry  any
		period  any
		version bool
		want    *time.Time
	}{
		{"null", nil, nil, false, nil},
		{"no-version", nil, 3600, false, nil},
		{"null-with-version", nil, nil, true, nil},
		{"interval-min", nil, 1, true, timePtr(base.Add(time.Second))},
		{"interval-max", nil, 2147483647, true, timePtr(base.Add(2147483647 * time.Second))},
		{"future", "2040-01-01T12:00:00+03:00", nil, false, expiryTime(2040, 1, 1, 9)},
		{"past", "2010-01-01T00:00:00Z", nil, false, expiryTime(2010, 1, 1, 0)},
		{"version-base", nil, 3600, true, timePtr(base.Add(time.Hour))},
		{"minimum-expiry", "2010-01-01T00:00:00Z", 3600, true, expiryTime(2010, 1, 1, 0)},
		{"minimum-policy", "2040-01-01T00:00:00Z", 3600, true, timePtr(base.Add(time.Hour))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := map[string]any{"scope_level": "org", "scope_id": f.org.ID.String(), "name": tc.name, "class": "credential", "type": "generic", "provider_ref": "builtin://expiry/" + tc.name, "expires_at": tc.expiry, "rotate_every": tc.period}
			rec := f.do(http.MethodPost, path, bearer, body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("create: status=%d", rec.Code)
			}
			var created struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(rec.Body.Bytes(), &created) != nil || created.ID == "" {
				t.Fatal("missing created secret")
			}
			if tc.version {
				for i, at := range []time.Time{base.Add(-24 * time.Hour), base} {
					v, err := f.cat.AddVersion(f.ctx, f.org.ID, uuid.MustParse(created.ID), fmt.Sprint(i+1), "kfp1:k:abcdefghijklmnop", 9)
					if err != nil {
						t.Fatal("add version failed")
					}
					if _, err := f.pool.Exec(f.ctx, `UPDATE secret_versions SET created_at=$1 WHERE id=$2`, at, v.ID); err != nil {
						t.Fatal("set version time failed")
					}
				}
			}
			check := func(raw []byte, want *time.Time) {
				t.Helper()
				var got map[string]json.RawMessage
				if json.Unmarshal(raw, &got) != nil {
					t.Fatal("invalid metadata JSON")
				}
				for _, field := range []string{"expires_at", "rotate_every", "rotation_due_at"} {
					if _, ok := got[field]; !ok {
						t.Fatalf("missing %s", field)
					}
				}
				var due *time.Time
				if json.Unmarshal(got["rotation_due_at"], &due) != nil {
					t.Fatal("invalid deadline")
				}
				if (due == nil) != (want == nil) || due != nil && !due.Equal(*want) {
					t.Fatal("wrong rotation deadline")
				}
				var expiry any
				_ = json.Unmarshal(got["expires_at"], &expiry)
				if (expiry == nil) != (tc.expiry == nil) {
					t.Fatal("lost expiry")
				}
				if tc.expiry != nil {
					parsed, err := time.Parse(time.RFC3339, expiry.(string))
					expected, _ := time.Parse(time.RFC3339, tc.expiry.(string))
					if err != nil || !parsed.Equal(expected) || !strings.HasSuffix(expiry.(string), "Z") {
						t.Fatal("expiry is not exact UTC")
					}
				}
				var period any
				_ = json.Unmarshal(got["rotate_every"], &period)
				if tc.period == nil && period != nil || tc.period != nil && period != float64(tc.period.(int)) {
					t.Fatal("wrong interval")
				}
			}
			var initial *time.Time
			if tc.expiry != nil {
				parsed, _ := time.Parse(time.RFC3339, tc.expiry.(string))
				initial = &parsed
			}
			check(rec.Body.Bytes(), initial)
			resolved, err := catalog.ResolveAuthorized(f.ctx, f.tr, f.ir, tenancy.Context{Org: f.org.ID, Principal: tenancy.Principal{Kind: tenancy.PrincipalUser, ID: admin.ID}}, tc.name)
			if err != nil {
				t.Fatal("resolve failed")
			}
			resolvedJSON, err := json.Marshal(newSecret(resolved, catalog.Store{}))
			if err != nil {
				t.Fatal("resolved JSON failed")
			}
			check(resolvedJSON, tc.want)
			meta := f.do(http.MethodGet, path+"/"+created.ID, bearer, nil)
			if meta.Code != http.StatusOK {
				t.Fatalf("meta: status=%d", meta.Code)
			}
			check(meta.Body.Bytes(), tc.want)
			for _, tool := range []struct {
				name string
				args map[string]any
			}{
				{"get_secret_meta", map[string]any{"secret_id": created.ID}},
				{"list_secrets", map[string]any{"scope_level": "org", "scope_id": f.org.ID.String()}},
			} {
				input, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool.name, "arguments": tool.args}})
				var output bytes.Buffer
				if bridge.Serve(f.ctx, bytes.NewReader(input), &output) != nil {
					t.Fatal("MCP session failed")
				}
				var answer struct {
					Result struct {
						IsError bool                    `json:"isError"`
						Content []struct{ Text string } `json:"content"`
					}
				}
				if json.Unmarshal(output.Bytes(), &answer) != nil || answer.Result.IsError || len(answer.Result.Content) != 1 {
					t.Fatalf("%s rejected lifetime metadata", tool.name)
				}
				var payload struct {
					Secret  json.RawMessage   `json:"secret"`
					Secrets []json.RawMessage `json:"secrets"`
				}
				if json.Unmarshal([]byte(answer.Result.Content[0].Text), &payload) != nil {
					t.Fatal("invalid MCP metadata")
				}
				if tool.name == "get_secret_meta" {
					check(payload.Secret, tc.want)
				} else {
					found := false
					for _, row := range payload.Secrets {
						var item struct{ ID string }
						_ = json.Unmarshal(row, &item)
						if item.ID == created.ID {
							check(row, tc.want)
							found = true
						}
					}
					if !found {
						t.Fatal("MCP list lost secret")
					}
				}
			}
			list := f.do(http.MethodGet, path+"?scope_level=org&scope_id="+f.org.ID.String(), bearer, nil)
			var rows []json.RawMessage
			if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &rows) != nil {
				t.Fatal("list failed")
			}
			found := false
			for _, row := range rows {
				var item struct{ ID string }
				_ = json.Unmarshal(row, &item)
				if item.ID == created.ID {
					check(row, tc.want)
					found = true
				}
			}
			if !found {
				t.Fatal("list omitted secret")
			}
			if tc.name == "version-base" {
				v, err := f.cat.AddVersion(f.ctx, f.org.ID, uuid.MustParse(created.ID), "3", "metadata-fingerprint", 9)
				if err != nil {
					t.Fatal("new version failed")
				}
				next := base.Add(24 * time.Hour)
				if _, err := f.pool.Exec(f.ctx, `UPDATE secret_versions SET created_at=$1 WHERE id=$2`, next, v.ID); err != nil {
					t.Fatal("set new version time failed")
				}
				check(f.do(http.MethodGet, path+"/"+created.ID, bearer, nil).Body.Bytes(), timePtr(next.Add(time.Hour)))
				if _, err := f.pool.Exec(f.ctx, `UPDATE secret_versions SET disabled=true WHERE id=$1`, v.ID); err != nil {
					t.Fatal("disable failed")
				}
				check(f.do(http.MethodGet, path+"/"+created.ID, bearer, nil).Body.Bytes(), tc.want)
			}
		})
	}
}

func timePtr(v time.Time) *time.Time { return &v }
func expiryTime(y int, m time.Month, d, h int) *time.Time {
	return timePtr(time.Date(y, m, d, h, 0, 0, 0, time.UTC))
}

func TestBBSecretExpiryMetadataAccess(t *testing.T) {
	f := newRouteFixture(t)
	admin := f.mustAdmin("expiry-writer")
	bearer := f.mustToken(identity.KindUser, admin.ID, "org:"+f.org.ID.String())
	f.mustStore("expiry", tenancy.Org(f.org.ID))
	viewer := f.mustUser("expiry-reader")
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, viewer.ID, tenancy.Org(f.org.ID), string(identity.RoleViewer)); err != nil {
		t.Fatal("viewer membership failed")
	}
	reader := f.mustToken(identity.KindUser, viewer.ID, "org:"+f.org.ID.String())
	outsider := f.mustUser("expiry-outsider")
	denied := f.mustToken(identity.KindUser, outsider.ID, "org:"+f.org.ID.String())
	path := "/orgs/" + f.org.ID.String() + "/secrets"
	body := map[string]any{"scope_level": "org", "scope_id": f.org.ID.String(), "name": "access", "class": "credential", "type": "generic", "provider_ref": "builtin://expiry/access", "expires_at": "2035-01-01T00:00:00Z", "rotate_every": 3600}
	c := canary.New()
	request := func(method, url, token string, input any, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := f.do(method, url, token, input)
		assertExpirySurfacesClean(t, c, rec, f.logbuf.String())
		if rec.Code != status {
			t.Fatalf("expiry access status=%d, want=%d", rec.Code, status)
		}
		return rec
	}
	rec := request(http.MethodPost, path, bearer, body, http.StatusCreated)
	var created struct{ ID string }
	if json.Unmarshal(rec.Body.Bytes(), &created) != nil || created.ID == "" {
		t.Fatal("missing secret id")
	}
	request(http.MethodGet, path+"/"+created.ID, reader, nil, http.StatusOK)
	request(http.MethodGet, path+"/"+created.ID, denied, nil, http.StatusNotFound)
	before := f.auditRowCount()
	body["name"], body["provider_ref"] = "denied", "builtin://expiry/denied"
	request(http.MethodPost, path, reader, body, http.StatusNotFound)
	var count int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM secrets WHERE org_id=$1 AND name='denied'`, f.org.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("denied write persisted metadata")
	}
	if f.auditRowCount() != before+1 {
		t.Fatal("denied write was not audited")
	}
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_records WHERE org_id=$1 AND result_status='failed' AND result_error_class='permission_denied'`, f.org.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("denied write audit classification missing")
	}
	for field, bad := range map[string]any{"value": c.Value(1), "rotation_due_at": c.Value(2), "rotate_every": 0} {
		probe := map[string]any{}
		for k, v := range body {
			probe[k] = v
		}
		probe[field] = bad
		request(http.MethodPost, path, bearer, probe, http.StatusBadRequest)
	}
	for _, bad := range []any{-1, int64(2147483648), int64(9223372036854775807), 0.5, "1", 9223372036854775808.0} {
		body["rotate_every"] = bad
		request(http.MethodPost, path, bearer, body, http.StatusBadRequest)
	}
	body["rotate_every"] = 3600
	body["scope_level"], body["scope_id"] = "user", admin.ID.String()
	body["name"], body["provider_ref"] = "private-expiry", "builtin://expiry/private"
	private := request(http.MethodPost, path, bearer, body, http.StatusCreated)
	var own struct{ ID string }
	if json.Unmarshal(private.Body.Bytes(), &own) != nil {
		t.Fatal("private JSON invalid")
	}
	request(http.MethodGet, path+"/"+own.ID, reader, nil, http.StatusNotFound)
	other := newRouteFixture(t)
	otherAdmin := other.mustAdmin("other-org")
	otherToken := other.mustToken(identity.KindUser, otherAdmin.ID, "org:"+other.org.ID.String())
	request(http.MethodGet, path+"/"+created.ID, otherToken, nil, http.StatusNotFound)
	request(http.MethodGet, "/orgs/"+other.org.ID.String()+"/secrets/"+created.ID, otherToken, nil, http.StatusNotFound)
	if f.logbuf.Len() == 0 {
		t.Fatal("route logger was not exercised")
	}
	rows, err := f.pool.Query(f.ctx, `SELECT to_jsonb(a)::text FROM audit_records a WHERE org_id=$1`, f.org.ID)
	if err != nil {
		t.Fatal("read audit failed")
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var entry string
		if rows.Scan(&entry) != nil {
			t.Fatal("scan audit failed")
		}
		if c.In(entry) {
			t.Fatal("canary leaked into audit")
		}
		seen++
	}
	if rows.Err() != nil || seen == 0 {
		t.Fatal("audit sweep did not complete")
	}
}

func assertExpirySurfacesClean(t *testing.T, c canary.Canary, rec *httptest.ResponseRecorder, logs string) {
	t.Helper()
	if !expirySurfacesClean(c, rec, logs) {
		t.Fatal("canary leaked in expiry response, header or log")
	}
}

func expirySurfacesClean(c canary.Canary, rec *httptest.ResponseRecorder, logs string) bool {
	if c.In(rec.Body.String()) || c.In(logs) {
		return false
	}
	for _, values := range rec.Header() {
		if c.In(strings.Join(values, " ")) {
			return false
		}
	}
	return true
}

func TestBBSecretExpiryMetadataControls(t *testing.T) {
	c := canary.New()
	for _, surface := range []string{"response", "header", "log"} {
		rec := httptest.NewRecorder()
		logs := ""
		switch surface {
		case "response":
			rec.Body.WriteString(c.Value(1))
		case "header":
			rec.Header().Set("X-Probe", c.Value(2))
		case "log":
			logs = c.Value(3)
		}
		if expirySurfacesClean(c, rec, logs) {
			t.Fatal("surface guard missed a deliberately corrupted " + surface)
		}
	}
	clean := httptest.NewRecorder()
	writeJSON(clean, 200, newSecret(tenancy.SecretRef{}, catalog.Store{}))
	if !expirySurfacesClean(c, clean, "safe metadata log") {
		t.Fatal("surface guard rejected clean metadata")
	}
}

func TestBBSecretExpiryMetadataUTC(t *testing.T) {
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.FixedZone("offset", 3*3600))
	got := newSecret(tenancy.SecretRef{ExpiresAt: &at, RotationDueAt: &at}, catalog.Store{})
	if got.ExpiresAt == nil || got.RotationDueAt == nil || got.ExpiresAt.Location() != time.UTC || got.RotationDueAt.Location() != time.UTC || !got.ExpiresAt.Equal(at) {
		t.Fatal("deadline conversion lost UTC or instant")
	}
	empty := newSecret(tenancy.SecretRef{}, catalog.Store{})
	if empty.ExpiresAt != nil || empty.RotationDueAt != nil {
		t.Fatal("absent deadlines became a zero date")
	}
}
