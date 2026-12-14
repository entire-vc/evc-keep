package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func seedMetadataRunner(t *testing.T, f *routeFixture, labels map[string]any, revoked bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	raw, err := json.Marshal(labels)
	if err != nil {
		t.Fatal("marshal runner labels failed")
	}
	_, err = f.pool.Exec(f.ctx, `INSERT INTO runners
		(id,org_id,host,cert_serial,cert_not_after,uid_shared,host_labels,attrs_source,revoked_at)
		VALUES ($1,$2,'worker.example.test','test-serial',$3,false,$4,'enroll_token',
		CASE WHEN $5 THEN now() ELSE NULL END)`, id, f.org.ID, time.Now().Add(time.Hour), raw, revoked)
	if err != nil {
		t.Fatal("seed runner failed")
	}
	return id
}

func TestBBRunnerMetadataVisibility(t *testing.T) {
	f, foreign := newRouteFixture(t), newRouteFixture(t)
	id := seedMetadataRunner(t, f, map[string]any{}, false)
	seedMetadataRunner(t, foreign, map[string]any{}, false)
	u := f.mustUser("reader")
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, u.ID, tenancy.Org(f.org.ID), string(identity.RoleViewer)); err != nil {
		t.Fatal("grant viewer failed")
	}
	a := f.mustAgent(u, "integration")
	path := "/orgs/" + f.org.ID.String() + "/runners"
	for _, actor := range []struct {
		kind identity.Kind
		id   uuid.UUID
	}{{identity.KindUser, u.ID}, {identity.KindAgent, a.ID}} {
		bearer := f.mustToken(actor.kind, actor.id, tenancy.Org(f.org.ID).String())
		res := f.do(http.MethodGet, path, bearer, nil)
		var body runnerMetadataList
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &body) != nil || len(body.Items) != 1 || body.Items[0].ID != id {
			t.Fatal("org reader must see exactly the existing own runner")
		}
		if f.do(http.MethodGet, "/orgs/"+foreign.org.ID.String()+"/runners", bearer, nil).Code != http.StatusNotFound {
			t.Fatal("foreign org inventory must be hidden")
		}
	}
	ws, err := f.tr.CreateWorkspace(f.ctx, f.org.ID, "workspace")
	if err != nil {
		t.Fatal("create workspace failed")
	}
	project, err := f.tr.CreateProject(f.ctx, f.org.ID, ws.ID, "project")
	if err != nil {
		t.Fatal("create project failed")
	}
	for _, scope := range []string{"ws:" + ws.ID.String(), "proj:" + project.ID.String(), "user:" + u.ID.String(), "org:" + foreign.org.ID.String()} {
		bearer := f.mustToken(identity.KindAgent, a.ID, scope)
		for _, target := range []string{path, path + "?scope_level=org&scope_id=" + f.org.ID.String()} {
			if f.do(http.MethodGet, target, bearer, nil).Code != http.StatusNotFound {
				t.Fatal("token scope must not be widened by org role or query")
			}
		}
	}
	if f.do(http.MethodGet, path, "", nil).Code != http.StatusUnauthorized {
		t.Fatal("runner inventory requires authentication")
	}
	bearer := f.mustToken(identity.KindAgent, a.ID, tenancy.Org(f.org.ID).String())
	if f.do(http.MethodGet, path, bearer, nil).Code != http.StatusOK {
		t.Fatal("sponsor permission positive control missing")
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM memberships WHERE org_id=$1 AND user_id=$2`, f.org.ID, u.ID); err != nil {
		t.Fatal("revoke sponsor role failed")
	}
	if f.do(http.MethodGet, path, bearer, nil).Code != http.StatusNotFound {
		t.Fatal("runner metadata must recheck current sponsor permissions")
	}
}

func TestBBRunnerMetadataClosedProjection(t *testing.T) {
	f := newRouteFixture(t)
	u := f.mustAdmin("reader")
	bearer := f.mustToken(identity.KindUser, u.ID, tenancy.Org(f.org.ID).String())
	active := seedMetadataRunner(t, f, map[string]any{"environment": "production", "platform": "linux", "unknown": "discard"}, false)
	revoked := seedMetadataRunner(t, f, map[string]any{}, true)
	// Old certificates and enrollment timestamps cannot establish activity.
	if _, err := f.pool.Exec(f.ctx, `UPDATE runners SET cert_not_after=now()-interval '1 day',host_labels=NULL,uid_shared=NULL,attrs_source=NULL WHERE id=$1`, revoked); err != nil {
		t.Fatal("seed legacy runner failed")
	}
	res := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/runners", bearer, nil)
	var body struct{ Items []map[string]json.RawMessage }
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &body) != nil || len(body.Items) != 2 {
		t.Fatal("nonempty runner projection missing")
	}
	seen := map[uuid.UUID]bool{}
	for _, item := range body.Items {
		if len(item) != 6 || string(item["name"]) != `"worker.example.test"` || string(item["host"]) != string(item["name"]) || string(item["last_seen_at"]) != "null" {
			t.Fatal("runner projection has unexpected fields or activity")
		}
		var id uuid.UUID
		var labels map[string]json.RawMessage
		if json.Unmarshal(item["id"], &id) != nil || json.Unmarshal(item["labels"], &labels) != nil || len(labels) != 2 {
			t.Fatal("runner identity or closed labels missing")
		}
		seen[id] = true
		switch id {
		case active:
			if string(item["status"]) != `"offline"` || string(labels["environment"]) != `"production"` || string(labels["platform"]) != `"linux"` {
				t.Fatal("runner metadata positive values missing")
			}
		case revoked:
			if string(item["status"]) != `"revoked"` || string(labels["environment"]) != "null" || string(labels["platform"]) != "null" {
				t.Fatal("revoked or legacy runner projection incorrect")
			}
		default:
			t.Fatal("unexpected runner returned")
		}
	}
	if !seen[active] || !seen[revoked] {
		t.Fatal("runner projection dropped or duplicated a row")
	}
}

func TestBBRunnerMetadataProfile(t *testing.T) {
	f, foreign := newRouteFixture(t), newRouteFixture(t)
	id := seedMetadataRunner(t, f, map[string]any{"environment": "test", "platform": "linux"}, false)
	seedMetadataRunner(t, foreign, map[string]any{}, false)
	sponsor := f.mustUser("profile-reader")
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, sponsor.ID, tenancy.Org(f.org.ID), string(identity.RoleViewer)); err != nil {
		t.Fatal("grant profile sponsor role failed")
	}
	bearer, _ := bbToken(t, f, sponsor.ID, tenancy.Org(f.org.ID).String())
	path := "/orgs/" + f.org.ID.String() + "/runners"
	checkVisible := func() {
		t.Helper()
		res := f.do(http.MethodGet, path, bearer, nil)
		var body struct {
			Items []struct {
				ID     uuid.UUID `json:"id"`
				Labels struct {
					Environment *string `json:"environment"`
				} `json:"labels"`
			} `json:"items"`
		}
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &body) != nil || len(body.Items) != 1 || body.Items[0].ID != id || body.Items[0].Labels.Environment == nil || *body.Items[0].Labels.Environment != "test" {
			t.Fatal("permitted profile must read the existing own runner")
		}
	}
	checkVisible()
	if f.do(http.MethodGet, "/orgs/"+foreign.org.ID.String()+"/runners", bearer, nil).Code != http.StatusNotFound {
		t.Fatal("profile must not read populated foreign inventory")
	}
	ws, err := f.tr.CreateWorkspace(f.ctx, f.org.ID, "profile-workspace")
	if err != nil {
		t.Fatal("create profile workspace failed")
	}
	project, err := f.tr.CreateProject(f.ctx, f.org.ID, ws.ID, "profile-project")
	if err != nil {
		t.Fatal("create profile project failed")
	}
	for _, scope := range []tenancy.Scope{{Level: tenancy.LevelWorkspace, ID: ws.ID}, {Level: tenancy.LevelProject, ID: project.ID}} {
		if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, sponsor.ID, scope, string(identity.RoleViewer)); err != nil {
			t.Fatal("grant narrow profile scope failed")
		}
	}
	for _, scope := range []string{"ws:" + ws.ID.String(), "proj:" + project.ID.String(), "user:" + sponsor.ID.String()} {
		narrow, _ := bbToken(t, f, sponsor.ID, scope)
		if f.do(http.MethodGet, path+"?scope_level=org&scope_id="+f.org.ID.String(), narrow, nil).Code != http.StatusNotFound {
			t.Fatal("profile query must not widen token scope")
		}
	}
	checkVisible()
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM memberships WHERE org_id=$1 AND user_id=$2`, f.org.ID, sponsor.ID); err != nil {
		t.Fatal("revoke profile sponsor role failed")
	}
	if f.do(http.MethodGet, path, bearer, nil).Code != http.StatusNotFound {
		t.Fatal("profile must intersect current sponsor permission")
	}
}

func TestBBRunnerMetadataErrorCanary(t *testing.T) {
	f := newRouteFixture(t)
	c := canary.New()
	u := f.mustAdmin("reader")
	bearer := f.mustToken(identity.KindUser, u.ID, tenancy.Org(f.org.ID).String())
	seedMetadataRunner(t, f, map[string]any{"environment": map[string]any{"credential": c.Value(0)}}, false)
	res := f.do(http.MethodGet, "/orgs/"+f.org.ID.String()+"/runners", bearer, nil)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatal("malformed metadata must fail closed")
	}
	if c.In(res.Body.String()) || c.In(f.logbuf.String()) {
		t.Fatal("runner metadata error leaked private metadata")
	}
}

// This test precedes the endpoint implementation. Unknown metadata and the
// runner's private registration fields must never escape on the read surface.
func TestBBRunnerMetadataCanary(t *testing.T) {
	f := newRouteFixture(t)
	c := canary.New()
	u := f.mustAdmin("reader")
	bearer, _ := bbToken(t, f, u.ID, tenancy.Org(f.org.ID).String())
	v := c.Value(0)
	reversed := []byte(v)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	encodings := []string{v, hex.EncodeToString([]byte(v)), base64.StdEncoding.EncodeToString([]byte(v)),
		base64.RawURLEncoding.EncodeToString([]byte(v)), url.QueryEscape(v), string(reversed)}
	labels := map[string]any{"environment": "test", "platform": "linux"}
	for i, encoded := range encodings {
		if !c.In(encoded) {
			t.Fatal("canary detector positive control failed")
		}
		labels["credential_"+string(rune('a'+i))] = encoded
	}
	id := seedMetadataRunner(t, f, labels, false)
	if _, err := f.pool.Exec(f.ctx, `UPDATE runners SET cert_serial=$1 WHERE id=$2`, v, id); err != nil {
		t.Fatal("seed private runner field failed")
	}
	path := "/orgs/" + f.org.ID.String() + "/runners"
	for _, target := range []string{path, "/orgs/" + uuid.NewString() + "/runners"} {
		res := f.do(http.MethodGet, target, bearer, nil)
		if c.In(res.Body.String()) || c.In(f.logbuf.String()) {
			t.Fatal("runner metadata canary escaped through response/error/log")
		}
		for _, values := range res.Header() {
			for _, value := range values {
				if c.In(value) {
					t.Fatal("runner metadata canary escaped through header")
				}
			}
		}
		if target == path {
			var body struct{ Items []struct{ ID uuid.UUID } }
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &body) != nil || len(body.Items) != 1 || body.Items[0].ID != id {
				t.Fatal("runner metadata positive control missing")
			}
		} else if res.Code != http.StatusNotFound {
			t.Fatal("foreign organization was not rejected")
		}
	}
	if f.logbuf.Len() == 0 {
		t.Fatal("runner metadata log interception is disconnected")
	}
}
