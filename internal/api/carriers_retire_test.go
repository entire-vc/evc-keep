package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const retireHost, retirePath = "retire-test-host", "/srv/retire-test/app.env"

// countingCarriers is the real carrier service with its Retire calls
// counted, so a test can prove the handler itself refuses an agent and does
// not merely rely on the service's own refusal.
type countingCarriers struct {
	*carriers.Service
	retires atomic.Int32
}

func (c *countingCarriers) Retire(ctx context.Context, in carriers.RetireRequest) (carriers.RetireResult, error) {
	c.retires.Add(1)
	return c.Service.Retire(ctx, in)
}

// cardRecorder is a Mesh confirmer that keeps every card it was asked for.
type cardRecorder struct{ cards []deployment.Confirmation }

func (c *cardRecorder) Confirm(_ context.Context, _ pgx.Tx, in deployment.Confirmation) (func(context.Context), error) {
	c.cards = append(c.cards, in)
	return nil, nil
}

type retireFixture struct {
	*routeFixture
	svc           *countingCarriers
	cards         *cardRecorder
	admin, second tenancy.User
	bearer        string
	dev, prod     tenancy.SecretRef
	devCarrier    uuid.UUID
	prodCarrier   uuid.UUID
}

func newRetireFixture(t *testing.T) *retireFixture {
	t.Helper()
	f := newRouteFixture(t)
	// The journal logs through the same buffer as the router, as in the
	// server, so the leak tests see the "audit record appended" lines too.
	svc := &countingCarriers{Service: carriers.NewService(f.pool).WithJournal(audit.NewJournal(f.pool).WithLogger(obs.New(f.logbuf)))}
	cards := &cardRecorder{}
	svc.WithConfirmer(cards)
	f.router = NewRouter(obs.New(f.logbuf), f.pool, Deps{Catalog: unlimitedCatalog, Carriers: svc})
	rf := &retireFixture{routeFixture: f, svc: svc, cards: cards, admin: f.mustAdmin("retire-admin"), second: f.mustAdmin("retire-second")}
	rf.bearer = f.mustToken(identity.KindUser, rf.admin.ID, "org:"+f.org.ID.String())
	st := f.mustStore("retire-store", tenancy.Org(f.org.ID))
	rf.dev = rf.secret(t, st.ID, "retire-dev", "credential")
	rf.prod = rf.secret(t, st.ID, "retire-prod", "prod")
	rf.devCarrier = rf.carrier(t, rf.dev.ID, retirePath)
	rf.prodCarrier = rf.carrier(t, rf.prod.ID, retirePath)
	return rf
}

func (f *retireFixture) secret(t *testing.T, store uuid.UUID, name, class string) tenancy.SecretRef {
	t.Helper()
	ref, err := f.cat.CreateRef(f.ctx, catalog.CreateRefInput{Org: f.org.ID, Scope: tenancy.Org(f.org.ID), Name: name, Class: class, Type: "generic", ProviderRef: "builtin://default/" + name, StoreID: store})
	if err != nil {
		t.Fatalf("create ref: %v", err)
	}
	if _, err = f.cat.AddVersion(f.ctx, f.org.ID, ref.ID, "1", carrierVersionFP, 12); err != nil {
		t.Fatalf("add version: %v", err)
	}
	return ref
}

func (f *retireFixture) carrier(t *testing.T, secret uuid.UUID, path string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO carriers(id,org_id,secret_id,version,host,target_kind,target_path,last_fp,state)
	 VALUES($1,$2,$3,'1',$4,'env-file',$5,$6,'registered')`, id, f.org.ID, secret, retireHost, path, carrierVersionFP); err != nil {
		t.Fatalf("insert carrier: %v", err)
	}
	return id
}

func (f *retireFixture) path(secret, carrier uuid.UUID) string {
	return fmt.Sprintf("/orgs/%s/secrets/%s/carriers/%s/retire", f.org.ID, secret, carrier)
}

func (f *retireFixture) listPath(secret uuid.UUID, query string) string {
	return fmt.Sprintf("/orgs/%s/secrets/%s/carriers%s", f.org.ID, secret, query)
}

// row is the carrier's stored state, updated_at and retired_at as text.
func (f *retireFixture) row(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var s string
	if err := f.pool.QueryRow(f.ctx, `SELECT state||'|'||updated_at::text||'|'||coalesce(retired_at::text,'') FROM carriers WHERE id=$1`, id).Scan(&s); err != nil {
		t.Fatalf("read carrier: %v", err)
	}
	return s
}

// closedKeys decodes a body as a JSON object and returns its keys.
func closedKeys(t *testing.T, raw []byte) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("response is not an object: %s", raw)
	}
	return m
}

// TestCarrierRetire_AnswerIsClosedAndLeakFree: the answer is exactly
// {ok, request_id, carrier_id, status}; it names neither the carrier's place
// nor a fingerprint, and a canary sent as an unknown field's name or value
// is refused without reaching the body, a header or the log.
func TestCarrierRetire_AnswerIsClosedAndLeakFree(t *testing.T) {
	f := newRetireFixture(t)
	c := canary.New()
	if !c.In("prefix "+c.Value(1)) || !c.In(fmt.Sprintf("%x", c.Value(1))) {
		t.Fatal("canary detector is blind; the test proves nothing")
	}
	before := f.row(t, f.devCarrier)
	rec := f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), f.bearer, map[string]any{"request_id": "retire-leak-1", "value": c.Value(1)})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field value: status %d", rec.Code)
	}
	if f.row(t, f.devCarrier) != before {
		t.Fatal("a refused request changed the carrier")
	}
	leaked := func(rec *httptest.ResponseRecorder) bool {
		if c.In(rec.Body.String()) || c.In(f.logbuf.String()) {
			return true
		}
		for _, vs := range rec.Header() {
			if c.In(strings.Join(vs, "\n")) {
				return true
			}
		}
		return false
	}
	if leaked(rec) {
		t.Fatal("unknown field value leaked to response or log")
	}
	rec = f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), f.bearer, map[string]any{"request_id": "retire-leak-field-name", c.Value(1): "unknown"})
	if leaked(rec) {
		t.Fatal("unknown field name leaked to response or log")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field name: status %d", rec.Code)
	}
	if f.row(t, f.devCarrier) != before {
		t.Fatal("an unknown field name request changed the carrier")
	}
	for _, bad := range []any{map[string]any{"request_id": "bad id!"}, []any{}, "x"} {
		if rec := f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), f.bearer, bad); rec.Code != http.StatusBadRequest {
			t.Errorf("malformed body %v: %d", bad, rec.Code)
		}
	}

	rec = f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), f.bearer, map[string]any{"request_id": "retire-leak-2"})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("retire: %d %s", rec.Code, rec.Body)
	}
	keys := closedKeys(t, rec.Body.Bytes())
	if len(keys) != 4 {
		t.Fatalf("answer is not exactly the closed fields: %s", rec.Body)
	}
	var res CarrierRetireResult
	decodeClosed(t, rec.Body.Bytes(), &res)
	if !res.OK || res.RequestID != "retire-leak-2" || res.CarrierID != f.devCarrier.String() || res.Status != "retired" {
		t.Fatalf("answer: %+v", res)
	}
	body := rec.Body.String()
	for _, banned := range []string{"kfp1:", retireHost, retirePath, f.dev.Name} {
		if strings.Contains(body, banned) {
			t.Errorf("answer names %q: %s", banned, body)
		}
	}
	if leaked(rec) || f.logbuf.Len() == 0 {
		t.Fatal("canary leaked, or the log was not captured")
	}
}

// TestCarrierRetire_ListHidesItAndRepeatIsIdempotent: after a retire the
// default list no longer shows the carrier, include_retired=true shows it with
// its status, and a repeat (same or new request id) gives the same answer
// without touching the row again.
func TestCarrierRetire_ListHidesItAndRepeatIsIdempotent(t *testing.T) {
	f := newRetireFixture(t)
	other := f.carrier(t, f.dev.ID, "/srv/retire-test/other.env")
	rec := f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), f.bearer, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("retire without a body: %d %s", rec.Code, rec.Body)
	}
	after := f.row(t, f.devCarrier)
	if !strings.HasPrefix(after, "retired|") || strings.HasSuffix(after, "|") {
		t.Fatalf("row not retired with a time: %s", after)
	}
	for _, id := range []string{"retire-repeat-1", "retire-repeat-1", "retire-repeat-2"} {
		rec := f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), f.bearer, map[string]any{"request_id": id})
		var res CarrierRetireResult
		if rec.Code != http.StatusOK {
			t.Fatalf("repeat %s: %d %s", id, rec.Code, rec.Body)
		}
		decodeClosed(t, rec.Body.Bytes(), &res)
		if res != (CarrierRetireResult{OK: true, RequestID: id, CarrierID: f.devCarrier.String(), Status: "retired"}) {
			t.Fatalf("repeat answer: %+v", res)
		}
	}
	if f.row(t, f.devCarrier) != after {
		t.Fatal("a repeat changed the retired row")
	}

	list := func(query string) map[string]string {
		rec := f.do(http.MethodGet, f.listPath(f.dev.ID, query), f.bearer, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list %q: %d %s", query, rec.Code, rec.Body)
		}
		var rows []Carrier
		decodeClosed(t, rec.Body.Bytes(), &rows)
		out := map[string]string{}
		for _, r := range rows {
			out[r.ID] = r.Status
		}
		return out
	}
	for _, q := range []string{"", "?include_retired=false"} {
		got := list(q)
		if _, shown := got[f.devCarrier.String()]; shown || got[other.String()] != "registered" {
			t.Fatalf("default list %q: %v", q, got)
		}
	}
	got := list("?include_retired=true")
	if got[f.devCarrier.String()] != "retired" || got[other.String()] != "registered" {
		t.Fatalf("include_retired list: %v", got)
	}
	if rec := f.do(http.MethodGet, f.listPath(f.dev.ID, "?include_retired=yes"), f.bearer, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("include_retired=yes: %d", rec.Code)
	}
	var n int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_records WHERE org_id=$1 AND action='carrier.retire'`, f.org.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("carrier.retire journal records: %d %v", n, err)
	}
}

// TestCarrierRetire_AgentGetsTheSameNotFound: an agent whose sponsor is an
// admin and who holds adopt_carrier still gets the 404 of an absent object,
// the handler never calls the service, and the row is unchanged. A foreign
// organization, an absent carrier and a carrier of another secret give the
// same 404.
func TestCarrierRetire_AgentGetsTheSameNotFound(t *testing.T) {
	f := newRetireFixture(t)
	agent := f.mustAgent(f.admin, "retire-agent")
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO agent_grants (id, org_id, agent_id, permission) VALUES ($1,$2,$3,'adopt_carrier')`, uuid.New(), f.org.ID, agent.ID); err != nil {
		t.Fatalf("grant adopt_carrier: %v", err)
	}
	agentBearer := f.mustToken(identity.KindAgent, agent.ID, "org:"+f.org.ID.String())
	// Positive control: the agent's token is valid and reads this secret.
	if rec := f.do(http.MethodGet, f.listPath(f.dev.ID, ""), agentBearer, nil); rec.Code != http.StatusOK {
		t.Fatalf("agent cannot read the secret at all, the 404 below would prove nothing: %d", rec.Code)
	}
	before := f.row(t, f.devCarrier)
	shape := func(rec *httptest.ResponseRecorder) string {
		m := closedKeys(t, rec.Body.Bytes())
		delete(m, "request_id")
		b, _ := json.Marshal(m)
		return fmt.Sprintf("%d %s", rec.Code, b)
	}
	want := shape(f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), agentBearer, map[string]any{"request_id": "retire-agent-1"}))
	if !strings.HasPrefix(want, "404 ") {
		t.Fatalf("agent retire: %s", want)
	}
	if f.svc.retires.Load() != 0 {
		t.Fatal("the handler passed an agent's retire to the service")
	}
	if f.row(t, f.devCarrier) != before {
		t.Fatal("an agent's retire changed the carrier")
	}
	// Second layer: the actor the handler builds for an agent principal is
	// refused by the service itself, so losing the handler's check alone does
	// not let an agent through.
	sponsor := f.admin.ID
	for name, p := range map[string]identity.Principal{
		"agent":   {Kind: identity.KindAgent, ID: agent.ID, OrgID: f.org.ID, SponsorUserID: &sponsor},
		"service": {Kind: identity.KindService, ID: uuid.New(), OrgID: f.org.ID},
	} {
		if _, err := f.svc.Service.Retire(f.ctx, carriers.RetireRequest{OrgID: f.org.ID, SecretID: f.dev.ID, CarrierID: f.devCarrier,
			RequestID: "retire-agent-svc", Actor: retireActor(p)}); !errors.Is(err, carriers.ErrNotFound) {
			t.Errorf("service accepted the %s actor the handler builds: %v", name, err)
		}
	}
	if f.row(t, f.devCarrier) != before {
		t.Fatal("the service retired a carrier for a non-human actor")
	}

	foreign := newRouteFixtureOn(t, f.pool)
	stranger := foreign.mustAdmin("retire-stranger")
	strangerBearer := foreign.mustToken(identity.KindUser, stranger.ID, "org:"+foreign.org.ID.String())
	foreignPath := fmt.Sprintf("/orgs/%s/secrets/%s/carriers/%s/retire", foreign.org.ID, f.dev.ID, f.devCarrier)
	cases := map[string]*httptest.ResponseRecorder{
		"foreign org":        f.do(http.MethodPost, foreignPath, strangerBearer, nil),
		"absent carrier":     f.do(http.MethodPost, f.path(f.dev.ID, uuid.New()), f.bearer, nil),
		"other secret":       f.do(http.MethodPost, f.path(f.dev.ID, f.prodCarrier), f.bearer, nil),
		"absent secret":      f.do(http.MethodPost, f.path(uuid.New(), f.devCarrier), f.bearer, nil),
		"malformed carrier":  f.do(http.MethodPost, fmt.Sprintf("/orgs/%s/secrets/%s/carriers/x/retire", f.org.ID, f.dev.ID), f.bearer, nil),
		"agent other secret": f.do(http.MethodPost, f.path(f.prod.ID, f.prodCarrier), agentBearer, nil),
	}
	for name, rec := range cases {
		got := shape(rec)
		// The message names the secret id of the path; only the absent-secret
		// case names another id, so compare its class and status.
		if name == "absent secret" || name == "agent other secret" {
			if rec.Code != http.StatusNotFound || !strings.Contains(got, `"error_class":"secret_not_found"`) {
				t.Errorf("%s: %s", name, got)
			}
			continue
		}
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if f.row(t, f.devCarrier) != before || f.row(t, f.prodCarrier) == "" {
		t.Fatal("a refused retire changed a carrier")
	}
}

// TestCarrierRetire_ProdWaitsForAnotherAdmin: a prod secret's carrier is not
// retired by its requester alone: 403 approval_required with the row
// unchanged, the requester cannot approve it, another admin can, and the
// retry with the same request id then answers retired.
func TestCarrierRetire_ProdWaitsForAnotherAdmin(t *testing.T) {
	f := newRetireFixture(t)
	before := f.row(t, f.prodCarrier)
	body := map[string]any{"request_id": "retire-prod-1"}
	for i := 0; i < 2; i++ {
		rec := f.do(http.MethodPost, f.path(f.prod.ID, f.prodCarrier), f.bearer, body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"error_class":"approval_required"`) {
			t.Fatalf("prod retire %d: %d %s", i, rec.Code, rec.Body)
		}
		if f.row(t, f.prodCarrier) != before {
			t.Fatal("a prod retire without approval changed the carrier")
		}
	}
	list, err := f.svc.ListRetireApprovals(f.ctx, f.org.ID, 10)
	if err != nil || len(list) != 1 || !list[0].Retire || list[0].CarrierID != f.prodCarrier || list[0].Status != "requested" {
		t.Fatalf("retire approvals: %+v %v", list, err)
	}
	a := list[0]
	in := deployment.DecideInput{OrgID: f.org.ID, ApprovalID: a.ID, ApproverID: f.admin.ID, ApproverIsUser: true, Approve: true, BindingHash: a.BindingHash}
	if _, err = f.svc.DecideRetire(f.ctx, in); !errors.Is(err, deployment.ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
	in.ApproverID = f.second.ID
	in.ApproverIsUser = false
	if _, err = f.svc.DecideRetire(f.ctx, in); !errors.Is(err, deployment.ErrNotHuman) {
		t.Fatalf("non-human approval: %v", err)
	}
	if f.row(t, f.prodCarrier) != before {
		t.Fatal("a refused decision changed the carrier")
	}
	in.ApproverIsUser = true
	if res, err := f.svc.DecideRetire(f.ctx, in); err != nil || res.Status != "approved" {
		t.Fatalf("second admin approval: %+v %v", res, err)
	}
	rec := f.do(http.MethodPost, f.path(f.prod.ID, f.prodCarrier), f.bearer, body)
	var res CarrierRetireResult
	if rec.Code != http.StatusOK {
		t.Fatalf("retry after approval: %d %s", rec.Code, rec.Body)
	}
	decodeClosed(t, rec.Body.Bytes(), &res)
	if res.Status != "retired" || res.RequestID != "retire-prod-1" || !strings.HasPrefix(f.row(t, f.prodCarrier), "retired|") {
		t.Fatalf("after approval: %+v %s", res, f.row(t, f.prodCarrier))
	}
	// The Mesh card asked for the approval names the secret and the request,
	// never the carrier's place or a fingerprint.
	if len(f.cards.cards) != 1 {
		t.Fatalf("confirmation cards: %+v", f.cards.cards)
	}
	card := f.cards.cards[0]
	if card.Kind != "retire" || card.ApprovalID != a.ID || card.SecretName != "retire-prod" || card.SecretClass != "prod" || card.RequestID != "retire-prod-1" {
		t.Fatalf("retire card: %+v", card)
	}
	for _, s := range []string{fmt.Sprintf("%+v", card), fmt.Sprintf("%#v", card)} {
		if strings.Contains(s, "kfp1:") || strings.Contains(s, retireHost) || strings.Contains(s, retirePath) {
			t.Fatalf("retire card carries a fingerprint or a place: %s", s)
		}
	}
	// The journal of the whole flow carries no fingerprint. Positive control:
	// the carrier row itself does hold one, so the search can see it.
	var carrierRow string
	if err = f.pool.QueryRow(f.ctx, `SELECT row_to_json(c)::text FROM carriers c WHERE id=$1`, f.prodCarrier).Scan(&carrierRow); err != nil || !strings.Contains(carrierRow, carrierVersionFP) {
		t.Fatalf("positive control: the carrier row does not show its fingerprint: %v", err)
	}
	rows, err := f.pool.Query(f.ctx, `SELECT action, row_to_json(a)::text FROM audit_records a WHERE org_id=$1 AND action IN ('carrier.retire','approval.requested','approval.decided')`, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for rows.Next() {
		var action, raw string
		if err = rows.Scan(&action, &raw); err != nil {
			t.Fatal(err)
		}
		actions[action]++
		if strings.Contains(raw, "kfp1:") {
			t.Errorf("%s record carries a fingerprint: %s", action, raw)
		}
	}
	rows.Close()
	if actions["carrier.retire"] < 2 || actions["approval.requested"] != 1 || actions["approval.decided"] != 1 {
		t.Fatalf("journal of the retire flow: %v", actions)
	}
	if !strings.Contains(f.logbuf.String(), "audit record appended") || strings.Contains(f.logbuf.String(), "kfp1:") || strings.Contains(f.logbuf.String(), retirePath) {
		t.Fatalf("journal log lines missing or carrying a fingerprint or a place: %s", f.logbuf)
	}
	// The console sees the retire approval among the others.
	merged := withRetireApprovals(nil, f.svc)
	got, err := merged.GetApproval(f.ctx, f.org.ID, a.ID)
	if err != nil || !got.Retire || got.Status != "approved" {
		t.Fatalf("console view: %+v %v", got, err)
	}
}

// TestCarrierRetire_EdgesAreRefused: trailing data after the body, a human
// without the adopt right and a malformed include_retired are each refused
// with the carrier unchanged.
func TestCarrierRetire_EdgesAreRefused(t *testing.T) {
	f := newRetireFixture(t)
	before := f.row(t, f.devCarrier)
	r := httptest.NewRequest(http.MethodPost, f.path(f.dev.ID, f.devCarrier), strings.NewReader(`{"request_id":"retire-trail-1"}{}`))
	r.Header.Set("Authorization", "Bearer "+f.bearer)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"error_class":"invalid_argument"`) {
		t.Fatalf("trailing data: %d %s", rec.Code, rec.Body)
	}
	viewer := f.mustUser("retire-viewer")
	if _, err := f.tr.CreateMembership(f.ctx, f.org.ID, viewer.ID, tenancy.Org(f.org.ID), string(identity.RoleViewer)); err != nil {
		t.Fatalf("grant viewer: %v", err)
	}
	viewerBearer := f.mustToken(identity.KindUser, viewer.ID, "org:"+f.org.ID.String())
	// Positive control: the viewer reads this secret's carriers.
	if rec = f.do(http.MethodGet, f.listPath(f.dev.ID, ""), viewerBearer, nil); rec.Code != http.StatusOK {
		t.Fatalf("viewer cannot read the carriers, the 404 below would prove nothing: %d", rec.Code)
	}
	if rec = f.do(http.MethodPost, f.path(f.dev.ID, f.devCarrier), viewerBearer, nil); rec.Code != http.StatusNotFound || f.svc.retires.Load() != 0 {
		t.Fatalf("viewer retire: %d %s (service calls %d)", rec.Code, rec.Body, f.svc.retires.Load())
	}
	for _, q := range []string{"?include_retired=1", "?include_retired=TRUE", "?include_retired="} {
		rec = f.do(http.MethodGet, f.listPath(f.dev.ID, q), f.bearer, nil)
		want := http.StatusBadRequest
		if q == "?include_retired=" {
			want = http.StatusOK
		}
		if rec.Code != want {
			t.Errorf("list %s: %d %s", q, rec.Code, rec.Body)
		}
	}
	if f.row(t, f.devCarrier) != before {
		t.Fatal("a refused request changed the carrier")
	}
}

// TestCarrierRetire_RejectedOrExpiredIsRefused: a prod retire whose approval
// another admin rejected, or that expired before anyone decided, answers 403
// permission_denied on retry and leaves the carrier as it was.
func TestCarrierRetire_RejectedOrExpiredIsRefused(t *testing.T) {
	f := newRetireFixture(t)
	other := f.carrier(t, f.prod.ID, "/srv/retire-test/other.env")
	approvalOf := func(carrier uuid.UUID) deployment.Approval {
		t.Helper()
		list, err := f.svc.ListRetireApprovals(f.ctx, f.org.ID, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			if a.CarrierID == carrier {
				return a
			}
		}
		t.Fatalf("no retire approval for %s: %+v", carrier, list)
		return deployment.Approval{}
	}
	ask := func(carrier uuid.UUID, rid string) *httptest.ResponseRecorder {
		return f.do(http.MethodPost, f.path(f.prod.ID, carrier), f.bearer, map[string]any{"request_id": rid})
	}
	refused := func(name string, carrier uuid.UUID, rid, before string) {
		t.Helper()
		rec := ask(carrier, rid)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"error_class":"permission_denied"`) {
			t.Fatalf("%s retry: %d %s", name, rec.Code, rec.Body)
		}
		if f.row(t, carrier) != before {
			t.Fatalf("%s retire changed the carrier", name)
		}
	}

	before := f.row(t, f.prodCarrier)
	if rec := ask(f.prodCarrier, "retire-reject-1"); rec.Code != http.StatusForbidden {
		t.Fatalf("first ask: %d %s", rec.Code, rec.Body)
	}
	a := approvalOf(f.prodCarrier)
	res, err := f.svc.DecideRetire(f.ctx, deployment.DecideInput{OrgID: f.org.ID, ApprovalID: a.ID, ApproverID: f.second.ID, ApproverIsUser: true, Approve: false, BindingHash: a.BindingHash})
	if err != nil || res.Status != "rejected" {
		t.Fatalf("reject: %+v %v", res, err)
	}
	refused("rejected", f.prodCarrier, "retire-reject-1", before)

	before = f.row(t, other)
	if rec := ask(other, "retire-expire-1"); rec.Code != http.StatusForbidden {
		t.Fatalf("first ask: %d %s", rec.Code, rec.Body)
	}
	a = approvalOf(other)
	// The approval's content is frozen by a trigger; only a replica session
	// may age it, as time would.
	conn, err := f.pool.Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(f.ctx, `SET session_replication_role = replica`)
	if err == nil {
		_, err = conn.Exec(f.ctx, `UPDATE approval_requests SET expires_at=requested_at+interval '1 microsecond' WHERE id=$1`, a.ID)
	}
	_, _ = conn.Exec(f.ctx, `RESET session_replication_role`)
	conn.Release()
	if err != nil {
		t.Fatalf("age the approval: %v", err)
	}
	if _, err = f.svc.DecideRetire(f.ctx, deployment.DecideInput{OrgID: f.org.ID, ApprovalID: a.ID, ApproverID: f.second.ID, ApproverIsUser: true, Approve: true, BindingHash: a.BindingHash}); !errors.Is(err, deployment.ErrExpired) {
		t.Fatalf("decide an expired approval: %v", err)
	}
	refused("expired", other, "retire-expire-1", before)
}
