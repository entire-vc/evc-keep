package api

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

type bbDeviceFixture struct {
	*routeFixture
	svc   *identity.DeviceService
	human identity.Session
}

func newBBDeviceFixture(t *testing.T) *bbDeviceFixture {
	t.Helper()
	f := newRouteFixtureOn(t, scratchPool(t))
	logger := obs.New(f.logbuf)
	f.ir = identity.NewRepo(f.pool).WithJournal(audit.NewJournal(f.pool).WithLogger(logger))
	f.router = NewRouter(logger, f.pool, Deps{Identity: f.ir, PublicURL: "https://keep.example.test"})
	u := f.mustAdmin("sponsor")
	return &bbDeviceFixture{f, identity.NewDeviceService(f.ir), identity.Session{Principal: identity.Principal{OrgID: f.org.ID, ID: u.ID, Kind: identity.KindUser}, AAL: identity.AAL2}}
}

func (f *bbDeviceFixture) start() (device, human string) {
	f.t.Helper()
	r := f.do("POST", "/v1/auth/device/start", "", map[string]string{"client": "bb-plugin", "label": "Test workstation"})
	bbCache(f.t, r)
	var wire struct {
		Device            string `json:"device_code"`
		Human             string `json:"user_code"`
		Expires, Interval int
		URI               string `json:"verification_uri"`
		Complete          string `json:"verification_uri_complete"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &wire) != nil || wire.Device == "" || wire.Human == "" || wire.Interval != 5 || wire.URI != "https://keep.example.test/console/connect" || wire.Complete != wire.URI+"?code="+wire.Human {
		f.t.Fatal("start response differs from contract")
	}
	var fields map[string]any
	if json.Unmarshal(r.Body.Bytes(), &fields) != nil || len(fields) != 6 || fields["expires_in"] != float64(600) {
		f.t.Fatal("start fields or expiration differ from contract")
	}
	var dh, uh []byte
	var remaining float64
	if f.pool.QueryRow(f.ctx, `SELECT device_hash,user_hash,extract(epoch FROM expires_at-clock_timestamp()) FROM device_requests ORDER BY expires_at DESC LIMIT 1`).Scan(&dh, &uh, &remaining) != nil {
		f.t.Fatal("start did not persist request")
	}
	wantD, wantU := sha256.Sum256([]byte(wire.Device)), sha256.Sum256([]byte(wire.Human))
	if string(dh) != string(wantD[:]) || string(uh) != string(wantU[:]) || remaining < 595 || remaining > 600 {
		f.t.Fatal("credentials were not stored as hashes with 600s expiration")
	}
	if canary.Of(wire.Device).In(f.logbuf.String()) || canary.Of(wire.Human).In(f.logbuf.String()) {
		f.t.Fatal("start code leaked into logs")
	}
	return wire.Device, wire.Human
}

func (f *bbDeviceFixture) decision(human, decision string) identity.DeviceConnectDecision {
	f.t.Helper()
	v, err := f.svc.DescribeConnect(f.ctx, f.human, human)
	if err != nil || v.Client != "bb-plugin" || v.Profile != "bb-plugin" || len(v.Choices) == 0 {
		f.t.Fatal("AAL2 human could not describe request")
	}
	for _, choice := range v.Choices {
		if choice.Scope == "org:"+f.org.ID.String() {
			return identity.DeviceConnectDecision{RequestID: v.RequestID, UserCode: human, Decision: decision, OrgID: choice.OrgID, Scope: choice.Scope, ConfirmationHash: choice.ConfirmationHash}
		}
	}
	f.t.Fatal("live sponsor organization missing from choices")
	return identity.DeviceConnectDecision{}
}

func (f *bbDeviceFixture) poll(device, want string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := f.do("POST", "/v1/auth/device/poll", "", map[string]string{"device_code": device})
	bbCache(f.t, r)
	var fields map[string]any
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &fields) != nil || fields["status"] != want {
		f.t.Fatalf("poll did not return %s (HTTP %d)", want, r.Code)
	}
	if want != "approved" && len(fields) != 1 {
		f.t.Fatal("non-approved poll exposed extra fields")
	}
	if canary.Of(device).In(r.Body.String() + f.logbuf.String()) {
		f.t.Fatal("device credential leaked through poll or logs")
	}
	return r
}

func TestBBDeviceFlowPendingDeniedAndSlowDown(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, human := f.start()
	f.poll(device, "authorization_pending")
	f.poll(device, "slow_down")
	var interval int
	if f.pool.QueryRow(f.ctx, `SELECT poll_interval FROM device_requests`).Scan(&interval) != nil || interval != 10 {
		t.Fatal("early polling did not add five seconds")
	}
	d := f.decision(human, "deny")
	if err := f.svc.DecideConnect(f.ctx, f.human, d); err != nil {
		t.Fatal("denial failed")
	}
	f.poll(device, "access_denied")
	if err := f.svc.DecideConnect(f.ctx, f.human, d); err != identity.ErrDeviceDecided {
		t.Fatal("decided request replay accepted")
	}
	var count int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM tokens WHERE kind=$1`, string(identity.KindAgent)).Scan(&count) != nil || count != 0 {
		t.Fatal("non-approved flow issued a token")
	}
}

func TestBBDeviceFlowExpired(t *testing.T) {
	f := newBBDeviceFixture(t)
	code := canary.New().Value(1)
	dh, uh := sha256.Sum256([]byte(code)), sha256.Sum256([]byte("expired-human"))
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO device_requests (id,principal_id,device_hash,user_hash,client,label,profile,expires_at) VALUES ($1,$2,$3,$4,'bb-plugin','Expired test','bb-plugin',clock_timestamp()-interval '1 second')`, uuid.New(), uuid.New(), dh[:], uh[:]); err != nil {
		t.Fatal("seed expired request")
	}
	f.poll(code, "expired_token")
	if _, err := f.svc.DescribeConnect(f.ctx, f.human, "expired-human"); err == nil {
		t.Fatal("expired request appeared in human UI")
	}
	f.poll("unknown-device", "expired_token")
}

func TestBBDeviceFlowDecisionBinding(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, human := f.start()
	d := f.decision(human, "approve")
	for _, mutate := range []func(*identity.DeviceConnectDecision){
		func(x *identity.DeviceConnectDecision) { x.ConfirmationHash = strings.Repeat("0", 64) },
		func(x *identity.DeviceConnectDecision) { x.Scope = "user:" + f.human.Principal.ID.String() },
		func(x *identity.DeviceConnectDecision) { x.OrgID = uuid.New() },
		func(x *identity.DeviceConnectDecision) { x.RequestID = uuid.New() },
		func(x *identity.DeviceConnectDecision) { x.UserCode = "other" },
	} {
		x := d
		mutate(&x)
		if err := f.svc.DecideConnect(f.ctx, f.human, x); err == nil {
			t.Fatal("modified decision accepted")
		}
	}
	for _, session := range []identity.Session{
		{Principal: f.human.Principal, AAL: identity.AAL1},
		{Principal: identity.Principal{OrgID: f.org.ID, ID: f.human.Principal.ID, Kind: identity.KindAgent}, AAL: identity.AAL2},
	} {
		if _, err := f.svc.DescribeConnect(f.ctx, session, human); err != identity.ErrDeviceDenied {
			t.Fatal("non-AAL2 human description allowed")
		}
		if err := f.svc.DecideConnect(f.ctx, session, d); err != identity.ErrDeviceDenied {
			t.Fatal("non-AAL2 human decision allowed")
		}
	}
	if err := f.svc.DecideConnect(f.ctx, f.human, d); err != nil {
		t.Fatal("positive control: original decision rejected")
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM memberships WHERE user_id=$1`, f.human.Principal.ID); err != nil {
		t.Fatal("revoke sponsor")
	}
	f.poll(device, "access_denied")
}

func TestBBDeviceFlowSponsorDowngradeAndRevocation(t *testing.T) {
	for _, change := range []string{
		`UPDATE memberships SET role='viewer' WHERE user_id=$1`,
		`DELETE FROM memberships WHERE user_id=$1`,
		`UPDATE users SET status='removed',removed_at=clock_timestamp() WHERE id=$1`,
	} {
		t.Run(strings.Fields(change)[0]+"_"+strings.Fields(change)[1], func(t *testing.T) {
			f := newBBDeviceFixture(t)
			device, human := f.start()
			d := f.decision(human, "approve")
			if f.svc.DecideConnect(f.ctx, f.human, d) != nil {
				t.Fatal("approve")
			}
			if _, err := f.pool.Exec(f.ctx, change, f.human.Principal.ID); err != nil {
				t.Fatal("change sponsor")
			}
			f.poll(device, "access_denied")
			var n int
			if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM agents`).Scan(&n) != nil || n != 0 {
				t.Fatal("invalid sponsor issued an agent")
			}
		})
	}
}

func TestBBDeviceFlowSnapshotCannotBeRewritten(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, human := f.start()
	d := f.decision(human, "approve")
	if f.svc.DecideConnect(f.ctx, f.human, d) != nil {
		t.Fatal("approve")
	}
	for _, change := range []string{
		`UPDATE device_requests SET scope='user:'||sponsor_id::text`,
		`UPDATE device_requests SET label='Other workstation'`,
		`UPDATE device_requests SET principal_id=gen_random_uuid()`,
		`UPDATE device_requests SET device_hash=decode(repeat('00',32),'hex')`,
		`UPDATE device_requests SET confirmation_hash=decode(repeat('00',32),'hex')`,
		`UPDATE device_requests SET sponsor_role='viewer'`,
		`UPDATE device_requests SET state='pending',confirmation_hash=NULL`,
	} {
		if _, err := f.pool.Exec(f.ctx, change); err == nil {
			t.Fatal("confirmed snapshot was rewritten")
		}
	}
	var label string
	if f.pool.QueryRow(f.ctx, `SELECT label FROM device_requests WHERE id=$1`, d.RequestID).Scan(&label) != nil || label != "Test workstation" {
		t.Fatal("positive control: frozen request changed")
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM memberships WHERE user_id=$1`, f.human.Principal.ID); err != nil {
		t.Fatal("revoke sponsor")
	}
	f.poll(device, "access_denied")
}

func TestBBDeviceFlowClientProfileScopeTamper(t *testing.T) {
	f := newBBDeviceFixture(t)
	f.start()
	for i, body := range []map[string]string{
		{"client": "other", "label": "Test"},
		{"client": "bb-plugin", "label": "Test", "profile": "other"},
		{"client": "bb-plugin", "label": "Test", "scope": "org:" + f.org.ID.String()},
		{"client": "bb-plugin", "label": "Test", "principal_id": uuid.NewString()},
	} {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "/v1/auth/device/start", strings.NewReader(string(raw)))
		req.RemoteAddr = "192.0.2." + []string{"10", "11", "12", "13"}[i] + ":8000"
		r := httptest.NewRecorder()
		f.router.ServeHTTP(r, req)
		bbCache(t, r)
		if r.Code != 400 {
			t.Fatal("modified start contract accepted")
		}
	}
	var n int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM device_requests`).Scan(&n) != nil || n != 1 {
		t.Fatal("rejected input changed persistent state")
	}
}

func TestBBDeviceFlowSelfRevoke(t *testing.T) {
	f := newBBDeviceFixture(t)
	bearer := f.mustToken(identity.KindUser, f.human.Principal.ID, "org:"+f.org.ID.String())
	other := f.mustToken(identity.KindUser, f.human.Principal.ID, "org:"+f.org.ID.String())
	path := "/v1/tokens/self"
	if r := f.do(http.MethodDelete, path+"?token_id="+uuid.NewString(), bearer, nil); r.Code != 400 {
		t.Fatal("client-selected token accepted")
	}
	if _, err := f.ir.Authenticate(f.ctx, identity.NewToken(bearer)); err != nil {
		t.Fatal("rejected request revoked token")
	}
	r := f.do(http.MethodDelete, path, bearer, nil)
	if r.Code != 200 {
		t.Fatal("self-revoke failed")
	}
	if r = f.do(http.MethodDelete, path, bearer, nil); r.Code != 401 {
		t.Fatal("revoked credential accepted on follow-up")
	}
	if _, err := f.ir.Authenticate(f.ctx, identity.NewToken(other)); err != nil {
		t.Fatal("self-revoke affected another token")
	}
	for _, surface := range []string{r.Body.String(), f.logbuf.String()} {
		if canary.Of(bearer).In(surface) || canary.Of(other).In(surface) {
			t.Fatal("credential leaked during self-revoke")
		}
	}
	var n int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_records WHERE action=$1`, string(audit.ActionTokenRevoke)).Scan(&n) != nil || n != 1 {
		t.Fatal("self-revoke did not append exactly one audit record")
	}
}
