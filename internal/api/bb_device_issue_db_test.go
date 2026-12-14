package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

func (f *bbDeviceFixture) approve(human string) {
	f.t.Helper()
	if f.svc.DecideConnect(f.ctx, f.human, f.decision(human, "approve")) != nil {
		f.t.Fatal("approve device request")
	}
}

func (f *bbDeviceFixture) issued(r *httptest.ResponseRecorder) string {
	f.t.Helper()
	var fields map[string]any
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &fields) != nil || fields["status"] != "approved" || len(fields) != 8 {
		f.t.Fatal("approved poll did not return the closed success contract")
	}
	raw, ok := fields["token"].(string)
	if !ok || raw == "" || fields["org_id"] != f.org.ID.String() || fields["scope"] != "org:"+f.org.ID.String() || fields["profile"] != "bb-plugin" {
		f.t.Fatal("issued token claims differ from confirmed snapshot")
	}
	p, err := f.ir.Authenticate(f.ctx, identity.NewToken(raw))
	if err != nil || p.Kind != identity.KindAgent || p.IntegrationProfile != identity.ProfileBBPlugin || p.OrgID != f.org.ID || p.Scope != fields["scope"] || p.TokenID == uuid.Nil {
		f.t.Fatal("issued token does not authenticate with server profile")
	}
	var principal uuid.UUID
	var ttl float64
	var hash []byte
	var name string
	if err := f.pool.QueryRow(f.ctx, `SELECT d.principal_id,extract(epoch FROM t.expires_at-t.created_at),t.token_hash,a.name
		FROM device_requests d JOIN agents a ON a.id=d.principal_id JOIN tokens t ON t.principal_id=a.id
		WHERE t.id=$1 AND d.state='consumed'`, p.TokenID).Scan(&principal, &ttl, &hash, &name); err != nil || principal != p.ID || ttl < (90*24*time.Hour-time.Second).Seconds() || ttl > (90*24*time.Hour).Seconds() || !bytes.Equal(hash, identity.HashToken(identity.NewToken(raw))) || name != "bb-plugin:Test workstation" {
		f.t.Fatal("issued row, hash, name or 90d expiration differs from confirmation")
	}
	return raw
}

func (f *bbDeviceFixture) noIssuedLeak(raw string, surfaces ...string) {
	f.t.Helper()
	for _, table := range []string{"tokens", "agents", "device_requests", "audit_records"} {
		var rows string
		if f.pool.QueryRow(f.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(t))::text,'[]') FROM `+table+` t`).Scan(&rows) != nil {
			f.t.Fatal("capture persistent credential surfaces")
		}
		surfaces = append(surfaces, rows)
	}
	surfaces = append(surfaces, f.logbuf.String())
	bbNoCanary(f.t, raw, surfaces...)
	bbNoCanary(f.t, strings.TrimPrefix(raw, "keep_a_"), surfaces...)
	var n int
	if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_records WHERE action=$1`, string(audit.ActionTokenIssue)).Scan(&n) != nil || n != 1 {
		f.t.Fatal("successful poll did not append exactly one issue audit")
	}
}

func TestBBDeviceFlowApprovedReplayAndSelfRevoke(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, human := f.start()
	f.approve(human)
	r := f.poll(device, "approved")
	raw := f.issued(r)
	// Only this success body may carry the token, never even its headers.
	f.noIssuedLeak(raw, headers(r))
	replay := f.poll(device, "expired_token")
	view, err := f.svc.DescribeConnect(f.ctx, f.human, human)
	if err == nil {
		t.Fatal("consumed request remained available to human UI")
	}
	viewJSON, _ := json.Marshal(view)
	f.noIssuedLeak(raw, everything(replay), string(viewJSON))
	if r = f.do("DELETE", "/v1/tokens/self", raw, nil); r.Code != 200 {
		t.Fatal("integration token could not revoke itself")
	}
	if next := f.do("DELETE", "/v1/tokens/self", raw, nil); next.Code != 401 {
		t.Fatal("revoked integration token accepted on follow-up")
	} else {
		f.noIssuedLeak(raw, everything(r), everything(next))
	}
	var via string
	if f.pool.QueryRow(f.ctx, `SELECT actor_via FROM audit_records WHERE action=$1`, string(audit.ActionTokenRevoke)).Scan(&via) != nil || via != string(audit.ViaBBPlugin) {
		t.Fatal("self-revoke audit lost the authenticated integration provenance")
	}
}

func TestBBDeviceFlowPollHashBinding(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		t.Run(map[bool]string{false: "confirmed", true: "forged"}[tamper], func(t *testing.T) {
			f := newBBDeviceFixture(t)
			device, human := f.start()
			if !tamper {
				f.approve(human)
				r := f.poll(device, "approved")
				f.noIssuedLeak(f.issued(r), headers(r))
				return
			}
			// Seed an untrusted persisted decision rather than bypassing the
			// confirmation guard under test with an internal service mock.
			if _, err := f.pool.Exec(f.ctx, `UPDATE device_requests SET state='approved',org_id=$1,sponsor_id=$2,scope=$3,sponsor_role='admin',confirmation_hash=decode(repeat('00',32),'hex')`, f.org.ID, f.human.Principal.ID, "org:"+f.org.ID.String()); err != nil {
				t.Fatal("seed forged persisted confirmation")
			}
			f.poll(device, "access_denied")
			var n int
			if f.pool.QueryRow(f.ctx, `SELECT count(*) FROM agents`).Scan(&n) != nil || n != 0 {
				t.Fatal("forged confirmation persisted an agent")
			}
		})
	}
}

func TestBBDeviceFlowConcurrentPoll(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, human := f.start()
	f.approve(human)
	const clients = 8
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, clients)
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- f.do("POST", "/v1/auth/device/poll", "", map[string]string{"device_code": device})
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var raw string
	var approved int
	var surfaces []string
	for r := range results {
		bbCache(t, r)
		var fields map[string]any
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &fields) != nil {
			t.Fatal("concurrent poll returned an error")
		}
		if fields["status"] == "approved" {
			approved++
			raw = f.issued(r)
			surfaces = append(surfaces, headers(r))
		} else {
			if fields["status"] != "expired_token" || len(fields) != 1 {
				t.Fatal("concurrent replay returned unexpected fields or state")
			}
			surfaces = append(surfaces, everything(r))
		}
	}
	if approved != 1 {
		t.Fatal("concurrent polls did not issue exactly once")
	}
	var agents, tokens int
	if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM agents),(SELECT count(*) FROM tokens WHERE kind=$1)`, string(identity.KindAgent)).Scan(&agents, &tokens) != nil || agents != 1 || tokens != 1 {
		t.Fatal("concurrent polls persisted multiple agents or tokens")
	}
	f.noIssuedLeak(raw, surfaces...)
}

func headers(r *httptest.ResponseRecorder) string {
	b, _ := json.Marshal(r.Header())
	return string(b)
}

func TestBBDeviceFlowAuditFailureRollsBackIssue(t *testing.T) {
	f := newBBDeviceFixture(t)
	device, human := f.start()
	f.approve(human)
	if _, err := f.pool.Exec(f.ctx, `CREATE FUNCTION reject_device_issue() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test journal unavailable'; END $$;
		CREATE TRIGGER reject_device_issue BEFORE INSERT ON audit_records FOR EACH ROW EXECUTE FUNCTION reject_device_issue()`); err != nil {
		t.Fatal("install audit failure control")
	}
	r := f.do("POST", "/v1/auth/device/poll", "", map[string]string{"device_code": device})
	bbCache(t, r)
	if r.Code != 503 {
		t.Fatal("journal failure did not deny issuance")
	}
	var n int
	var state string
	if f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM agents)+(SELECT count(*) FROM tokens WHERE kind=$1),state FROM device_requests`, string(identity.KindAgent)).Scan(&n, &state) != nil || n != 0 || state != "approved" {
		t.Fatal("journal failure committed partial issuance")
	}
	if _, err := f.pool.Exec(f.ctx, `DROP TRIGGER reject_device_issue ON audit_records; DROP FUNCTION reject_device_issue()`); err != nil {
		t.Fatal("remove audit failure control")
	}
	approved := f.poll(device, "approved")
	raw := f.issued(approved)
	f.noIssuedLeak(raw, everything(r), headers(approved))
}
