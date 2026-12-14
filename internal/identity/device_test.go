package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func TestBBDeviceFlowLabel(t *testing.T) {
	for _, label := range []string{"Workstation", "\u0420\u0430\u0431\u043e\u0447\u0438\u0439 \u043a\u043e\u043c\u043f\u044c\u044e\u0442\u0435\u0440", strings.Repeat("a", 64)} {
		if !validDeviceLabel(label) {
			t.Fatal("valid label rejected")
		}
	}
	for _, label := range []string{"", " ", strings.Repeat("a", 65), "a\nb", "a\u200db", "a\u00a0b", "a\ue000b", "a\u2028b", string([]byte{0xff})} {
		if validDeviceLabel(label) {
			t.Fatal("unsafe label accepted")
		}
	}
}

func TestBBDeviceFlowConfirmationSnapshot(t *testing.T) {
	d := deviceRow{deviceHash: deviceHash("synthetic-device"), principal: uuid.New(), profile: deviceProfile}
	org, sponsor := uuid.New(), uuid.New()
	scope := "org:" + org.String()
	want := string(d.digest(org, sponsor, scope))
	if string(d.digest(org, sponsor, scope)) != want {
		t.Fatal("positive control: digest is unstable")
	}
	mutations := []func(*deviceRow){func(x *deviceRow) { x.deviceHash = deviceHash("other") }, func(x *deviceRow) { x.principal = uuid.New() }, func(x *deviceRow) { x.profile = "other" }}
	for _, mutate := range mutations {
		x := d
		mutate(&x)
		if string(x.digest(org, sponsor, scope)) == want {
			t.Fatal("snapshot field is not bound")
		}
	}
	if string(d.digest(uuid.New(), sponsor, scope)) == want || string(d.digest(org, uuid.New(), scope)) == want || string(d.digest(org, sponsor, "user:"+sponsor.String())) == want {
		t.Fatal("selection field is not bound")
	}
}

func TestBBDeviceFlowRequiresAAL2BeforeStorage(t *testing.T) {
	s := NewDeviceService(nil)
	for _, session := range []Session{{Principal: Principal{Kind: KindUser}, AAL: AAL1}, {Principal: Principal{Kind: KindAgent}, AAL: AAL2}, {Principal: Principal{Kind: KindService}, AAL: AAL2}} {
		if _, err := s.DescribeConnect(context.Background(), session, "synthetic"); err != ErrDeviceDenied {
			t.Fatal("non-AAL2 human reached storage")
		}
		if err := s.DecideConnect(context.Background(), session, DeviceConnectDecision{Decision: "approve"}); err != ErrDeviceDenied {
			t.Fatal("non-AAL2 human decision reached storage")
		}
	}
	if !deviceHuman(Session{Principal: Principal{Kind: KindUser}, AAL: AAL2}) {
		t.Fatal("positive control: AAL2 human rejected")
	}
}

func TestBBDeviceFlowIssuanceWireIsClosed(t *testing.T) {
	credential := canary.New().Value(1) + "+/=?"
	probe := canary.Of(credential)
	expires := time.Now().Add(90 * 24 * time.Hour)
	p := DevicePoll{Status: "approved", org: uuid.New(), connection: uuid.New(), revision: uuid.New(), issued: IssueResult{Token: NewToken(credential), Scope: "org:" + uuid.NewString(), ExpiresAt: &expires}}
	approved, err := p.WireJSON()
	if err != nil || !probe.In(string(approved)) {
		t.Fatal("positive control: approved wire omitted token")
	}
	var fields map[string]any
	if json.Unmarshal(approved, &fields) != nil || len(fields) != 8 || fields["profile"] != "bb-plugin" ||
		fields["connection_id"] != p.connection.String() || fields["revision"] != p.revision.String() {
		t.Fatal("approved fields differ from closed contract")
	}
	generic, _ := json.Marshal(p)
	for _, surface := range []string{fmt.Sprintf("%+v", p), fmt.Sprintf("%#v", p), string(generic)} {
		if probe.In(surface) {
			t.Fatal("token leaked outside approved wire")
		}
	}
	for _, status := range []string{"authorization_pending", "slow_down", "expired_token", "access_denied"} {
		p.Status = status
		wire, err := p.WireJSON()
		if err != nil || probe.In(string(wire)) {
			t.Fatal("non-approved wire leaked token")
		}
		if json.Unmarshal(wire, &fields) != nil {
			t.Fatal("invalid status wire")
		}
	}
}

func TestBBDeviceFlowIssuedBounds(t *testing.T) {
	now := time.Now().UTC()
	expires := now.Add(90*24*time.Hour - time.Millisecond)
	scope := "org:" + uuid.NewString()
	good := IssueResult{Kind: KindAgent, Scope: scope, Token: NewToken(canary.New().Value(1)), CreatedAt: now, ExpiresAt: &expires}
	if !deviceIssued(good, scope) {
		t.Fatal("positive control: bounded integration issue rejected")
	}
	for _, mutate := range []func(*IssueResult){
		func(x *IssueResult) { x.Kind = KindUser },
		func(x *IssueResult) { x.Scope = "other" },
		func(x *IssueResult) { x.Token = Token{} },
		func(x *IssueResult) { x.ExpiresAt = nil },
		func(x *IssueResult) { e := now.Add(90*24*time.Hour + time.Nanosecond); x.ExpiresAt = &e },
		func(x *IssueResult) { e := now.Add(24 * time.Hour); x.ExpiresAt = &e },
	} {
		x := good
		mutate(&x)
		if deviceIssued(x, scope) {
			t.Fatal("invalid issued credential crossed contract boundary")
		}
	}
}
