package api

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestBBDeviceConnectViewFieldsClosed(t *testing.T) {
	views := []closedFieldsEntry{
		{name: "deviceConnectPageView", typ: reflect.TypeOf(deviceConnectPageView{}), allowed: fieldSet("CSRF", "UserCode", "RequestID", "Client", "Label", "State", "Profile", "Sponsor", "ExpiresAt", "Choices", "SupersedesConnectionID"), nested: map[string]map[string]bool{"Choices": fieldSet("OrgID", "Scope", "ConfirmationHash")}},
	}
	if violations := consoleViewViolations(views); len(violations) != 0 {
		t.Fatal("connect view contains a field outside the approved snapshot")
	}
	// Positive control: a nested credential field must be rejected as well.
	type unsafeChoice struct{ OrgID, Scope, ConfirmationHash, Token string }
	type unsafeView struct{ Choices []unsafeChoice }
	bad := closedFieldsEntry{name: "deviceConnectPageView", typ: reflect.TypeOf(unsafeView{}), allowed: fieldSet("Choices"), nested: views[0].nested}
	if violations := closedFieldsViolations(bad); len(violations) != 1 || !strings.Contains(violations[0], "field Token") {
		t.Fatal("connect field guard did not reject its positive control")
	}
}

func TestBBDeviceConnectPageSnapshot(t *testing.T) {
	view := deviceConnectPageView{CSRF: "test-csrf", UserCode: "BCDF-GHJK", RequestID: "request-reference", Client: "bb-plugin", Label: "<b>Connect this installation</b>", State: "pending", Profile: "bb-plugin", Sponsor: "human-reference", ExpiresAt: "2030-01-01 12:00 UTC", Choices: []deviceConnectChoiceView{{OrgID: "organization-reference", Scope: "team/project", ConfirmationHash: "snapshot-reference"}}}
	var out bytes.Buffer
	if err := consoleConnectTemplates.ExecuteTemplate(&out, "connect", view); err != nil {
		t.Fatal("connect template failed")
	}
	body := out.String()
	for _, want := range []string{"&lt;b&gt;Connect this installation&lt;/b&gt;", "request-reference", "human-reference", "organization-reference", "team/project", "bb-plugin", "2030-01-01 12:00 UTC", `name="confirmation_hash" value="snapshot-reference"`, `name="request_id" value="request-reference"`, `name="org_id" value="organization-reference"`, `name="scope" value="team/project"`, `name="csrf" value="test-csrf"`, `name="code" value="BCDF-GHJK"`, `value="approve"`, `value="deny"`} {
		if !strings.Contains(body, want) {
			t.Fatal("connect page omitted a snapshot field or decision control")
		}
	}
	for _, forbidden := range []string{"<b>", `name="principal"`, `name="profile"`, `name="sponsor"`, `name="device_code"`, `name="token"`, "<script", " onclick"} {
		if strings.Contains(body, forbidden) {
			t.Fatal("connect page exposed an unsafe field or executable label")
		}
	}
	// Positive controls: the pending view actually has actions; each terminal
	// state must remove them while explaining what happened.
	for _, state := range []string{"approved", "denied", "expired", "unavailable"} {
		view.State = state
		out.Reset()
		if err := consoleConnectTemplates.ExecuteTemplate(&out, "connect", view); err != nil {
			t.Fatal("terminal template failed")
		}
		if strings.Contains(out.String(), `value="approve"`) || strings.Contains(out.String(), `value="deny"`) {
			t.Fatal("terminal page offered another decision")
		}
		if !strings.Contains(out.String(), state) {
			t.Fatal("terminal page omitted its state")
		}
	}
}
