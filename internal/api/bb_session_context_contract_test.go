package api

import (
	"strings"
	"testing"
)

func TestBBPluginSessionContextContract(t *testing.T) {
	doc := integrationDocument(t)
	body := contractAt(doc, "paths", "/v1/deployments", "post", "requestBody", "content", "application/json", "schema")
	contractAt(doc, "components", "schemas").(map[string]any)["DeploymentContextFixture"] = body
	schema := integrationSchema(t, doc, "DeploymentContextFixture")
	request := func() map[string]any {
		return map[string]any{
			"secret": "application-token", "runner_id": "11111111-1111-4111-8111-111111111111",
			"target": map[string]any{"kind": "env-file", "path": "/srv/app/credentials", "uid": 1001, "gid": 1001},
		}
	}
	if err := schema.Validate(request()); err != nil {
		t.Fatal("ordinary deployment without context rejected")
	}
	for _, ref := range []string{"session-1", strings.Repeat("x", 128), strings.Repeat("界", 128)} {
		b := request()
		b["context"] = map[string]any{"session_ref": ref}
		if err := schema.Validate(b); err != nil {
			t.Fatal("valid client-asserted session context rejected")
		}
	}
	for _, context := range []any{
		map[string]any{}, map[string]any{"session_ref": ""}, map[string]any{"session_ref": strings.Repeat("x", 129)},
		map[string]any{"session_ref": strings.Repeat("界", 129)}, map[string]any{"session_ref": "bad\x00ref"},
		map[string]any{"SESSION_REF": "session-1"}, map[string]any{"session_ref": "session-1", "actor": "admin"},
		map[string]any{"session_ref": nil}, map[string]any{"session_ref": 1}, nil, "session-1",
	} {
		b := request()
		b["context"] = context
		if err := schema.Validate(b); err == nil {
			t.Fatal("invalid session context admitted by deployment contract")
		}
	}
	for _, field := range []string{"reason", "requester_via", "actor", "aal"} {
		b := request()
		b[field] = "client-asserted"
		if err := schema.Validate(b); err == nil {
			t.Fatalf("unapproved deployment field admitted: %s", field)
		}
	}
}
