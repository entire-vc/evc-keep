package api

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

// These are interface tests, not a device-flow implementation or an auth mock.
// Runtime issuance, races, middleware and leak interception belong to the
// implementation's tests.
var integrationOperations = map[string]string{
	"POST /v1/auth/device/start":                              "DeviceStartReconnectRequest",
	"POST /v1/auth/device/poll":                               "DevicePollRequest",
	"DELETE /v1/tokens/self":                                  "",
	"GET /console/connect":                                    "",
	"POST /console/connect":                                   "ConnectDecisionWithReconnect",
	"GET /console/connections/{connection_id}/mappings":       "",
	"POST /console/connections/{connection_id}/mappings":      "IntegrationHostMappingDecision",
	"GET /orgs/{org_id}/connections/{connection_id}/mappings": "",
	"GET /orgs/{org_id}/runners":                              "",
	"GET /orgs/{org_id}/secrets/{secret_id}/rotations":        "",
}

func integrationDocument(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func contractAt(doc map[string]any, keys ...string) any {
	var value any = doc
	for _, key := range keys {
		m, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = m[key]
	}
	return value
}

func contractEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func integrationContractProblems(doc map[string]any) []string {
	var problems []string
	check := func(want any, path ...string) {
		if !contractEqual(contractAt(doc, path...), want) {
			problems = append(problems, strings.Join(path, "/"))
		}
	}
	for route, body := range integrationOperations {
		method, path, _ := strings.Cut(route, " ")
		base := []string{"paths", path, strings.ToLower(method)}
		check(nil, append(base, "x-keep-implementation")...)
		if body != "" {
			media := "application/json"
			if strings.HasPrefix(path, "/console/") {
				media = "application/x-www-form-urlencoded"
			}
			check(true, append(base, "requestBody", "required")...)
			check("#/components/schemas/"+body, append(base, "requestBody", "content", media, "schema", "$ref")...)
		}
		if path == "/console/connect" {
			check(map[string]any{"principal": "human", "aal": 2, "csrf": "required", "origin": "same-origin"}, append(base, "x-keep-auth")...)
			check([]any{map[string]any{"consoleSession": []any{}}}, append(base, "security")...)
		} else if path == "/console/connections/{connection_id}/mappings" {
			check(map[string]any{"principal": "human", "aal": 2, "csrf": "required", "origin": "same-origin", "role": "admin"}, append(base, "x-keep-auth")...)
			check([]any{map[string]any{"consoleSession": []any{}}}, append(base, "security")...)
			check("(^|; )frame-ancestors 'none'($|;)", append(base, "responses", "200", "headers", "Content-Security-Policy", "schema", "pattern")...)
			for header, value := range map[string]string{
				"X-Frame-Options": "DENY",
				"Cache-Control":   "no-store",
				"Pragma":          "no-cache",
			} {
				check(value, append(base, "responses", "200", "headers", header, "schema", "const")...)
			}
		} else if strings.Contains(path, "/auth/device/") {
			check([]any{}, append(base, "security")...)
			for header, value := range map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache"} {
				check(value, append(base, "responses", "200", "headers", header, "schema", "const")...)
			}
		} else {
			check([]any{map[string]any{"bearerAuth": []any{}}}, append(base, "security")...)
		}
	}
	check("read_metadata", "paths", "/orgs/{org_id}/runners", "get", "x-keep-permission")
	check("read_metadata", "paths", "/orgs/{org_id}/secrets/{secret_id}/rotations", "get", "x-keep-permission")
	check("read_metadata", "paths", "/orgs/{org_id}/connections/{connection_id}/mappings", "get", "x-keep-permission")
	for header, value := range map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache"} {
		check(value, "paths", "/orgs/{org_id}/connections/{connection_id}/mappings", "get", "responses", "200", "headers", header, "schema", "const")
	}
	for route, response := range map[string]string{
		"POST /v1/auth/device/start":                              "DeviceStartResponse",
		"POST /v1/auth/device/poll":                               "DevicePollResponse",
		"DELETE /v1/tokens/self":                                  "TokenSelfRevokeResult",
		"GET /orgs/{org_id}/connections/{connection_id}/mappings": "IntegrationHostMapping",
		"GET /orgs/{org_id}/runners":                              "RunnerList",
		"GET /orgs/{org_id}/secrets/{secret_id}/rotations":        "RotationList",
	} {
		method, path, _ := strings.Cut(route, " ")
		check("#/components/schemas/"+response, "paths", path, strings.ToLower(method), "responses", "200", "content", "application/json", "schema", "$ref")
	}
	for _, header := range []string{"Cache-Control", "Pragma"} {
		value := "no-store"
		if header == "Pragma" {
			value = "no-cache"
		}
		check(value, "components", "responses", "DeviceError", "headers", header, "schema", "const")
	}
	for _, name := range []string{"expires_at", "rotate_every", "rotation_due_at"} {
		if contractAt(doc, "components", "schemas", "Secret", "properties", name) == nil {
			problems = append(problems, "Secret/"+name)
		}
	}
	check(true, "components", "schemas", "Secret", "properties", "rotation_due_at", "readOnly")
	for _, name := range []string{"expires_at", "rotate_every"} {
		if contractAt(doc, "components", "schemas", "CreateSecretRequest", "properties", name) == nil {
			problems = append(problems, "CreateSecretRequest/"+name)
		}
	}
	check(map[string]any{
		"code_ttl_seconds": 600, "poll_interval_seconds": 5, "token_ttl_seconds": 7776000,
		"binding":  []string{"device_code_hash", "principal_id", "org_id", "scope", "profile", "sponsor_id"},
		"issuance": "atomic-first-approved-poll", "token_storage": "hash-only",
		"poll_identity_source": "confirmed-binding-only", "requester_profile_source": "authenticated-token",
		"state_responses": map[string]any{
			"pending": []string{"authorization_pending", "slow_down"}, "approved": []string{"approved"},
			"consumed": []string{"expired_token"}, "denied": []string{"access_denied"}, "expired": []string{"expired_token"},
		},
		"credential_surfaces":  []string{"start.device_code", "first-approved-poll.token"},
		"forbidden_surfaces":   []string{"logs", "audit", "events", "tools", "plugin-ui", "model-context"},
		"user_code_visibility": []string{"human-plugin-ui", "human-console"},
		"audit_fields":         []string{"device_request_id", "request_hash_prefix"},
		"audit_actions":        []string{"integration.connect.requested", "integration.connect.approved", "integration.connect.denied", "integration.connect.issued", "integration.connect.expired", "token.self_revoked"},
		"issuance_actor_via":   "console",
	}, "x-keep-device-flow")
	check(map[string]any{
		"profile": "bb-plugin", "principal_kind": "agent", "principal_prefix": "bb-plugin:",
		"permissions": []string{"read_metadata", "deploy"}, "permission_rule": "intersect-sponsor-role",
		"target_kinds": []string{"env-file", "mcp-config"}, "always_human": true,
		"decision_channel": "console", "decision_aal": 2, "actor_via": "bb-plugin",
		"requester_via": "bb-plugin", "session_ref_trust": "client-asserted",
		"denied_operations": []string{"approve", "rotate", "create_ref", "manage_runners", "exec_with_secret", "adopt_carrier", "input-link", "mesh", "write_host_mapping"},
	}, "x-keep-integration-profiles", "bb-plugin")
	check(map[string]any{
		"connection_id_source":               "server-issued",
		"revision_source":                    "server-issued",
		"poll_response_schema":               "DevicePollApprovedWithConnection",
		"reconnect_start_schema":             "DeviceStartReconnectRequest",
		"reconnect_confirm_schema":           "ConnectDecisionWithReconnect",
		"reconnect_behavior":                 "new-connection-and-revision",
		"reconnect_link":                     "confirmed-supersedes-connection-id",
		"reconnect_supersede_authority":      "sponsor-or-org-admin",
		"reconnect_supersede_check_points":   []string{"console-confirm", "atomic-poll-issue"},
		"reconnect_unauthorized_policy":      "fail-closed-preserve-prior",
		"reconnect_invalidation_moment":      "atomic-on-new-token-issuance-or-self-revoke",
		"independent_connections_policy":     "unaffected",
		"revoke_behavior":                    "invalidate-connection-and-revision",
		"revoke_triggers":                    []string{"token-self-revoke", "admin-token-revoke", "confirmed-reconnect-supersede", "sponsor-role-loss"},
		"admin_revoke_route":                 "POST /orgs/{org_id}/tokens/{token_id}/revoke",
		"post_revoke_read_write_policy":      "fail-closed-all-callers",
		"write_channel":                      "console",
		"write_principal":                    "human",
		"write_role":                         "admin",
		"write_aal":                          2,
		"write_csrf":                         "required",
		"write_origin":                       "same-origin",
		"confirmation_challenge_source":      "console-get-server-issued",
		"confirmation_challenge_ttl_seconds": 300,
		"confirmation_challenge_single_use":  true,
		"confirmation_session_binding":       []string{"confirmation_id", "session_id", "admin_principal_id"},
		"confirmation_url_form_match":        "connection_id",
		"confirmation_revocation_triggers":   []string{"session-logout-or-revoke", "aal2-loss", "admin-role-change", "ttl-expiry", "connection-revoke", "revision-change"},
		"write_binding":                      []string{"org_id", "connection_id", "revision", "host_id", "runner_id"},
		"write_freshness_checks":             []string{"active-org", "active-connection", "current-revision", "active-runner", "current-admin-role", "active-aal2-session", "unconsumed-challenge", "url-form-connection-match"},
		"write_agent_token_policy":           "fail-closed",
		"read_permission":                    "read_metadata",
		"read_authority":                     "keep-only",
		"read_stale_revision_policy":         "fail-closed",
		"read_revoked_runner_policy":         "fail-closed",
		"forbidden_fields":                   []string{"value", "plaintext", "secret_value", "token", "device_code", "fingerprint", "length"},
		"audit_actions":                      []string{"integration.mapping.confirmed", "integration.connection.revoked"},
		"write_actor_via":                    "console",
	}, "x-keep-integration-mapping")
	for _, implementedSchema := range []string{"DeviceStartReconnectRequest", "ConnectDecisionWithReconnect", "DevicePollApprovedWithConnection"} {
		check(nil, "components", "schemas", implementedSchema, "x-keep-implementation")
	}
	// Traverse all newly exposed object schemas, including nested objects and
	// references. A closed envelope with an open labels/result object is unsafe.
	visited := map[string]bool{}
	var walk func(any, string)
	walk = func(value any, path string) {
		switch node := value.(type) {
		case map[string]any:
			if node["type"] == "object" && node["additionalProperties"] != false {
				problems = append(problems, "open object: "+path)
			}
			if ref, ok := node["$ref"].(string); ok && strings.HasPrefix(ref, "#/components/schemas/") && !visited[ref] {
				visited[ref] = true
				name := strings.TrimPrefix(ref, "#/components/schemas/")
				target := contractAt(doc, "components", "schemas", name)
				if target == nil {
					problems = append(problems, "missing schema: "+name)
				}
				walk(target, name)
			}
			for key, child := range node {
				walk(child, path+"/"+key)
			}
		case []any:
			for _, child := range node {
				walk(child, path+"/item")
			}
		}
	}
	for _, name := range []string{"DeviceStartRequest", "DeviceStartReconnectRequest", "DeviceStartResponse", "DevicePollRequest", "DevicePollResponse", "DevicePollApprovedWithConnection", "ConnectDecision", "ConnectDecisionWithReconnect", "IntegrationHostMappingDecision", "IntegrationHostMapping", "TokenSelfRevokeResult", "RunnerList", "RotationList", "SecretLifetime", "IntegrationActor", "Secret", "CreateSecretRequest", "Error"} {
		walk(contractAt(doc, "components", "schemas", name), name)
	}
	return problems
}

func TestOpenAPIIntegrationContract(t *testing.T) {
	for _, problem := range integrationContractProblems(integrationDocument(t)) {
		t.Errorf("missing or weakened contract: %s", problem)
	}
}

func integrationSchema(t *testing.T, doc map[string]any, name string) *jsonschema.Schema {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	resource, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("https://keep.example/openapi.json", resource); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("https://keep.example/openapi.json#/components/schemas/" + name)
	if err != nil {
		t.Fatalf("cannot compile contract schema %s: %v", name, err)
	}
	return schema
}

func TestOpenAPIIntegrationFixtures(t *testing.T) {
	doc := integrationDocument(t)
	// Synthetic credentials are generated in-process and never printed, including
	// on validation failures. No real credential is a fixture or an example.
	c := canary.New()
	fixtures := map[string]map[string]any{
		"DeviceStartRequest":               {"client": "bb-plugin", "label": "workstation"},
		"DeviceStartResponse":              {"device_code": c.Value(1), "user_code": "ABCD-EFGH", "verification_uri": "https://keep.example/console/connect", "verification_uri_complete": "https://keep.example/console/connect?code=ABCD-EFGH", "expires_in": 600, "interval": 5},
		"DevicePollRequest":                {"device_code": c.Value(2)},
		"DevicePollApproved":               {"status": "approved", "token": c.Value(3), "org_id": "11111111-1111-4111-8111-111111111111", "scope": "org:11111111-1111-4111-8111-111111111111", "profile": "bb-plugin", "expires_at": "2027-02-26T00:00:00Z"},
		"DevicePollApprovedWithConnection": {"status": "approved", "token": c.Value(3), "org_id": "11111111-1111-4111-8111-111111111111", "scope": "org:11111111-1111-4111-8111-111111111111", "profile": "bb-plugin", "expires_at": "2027-02-26T00:00:00Z", "connection_id": "33333333-3333-4333-8333-333333333333", "revision": "44444444-4444-4444-8444-444444444444"},
		"DevicePollPending":                {"status": "authorization_pending"},
		"TokenSelfRevokeResult":            {"ok": true, "request_id": "request-1"},
		"ConnectDecision":                  {"code": "ABCD-EFGH", "decision": "approve", "org_id": "11111111-1111-4111-8111-111111111111", "scope": "org:11111111-1111-4111-8111-111111111111", "request_id": "22222222-2222-4222-8222-222222222222", "confirmation_hash": strings.Repeat("a", 64), "csrf": "synthetic-csrf"},
		"IntegrationHostMappingDecision":   {"confirmation_id": "66666666-6666-4666-8666-666666666666", "org_id": "11111111-1111-4111-8111-111111111111", "connection_id": "33333333-3333-4333-8333-333333333333", "revision": "44444444-4444-4444-8444-444444444444", "host_id": "workstation-1", "runner_id": "55555555-5555-4555-8555-555555555555", "confirmation_hash": strings.Repeat("b", 64), "csrf": "synthetic-csrf"},
		"IntegrationHostMapping":           {"org_id": "11111111-1111-4111-8111-111111111111", "connection_id": "33333333-3333-4333-8333-333333333333", "revision": "44444444-4444-4444-8444-444444444444", "host_id": "workstation-1", "runner_id": "55555555-5555-4555-8555-555555555555", "runner_status": "online", "confirmed_at": "2026-12-11T12:00:00Z"},
		"RunnerList":                       {"items": []any{map[string]any{"id": "11111111-1111-4111-8111-111111111111", "name": "workstation", "host": "workstation.example", "labels": map[string]any{"environment": "dev", "platform": "darwin"}, "status": "online", "last_seen_at": "2026-11-28T00:00:00Z"}}},
		"RotationList":                     {"items": []any{map[string]any{"ok": true, "request_id": "rotation-1", "version": "v1", "carriers": []any{map[string]any{"carrier_id": "11111111-1111-4111-8111-111111111111", "phase": "deploy", "state": "ok"}}}}},
		"SecretLifetime":                   {"expires_at": "2027-01-01T00:00:00Z", "rotate_every": 86400, "rotation_due_at": "2026-11-29T00:00:00Z"},
		"IntegrationActor":                 {"type": "agent", "id": "11111111-1111-4111-8111-111111111111", "sponsor_id": "22222222-2222-4222-8222-222222222222", "via": "bb-plugin"},
	}
	for name, fixture := range fixtures {
		t.Run(name, func(t *testing.T) {
			schema := integrationSchema(t, doc, name)
			if err := schema.Validate(fixture); err != nil {
				t.Fatal("valid fixture rejected")
			}
			fixture["value"] = c.Value(4)
			if err := schema.Validate(fixture); err == nil {
				t.Fatal("unknown value field accepted")
			}
			delete(fixture, "value")
			for key := range fixture {
				bad := make(map[string]any, len(fixture))
				for k, v := range fixture {
					bad[k] = v
				}
				delete(bad, key)
				if err := schema.Validate(bad); err == nil {
					t.Errorf("missing required field accepted: %s", key)
				}
			}
		})
	}
	for _, field := range []string{"profile", "scope", "principal_id", "actor", "via", "connection_id", "revision"} {
		for _, name := range []string{"DeviceStartRequest", "DevicePollRequest"} {
			schema := integrationSchema(t, doc, name)
			fixtures[name][field] = "client-asserted"
			if err := schema.Validate(fixtures[name]); err == nil {
				t.Errorf("client identity override accepted: %s/%s", name, field)
			}
			delete(fixtures[name], field)
		}
	}
	mappingRead := integrationSchema(t, doc, "IntegrationHostMapping")
	for _, field := range []string{"value", "plaintext", "secret_value", "token", "device_code", "fingerprint", "length"} {
		fixtures["IntegrationHostMapping"][field] = c.Value(6)
		if err := mappingRead.Validate(fixtures["IntegrationHostMapping"]); err == nil {
			t.Errorf("forbidden field accepted in IntegrationHostMapping: %s", field)
		}
		delete(fixtures["IntegrationHostMapping"], field)
	}
	fixtures["IntegrationHostMapping"]["runner_status"] = "revoked"
	if err := mappingRead.Validate(fixtures["IntegrationHostMapping"]); err == nil {
		t.Fatal("revoked runner_status accepted in IntegrationHostMapping")
	}
	fixtures["IntegrationHostMapping"]["runner_status"] = "online"
	// Planned reconnect schemas: optional reconnect_connection_id / supersedes_connection_id
	// must accept valid UUID or omission, and reject client-supplied revision or unknown fields.
	startReconnect := integrationSchema(t, doc, "DeviceStartReconnectRequest")
	if err := startReconnect.Validate(map[string]any{"client": "bb-plugin", "label": "workstation"}); err != nil {
		t.Fatal("valid DeviceStartReconnectRequest without reconnect_connection_id rejected")
	}
	if err := startReconnect.Validate(map[string]any{"client": "bb-plugin", "label": "workstation", "reconnect_connection_id": "33333333-3333-4333-8333-333333333333"}); err != nil {
		t.Fatal("valid DeviceStartReconnectRequest with reconnect_connection_id rejected")
	}
	if err := startReconnect.Validate(map[string]any{"client": "bb-plugin", "label": "workstation", "revision": "44444444-4444-4444-8444-444444444444"}); err == nil {
		t.Fatal("client-supplied revision accepted in DeviceStartReconnectRequest")
	}
	connectReconnect := integrationSchema(t, doc, "ConnectDecisionWithReconnect")
	if err := connectReconnect.Validate(map[string]any{"code": "ABCD-EFGH", "decision": "approve", "org_id": "11111111-1111-4111-8111-111111111111", "scope": "org:11111111-1111-4111-8111-111111111111", "request_id": "22222222-2222-4222-8222-222222222222", "confirmation_hash": strings.Repeat("a", 64), "csrf": "synthetic-csrf", "supersedes_connection_id": "33333333-3333-4333-8333-333333333333"}); err != nil {
		t.Fatal("valid ConnectDecisionWithReconnect rejected")
	}
	if err := connectReconnect.Validate(map[string]any{"code": "ABCD-EFGH", "decision": "approve", "org_id": "11111111-1111-4111-8111-111111111111", "scope": "org:11111111-1111-4111-8111-111111111111", "request_id": "22222222-2222-4222-8222-222222222222", "confirmation_hash": strings.Repeat("a", 64), "csrf": "synthetic-csrf", "value": c.Value(7)}); err == nil {
		t.Fatal("unknown value field accepted in ConnectDecisionWithReconnect")
	}
	actor := integrationSchema(t, doc, "IntegrationActor")
	fixtures["IntegrationActor"]["via"] = "client-asserted"
	if err := actor.Validate(fixtures["IntegrationActor"]); err == nil {
		t.Fatal("unknown actor entry point accepted")
	}
	poll := integrationSchema(t, doc, "DevicePollResponse")
	for _, status := range []string{"authorization_pending", "slow_down", "expired_token", "access_denied"} {
		if err := poll.Validate(map[string]any{"status": status}); err != nil {
			t.Fatal("valid non-issuance response rejected")
		}
		if err := poll.Validate(map[string]any{"status": status, "token": c.Value(5)}); err == nil {
			t.Fatal("token accepted outside approved response")
		}
	}
	if err := poll.Validate(fixtures["DevicePollApprovedWithConnection"]); err != nil {
		t.Fatal("valid approved response rejected")
	}
	if err := poll.Validate(fixtures["DevicePollApproved"]); err == nil {
		t.Fatal("issuance without connection identifiers accepted")
	}
	if err := poll.Validate(map[string]any{"status": "approved"}); err == nil {
		t.Fatal("incomplete issuance accepted")
	}
	// Validate replay fixtures against the published state/response relation;
	// this deliberately does not simulate a token database or atomic consumption.
	states, ok := contractAt(doc, "x-keep-device-flow", "state_responses").(map[string]any)
	if !ok {
		t.Fatal("missing device state contract")
	}
	for state, want := range map[string]string{"pending": "authorization_pending", "approved": "approved", "consumed": "expired_token", "denied": "access_denied", "expired": "expired_token"} {
		allowed, _ := states[state].([]any)
		if len(allowed) == 0 {
			t.Fatalf("no response for state %s", state)
		}
		found := false
		for _, status := range allowed {
			if status == want {
				found = true
			}
			if state != "approved" && status == "approved" {
				t.Fatalf("repeat or unapproved issuance allowed: %s", state)
			}
		}
		if !found {
			t.Fatalf("missing expected state response: %s", state)
		}
	}
}

func TestOpenAPIRotationIntervalBounds(t *testing.T) {
	doc := integrationDocument(t)
	for _, name := range []string{"CreateSecretRequest", "Secret", "SecretLifetime"} {
		t.Run(name, func(t *testing.T) {
			schema := integrationSchema(t, doc, name+"/properties/rotate_every")
			for _, tc := range []struct {
				name  string
				value any
				valid bool
			}{
				{"unset", nil, true},
				{"minimum", 1, true},
				{"maximum", 2147483647, true},
				{"zero", 0, false},
				{"negative", -1, false},
				{"above-maximum", int64(2147483648), false},
				{"bigint-overflow", int64(9223372036854775807), false},
				{"fraction", 1.5, false},
				{"string", "86400", false},
				{"boolean", true, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if valid := schema.Validate(tc.value) == nil; valid != tc.valid {
						t.Errorf("rotation interval accepted=%t, want %t", valid, tc.valid)
					}
				})
			}
		})
	}
}

func TestOpenAPIIntegrationContractRedControls(t *testing.T) {
	if problems := integrationContractProblems(integrationDocument(t)); len(problems) != 0 {
		t.Fatal("baseline contract invalid")
	}
	mutations := map[string]func(map[string]any){
		"unknown-value": func(d map[string]any) {
			contractAt(d, "components", "schemas", "DevicePollApprovedWithConnection").(map[string]any)["additionalProperties"] = true
		},
		"optional-aal2": func(d map[string]any) {
			contractAt(d, "paths", "/console/connect", "post", "x-keep-auth").(map[string]any)["aal"] = 1
		},
		"expanded-rights": func(d map[string]any) {
			contractAt(d, "x-keep-integration-profiles", "bb-plugin").(map[string]any)["permissions"] = []string{"read_metadata", "deploy", "rotate"}
		},
		"repeat-issuance": func(d map[string]any) {
			contractAt(d, "x-keep-device-flow", "state_responses").(map[string]any)["consumed"] = []string{"approved"}
		},
		"automatic-policy": func(d map[string]any) {
			contractAt(d, "x-keep-integration-profiles", "bb-plugin").(map[string]any)["always_human"] = false
		},
		"mesh-decision": func(d map[string]any) {
			contractAt(d, "x-keep-integration-profiles", "bb-plugin").(map[string]any)["decision_channel"] = "mesh"
		},
		"mapping-open-dto": func(d map[string]any) {
			contractAt(d, "components", "schemas", "IntegrationHostMapping").(map[string]any)["additionalProperties"] = true
		},
		"mapping-optional-aal2": func(d map[string]any) {
			contractAt(d, "paths", "/console/connections/{connection_id}/mappings", "post", "x-keep-auth").(map[string]any)["aal"] = 1
		},
		"mapping-non-admin-role": func(d map[string]any) {
			contractAt(d, "paths", "/console/connections/{connection_id}/mappings", "post", "x-keep-auth").(map[string]any)["role"] = "member"
		},
		"mapping-bearer-write": func(d map[string]any) {
			contractAt(d, "paths", "/console/connections/{connection_id}/mappings", "post").(map[string]any)["security"] = []any{map[string]any{"bearerAuth": []any{}}}
		},
		"mapping-client-connection-id": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["connection_id_source"] = "client-supplied"
		},
		"mapping-weak-binding": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["write_binding"] = []string{"org_id", "connection_id", "host_id", "runner_id"}
		},
		"mapping-stale-read-allowed": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["read_stale_revision_policy"] = "allow"
		},
		"mapping-revoked-runner-allowed": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["read_revoked_runner_policy"] = "allow"
		},
		"mapping-agent-write-allowed": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["write_agent_token_policy"] = "allow"
		},
		"mapping-read-wrong-permission": func(d map[string]any) {
			contractAt(d, "paths", "/orgs/{org_id}/connections/{connection_id}/mappings", "get").(map[string]any)["x-keep-permission"] = "deploy"
		},
		"mapping-challenge-reusable": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["confirmation_challenge_single_use"] = false
		},
		"mapping-challenge-no-session": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["confirmation_session_binding"] = []string{"confirmation_id"}
		},
		"mapping-reconnect-unverified": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["reconnect_link"] = "client-unauthenticated-revoke"
		},
		"mapping-independent-revoked": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["independent_connections_policy"] = "revoke-all-org-connections"
		},
		"mapping-reconnect-any-member": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["reconnect_supersede_authority"] = "any-org-member"
		},
		"mapping-reconnect-check-skipped": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["reconnect_supersede_check_points"] = []string{"console-confirm"}
		},
		"mapping-admin-revoke-omitted": func(d map[string]any) {
			contractAt(d, "x-keep-integration-mapping").(map[string]any)["revoke_triggers"] = []string{"token-self-revoke", "confirmed-reconnect-supersede"}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			doc := integrationDocument(t)
			mutate(doc)
			if len(integrationContractProblems(doc)) == 0 {
				t.Fatal("weakened contract accepted")
			}
			t.Log("invalid contract fixture rejected")
		})
	}
}
