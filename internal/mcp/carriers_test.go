package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func carrierArgs() map[string]any {
	return map[string]any{"secret_id": testSecretID, "version": "v1", "host": "web-1.example", "target_kind": "env-file",
		"target_path": "/etc/app/app.env", "target_field": "DB_PASSWORD", "consumer": "systemd:app"}
}

// carrierServer answers the register route; extra is merged into the row, as
// a server bug would.
func carrierServer(t *testing.T, s *seen, extra map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 1<<16)
		n, _ := r.Body.Read(b)
		s.add(r, b[:n])
		row := map[string]any{"id": testRunnerID, "secret_id": testSecretID, "host": "web-1.example",
			"target": map[string]any{"kind": "env-file", "path": "/etc/app/app.env"}, "consumer": "systemd:app",
			"healthcheck": "app-ready", "runner_id": testRunnerID, "status": "registered", "fingerprint_match": true}
		for k, v := range extra {
			row[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(row)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRegisterCarrierAnswersTheClosedRow(t *testing.T) {
	var s seen
	srv := carrierServer(t, &s, nil)
	srvr := newTestServer(t, srv.URL, "tok")
	listed := session(t, srvr, rpc(1, "tools/list", map[string]any{}))
	if !strings.Contains(listed, `"name":"register_carrier"`) {
		t.Fatalf("register_carrier is not offered: %s", listed)
	}
	out := session(t, srvr, call(1, "register_carrier", carrierArgs()))
	if strings.Contains(out, `"isError":true`) || !strings.Contains(out, "web-1.example") || !strings.Contains(out, `\"status\":\"registered\"`) {
		t.Fatalf("a well-formed reply was not passed on: %s", out)
	}
	got := s.all()
	if !strings.Contains(got, "POST /orgs/"+testOrg+"/secrets/"+testSecretID+"/carriers") ||
		!strings.Contains(got, `"Authorization":["Bearer tok"]`) || !strings.Contains(got, `"target_path":"/etc/app/app.env"`) {
		t.Fatalf("request not as expected:\n%s", got)
	}
}

// The REST row carries runner_id once a runner is bound; the same reply the
// REST layer sends must come through the tool unchanged.
func TestRegisterCarrierPassesOnTheRunnerID(t *testing.T) {
	var s seen
	srv := carrierServer(t, &s, nil)
	out := session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", carrierArgs()))
	if strings.Contains(out, `"isError":true`) || !strings.Contains(out, `\"runner_id\":\"`+testRunnerID+`\"`) {
		t.Fatalf("a valid REST reply with runner_id was refused or cut: %s", out)
	}
	for name, bad := range map[string]string{"not-uuid": "nope", "short": "00000000-0000-0000-0000-00000000000", "nil-uuid": "00000000-0000-0000-0000-000000000000",
		"bare-hex": "00112233445566778899aabbccddeeff", "urn": "urn:uuid:" + testRunnerID, "braces": "{" + testRunnerID + "}", "upper": strings.ToUpper(testRunnerID)} {
		t.Run(name, func(t *testing.T) {
			var s2 seen
			srv2 := carrierServer(t, &s2, map[string]any{"runner_id": bad})
			o := session(t, newTestServer(t, srv2.URL, "tok"), call(1, "register_carrier", carrierArgs()))
			if !strings.Contains(o, `"isError":true`) || !strings.Contains(o, "unexpected shape") || strings.Contains(o, bad) {
				t.Fatalf("invalid runner_id not refused without echo: %s", o)
			}
		})
	}
}

func TestRegisterCarrierRefusesAValueAndUnknownArguments(t *testing.T) {
	c := canary.New()
	value := c.Value(1)
	requireDetectorSees(t, c, "x "+value)
	var s seen
	srv := carrierServer(t, &s, nil)
	srvr := newTestServer(t, srv.URL, "tok")
	var lines []string
	for i, k := range []string{"value", "plaintext", "fingerprint", "last_fp", "secret_value", "runner_id", "state", "healthcheck_ref"} {
		a := carrierArgs()
		a[k] = value
		lines = append(lines, call(i+1, "register_carrier", a))
	}
	bad := map[string]map[string]any{
		"no-secret":    {"version": "v1", "host": "h", "target_kind": "env-file", "target_path": "/p"},
		"bad-uuid":     {"secret_id": "nope", "version": "v1", "host": "h", "target_kind": "env-file", "target_path": "/p"},
		"no-host":      {"secret_id": testSecretID, "version": "v1", "target_kind": "env-file", "target_path": "/p"},
		"control":      {"secret_id": testSecretID, "version": "v1", "host": "h\n", "target_kind": "env-file", "target_path": "/p"},
		"no-version":   {"secret_id": testSecretID, "host": "h", "target_kind": "env-file", "target_path": "/p"},
		"no-kind":      {"secret_id": testSecretID, "version": "v1", "host": "h", "target_path": "/p"},
		"no-path":      {"secret_id": testSecretID, "version": "v1", "host": "h", "target_kind": "env-file"},
		"path-ctl":     {"secret_id": testSecretID, "version": "v1", "host": "h", "target_kind": "env-file", "target_path": "/p\n"},
		"path-long":    {"secret_id": testSecretID, "version": "v1", "host": "h", "target_kind": "env-file", "target_path": "/" + strings.Repeat("a", 4100)},
		"kind-long":    {"secret_id": testSecretID, "version": "v1", "host": "h", "target_kind": strings.Repeat("k", 40), "target_path": "/p"},
		"version-ctl":  {"secret_id": testSecretID, "version": "v\t1", "host": "h", "target_kind": "env-file", "target_path": "/p"},
		"field-ctl":    {"secret_id": testSecretID, "version": "v1", "host": "h", "target_kind": "env-file", "target_path": "/p", "target_field": "F\n"},
		"consumer-ctl": {"secret_id": testSecretID, "version": "v1", "host": "h", "target_kind": "env-file", "target_path": "/p", "consumer": "c\n"},
	}
	n := len(lines)
	for _, a := range bad {
		n++
		lines = append(lines, call(n, "register_carrier", a))
	}
	out := session(t, srvr, lines...)
	if strings.Count(out, `"isError":true`) != n {
		t.Fatalf("a bad call was not refused: %s", out)
	}
	if c.In(out) || c.In(s.all()) || s.all() != "" {
		t.Fatalf("a refused call reached the server or echoed input: out=%s seen=%s", out, s.all())
	}
}

func TestRegisterCarrierRefusesAHostileReply(t *testing.T) {
	c := canary.New()
	value := c.Value(1)
	for name, extra := range map[string]map[string]any{
		"value":       {"value": value},
		"fingerprint": {"fingerprint": value},
		"nested":      {"target": map[string]any{"kind": "env-file", "path": "/p", "value": value}},
		"runner":      {"runner_id": value},
	} {
		t.Run(name, func(t *testing.T) {
			var s seen
			srv := carrierServer(t, &s, extra)
			out := session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", carrierArgs()))
			if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, "unexpected shape") {
				t.Fatalf("hostile reply not refused (positive control): %s", out)
			}
			if c.In(out) {
				t.Fatalf("canary in answer: %s", out)
			}
		})
	}
}

// A row about another secret, or a reply with the wrong status, is not what
// was asked for and is not passed on.
func TestRegisterCarrierRefusesAnAnswerAboutSomethingElse(t *testing.T) {
	var s seen
	srv := carrierServer(t, &s, map[string]any{"secret_id": testRunnerID})
	out := session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", carrierArgs()))
	if !strings.Contains(out, `"isError":true`) || strings.Contains(out, "registered") {
		t.Fatalf("a row about another secret was passed on: %s", out)
	}
	for _, code := range []int{200, 202} {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"id":"` + testRunnerID + `","secret_id":"` + testSecretID + `","host":"h","target":{"kind":"env-file","path":"/p"},"status":"registered","fingerprint_match":false}`))
		}))
		out := session(t, newTestServer(t, bad.URL, "tok"), call(1, "register_carrier", carrierArgs()))
		bad.Close()
		if !strings.Contains(out, `"isError":true`) {
			t.Fatalf("status %d accepted as a registration: %s", code, out)
		}
	}
}

// An answer without an id or a status is not a registration.
func TestRegisterCarrierRefusesAnIncompleteRow(t *testing.T) {
	row := func(id, status string) string {
		return `{"id":"` + id + `","secret_id":"` + testSecretID + `","host":"h","target":{"kind":"env-file","path":"/p"},"status":"` + status + `","fingerprint_match":false}`
	}
	for name, body := range map[string]string{"id": row("", "registered"), "status": row(testRunnerID, "")} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(201)
			_, _ = w.Write([]byte(body))
		}))
		out := session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", carrierArgs()))
		srv.Close()
		if !strings.Contains(out, `"isError":true`) {
			t.Fatalf("row without %s accepted: %s", name, out)
		}
	}
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_, _ = w.Write([]byte(row(testRunnerID, "registered")))
	}))
	defer good.Close()
	if out := session(t, newTestServer(t, good.URL, "tok"), call(1, "register_carrier", carrierArgs())); strings.Contains(out, `"isError":true`) {
		t.Fatalf("positive control refused: %s", out)
	}
}

func TestRegisterCarrierRefusalsNameClassOnly(t *testing.T) {
	c := canary.New()
	host, path := c.Value(1), c.Value(2)
	for class, code := range map[string]int{"metadata_not_approved": 403, "deployment_not_confirmed": 409, "not_found": 404} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"error_class": class, "message": "no " + host + " " + path, "request_id": testRequest})
		}))
		a := carrierArgs()
		a["host"], a["target_path"] = host, "/"+path
		out := session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", a))
		srv.Close()
		if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, class) {
			t.Fatalf("%s: class not passed on: %s", class, out)
		}
		if c.In(out) {
			t.Fatalf("%s: host or path echoed: %s", class, out)
		}
	}
}

// Every argument reaches the REST route as given, the host included: the
// server decides on the destination, the tool does not rewrite it.
func TestRegisterCarrierPassesEveryArgumentOn(t *testing.T) {
	var s seen
	srv := carrierServer(t, &s, nil)
	srvr := newTestServer(t, srv.URL, "tok")
	_ = session(t, srvr, call(1, "register_carrier", carrierArgs()))
	got := s.all()
	for _, want := range []string{`"host":"web-1.example"`, `"version":"v1"`, `"target_kind":"env-file"`, `"target_path":"/etc/app/app.env"`,
		`"target_field":"DB_PASSWORD"`, `"consumer":"systemd:app"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("%s did not reach the server:\n%s", want, got)
		}
	}
}

// The tool's schema names exactly the required arguments; a looser list lets
// a client send a call the server will refuse.
func TestRegisterCarrierSchemaRequiresTheDestination(t *testing.T) {
	var s seen
	srv := carrierServer(t, &s, nil)
	out := session(t, newTestServer(t, srv.URL, "tok"), rpc(1, "tools/list", map[string]any{}))
	i := strings.Index(out, `"name":"register_carrier"`)
	if i < 0 {
		t.Fatalf("register_carrier is not offered: %s", out)
	}
	rest := out[i:]
	k := strings.Index(rest, `"required":[`)
	if k < 0 {
		t.Fatalf("register_carrier has no required list: %s", rest)
	}
	end := strings.Index(rest[k:], "]")
	if got, want := rest[k:k+end+1], `"required":["secret_id","version","host","target_kind","target_path"]`; got != want {
		t.Fatalf("required arguments: %s, want %s", got, want)
	}
}

func verifyCarrierServer(t *testing.T, target map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"request_id":  testRequest,
			"fingerprint": "kfp1:k:abcdefghijklmnop",
			"version":     "v1",
			"carriers": []any{
				map[string]any{
					"id":                testRunnerID,
					"host":              "web-1.example",
					"runner_id":         testRunner2,
					"target":            target,
					"status":            "match",
					"fingerprint_match": true,
				},
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVerifyCarriersAcceptsYAMLScalarTargetField(t *testing.T) {
	maxField := strings.Repeat("a", 256)
	for name, tc := range map[string]struct {
		target    map[string]any
		wantField string
	}{
		"yaml-scalar": {
			target:    map[string]any{"kind": "yaml-scalar", "path": "/srv/keep-yaml-probe/config.yaml", "field": "service.token"},
			wantField: "service.token",
		},
		"yaml-scalar-selector": {
			target:    map[string]any{"kind": "yaml-scalar", "path": "/srv/keep-yaml-probe/config.json", "field": "agents[name=alpha].mesh_agent_key"},
			wantField: "agents[name=alpha].mesh_agent_key",
		},
		"yaml-scalar-max-runes": {
			target:    map[string]any{"kind": "yaml-scalar", "path": "/srv/keep-yaml-probe/config.yaml", "field": maxField},
			wantField: maxField,
		},
		"legacy-env-file": {
			target: map[string]any{"kind": "env-file", "path": "/etc/app/app.env"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := verifyCarrierServer(t, tc.target)
			got := answers(t, session(t, newTestServer(t, srv.URL, "tok"), call(1, "verify_carriers", map[string]any{"secret": "db-password"})))
			text := got[0].Result.Content[0].Text
			if got[0].Result.IsError {
				t.Fatalf("valid verify_carriers reply was refused: %s", text)
			}
			var decoded struct {
				Carriers []struct {
					Target map[string]any `json:"target"`
				} `json:"carriers"`
			}
			if err := json.Unmarshal([]byte(text), &decoded); err != nil || len(decoded.Carriers) != 1 {
				t.Fatalf("unexpected decoded payload: %s (err=%v)", text, err)
			}
			tg := decoded.Carriers[0].Target
			if tg["kind"] != tc.target["kind"] || tg["path"] != tc.target["path"] {
				t.Fatalf("target kind/path changed: got %v, want %v", tg, tc.target)
			}
			if tc.wantField == "" {
				if _, exists := tg["field"]; exists {
					t.Fatalf("legacy target unexpectedly emitted field: %s", text)
				}
			} else if tg["field"] != tc.wantField {
				t.Fatalf("target.field mismatch: got %v, want %q (raw=%s)", tg["field"], tc.wantField, text)
			}
		})
	}
}

func TestVerifyCarriersRefusesInvalidTargetFieldWithoutEcho(t *testing.T) {
	c := canary.New()
	value := c.Value(1)
	requireDetectorSees(t, c, "x "+value)
	for name, target := range map[string]map[string]any{
		"yaml-scalar-omitted-field": {"kind": "yaml-scalar", "path": "/srv/app/config.yaml"},
		"yaml-scalar-empty-field":   {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": ""},
		"yaml-scalar-control-nl":    {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "service.\n" + value},
		"yaml-scalar-control-nul":   {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "service.\x00" + value},
		"yaml-scalar-over-256":      {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": strings.Repeat("a", 257) + value},
		"yaml-scalar-257-runes":     {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": strings.Repeat("a", 257)},
		"yaml-scalar-multibyte-260": {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": strings.Repeat("\u00e9", 130)},
		"yaml-scalar-space-dsn":     {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "Bearer " + value},
		"yaml-scalar-line-sep":      {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "service.\u2028" + value},
		"yaml-scalar-bad-selector":  {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "agents[*]." + value},
		"yaml-scalar-object-field":  {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": map[string]any{"v": value}},
		"yaml-scalar-number-field":  {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": 123},
		"env-file-with-field":       {"kind": "env-file", "path": "/etc/app/app.env", "field": value},
		"launchd-env-with-field":    {"kind": "launchd-env", "path": "/Library/LaunchDaemons/app.plist", "field": value},
		"unknown-target-field-yaml": {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "service.token", "value": value},
		"unknown-target-field-env":  {"kind": "env-file", "path": "/etc/app/app.env", "extra": value},
	} {
		t.Run(name, func(t *testing.T) {
			srv := verifyCarrierServer(t, target)
			out := session(t, newTestServer(t, srv.URL, "tok"), call(1, "verify_carriers", map[string]any{"secret": "db-password"}))
			if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, "unexpected shape") {
				t.Fatalf("invalid target was not refused: %s", out)
			}
			if c.In(out) {
				t.Fatalf("canary echoed in refusal: %s", out)
			}
		})
	}
}

func TestRegisterCarrierTargetFieldContract(t *testing.T) {
	c := canary.New()
	value := c.Value(1)
	requireDetectorSees(t, c, "x "+value)
	t.Run("yaml-scalar-valid", func(t *testing.T) {
		var s seen
		srv := carrierServer(t, &s, map[string]any{
			"target": map[string]any{"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "service.token"},
		})
		args := carrierArgs()
		args["target_kind"] = "yaml-scalar"
		args["target_path"] = "/srv/app/config.yaml"
		args["target_field"] = "service.token"
		got := answers(t, session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", args)))
		text := got[0].Result.Content[0].Text
		if got[0].Result.IsError || !strings.Contains(text, `"field":"service.token"`) {
			t.Fatalf("valid yaml-scalar register_carrier reply refused or dropped field: %s", text)
		}
	})
	t.Run("legacy-env-file-omits-field", func(t *testing.T) {
		var s seen
		srv := carrierServer(t, &s, nil)
		got := answers(t, session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", carrierArgs())))
		text := got[0].Result.Content[0].Text
		if got[0].Result.IsError || strings.Contains(text, `"field"`) {
			t.Fatalf("legacy env-file register_carrier reply unexpected: %s", text)
		}
	})
	for name, target := range map[string]map[string]any{
		"yaml-scalar-omitted-field": {"kind": "yaml-scalar", "path": "/srv/app/config.yaml"},
		"yaml-scalar-control-char":  {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "k\n" + value},
		"yaml-scalar-over-256":      {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": strings.Repeat("a", 257) + value},
		"env-file-with-field":       {"kind": "env-file", "path": "/etc/app/app.env", "field": value},
		"unknown-target-field":      {"kind": "yaml-scalar", "path": "/srv/app/config.yaml", "field": "service.token", "value": value},
		"empty-target-kind":         {"kind": "", "path": "/etc/app/app.env"},
		"empty-target-path":         {"kind": "env-file", "path": ""},
	} {
		t.Run(name, func(t *testing.T) {
			var s seen
			srv := carrierServer(t, &s, map[string]any{"target": target})
			out := session(t, newTestServer(t, srv.URL, "tok"), call(1, "register_carrier", carrierArgs()))
			if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, "unexpected shape") {
				t.Fatalf("invalid target in register_carrier reply was not refused: %s", out)
			}
			if c.In(out) {
				t.Fatalf("canary echoed in register_carrier refusal: %s", out)
			}
		})
	}
}
