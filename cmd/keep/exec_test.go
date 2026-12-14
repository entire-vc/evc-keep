package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/google/uuid"
)

func TestExecWithSecretVersionPairCLI(t *testing.T) {
	runner, expected, replacement := uuid.NewString(), uuid.NewString(), uuid.NewString()
	const requestID = "pair-check-1"
	approvalID := uuid.NewString()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkBody := func(want map[string]string) {
			var got map[string]string
			if json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, want) {
				t.Error("CLI sent unexpected request metadata")
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "PUT /v1/exec-templates/pair-check":
			checkBody(map[string]string{"binary": "/opt/keep/bin/pair-check", "secret_env": "SYNTHETIC_PAIR"})
			w.WriteHeader(http.StatusNoContent)
		case "POST /v1/exec-with-secret":
			checkBody(map[string]string{"secret": "fixture", "runner_id": runner, "template_id": "pair-check", "expected_version_id": expected,
				"replacement_version_id": replacement, "request_id": requestID, "workspace_id": "", "project_id": ""})
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"ok":false,"request_id":"` + requestID + `","approval":{"id":"` + approvalID + `","status":"requested","url":"` + server.URL + `/console/approvals/` + approvalID + `"}}`))
		case "GET /v1/deployments/" + requestID:
			_, _ = w.Write([]byte(`{"ok":true,"request_id":"` + requestID + `","fingerprint":"kfp1:k1:abcdefghijklmnop","version":"1"}`))
		default:
			t.Error("unexpected CLI route")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"exec-template", "put", "pair-check", "--binary", "/opt/keep/bin/pair-check", "--secret-env", "SYNTHETIC_PAIR"}, 0},
		{[]string{"exec-with-secret", "submit", "fixture", "--runner", runner, "--template", "pair-check", "--expected-version", expected,
			"--replacement-version", replacement, "--request-id", requestID, "--json"}, exitDeployApproval},
		{[]string{"exec-with-secret", "status", requestID, "--json"}, 0},
	} {
		var out, stderr bytes.Buffer
		if got := run(tc.args, nil, &out, &stderr, deployEnv(server.URL)); got != tc.code {
			t.Errorf("%s %s exit %d, want %d", tc.args[0], tc.args[1], got, tc.code)
		}
		if tc.args[0] == "exec-with-secret" {
			var rep map[string]any
			if json.Unmarshal(out.Bytes(), &rep) != nil || rep["request_id"] != requestID {
				t.Error("CLI did not print the request receipt")
			}
		}
	}
}
