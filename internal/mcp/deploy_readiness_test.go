package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func TestDeployNotReadyClosedAnswers(t *testing.T) {
	c := canary.New()
	value, token := c.Value(1), c.Value(2)
	requireDetectorSees(t, c, value, token)
	for _, tc := range []struct {
		name, hint, class, wantReason, action string
		status                                int
		approval                              bool
	}{
		{"runner", "runner_unavailable", "not_found", "runner_unavailable", "enroll", 404, false},
		{"policy", "policy_denied", "permission_denied", "policy_denied", "policy", 403, false},
		{"unmatched", "policy_rule_missing", "not_ready", "policy_rule_missing", "matching rule", 202, true},
		{"approval", "", "not_ready", "aal2_approval_pending", "AAL2", 202, true},
		{"generic-forbidden", "", "permission_denied", "", "", 403, false},
		{"generic-not-found", "", "not_found", "", "", 404, false},
		{"unknown-hint", value, "permission_denied", "", "", 403, false},
		{"wrong-status", "runner_unavailable", "permission_denied", "", "", 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Keep-Deploy-Readiness", tc.hint)
				w.WriteHeader(tc.status)
				body := map[string]any{"error_class": tc.class, "message": "/private/" + value + "/" + testRunner2, "request_id": testRequest}
				if tc.approval {
					body = map[string]any{"ok": false, "request_id": testRequest, "approval": map[string]any{
						"id": testSecretID, "status": "requested", "url": "https://keep.example/private/" + value + "/" + testRunner2,
					}}
				}
				_ = json.NewEncoder(w).Encode(body)
			}))
			defer srv.Close()
			out := session(t, newTestServer(t, srv.URL, token), call(1, "deploy", deployArgs(nil)))
			if c.In(out) || strings.Contains(out, "/private/") || strings.Contains(out, testRunner2) {
				t.Fatal("deployment answer exposed upstream data")
			}
			result := answers(t, out)[0].Result
			var answer struct {
				Class     string          `json:"error_class"`
				Reason    string          `json:"reason"`
				Message   string          `json:"message"`
				RequestID string          `json:"request_id"`
				Approval  *DeployApproval `json:"approval"`
			}
			if err := json.Unmarshal([]byte(result.Content[0].Text), &answer); err != nil {
				t.Fatal("missing structured deployment result")
			}
			wantClass := tc.class
			if tc.wantReason != "" {
				wantClass = "not_ready"
			}
			if answer.Class != wantClass || answer.Reason != tc.wantReason || answer.RequestID != testRequest ||
				!strings.Contains(answer.Message, tc.action) || result.IsError == tc.approval {
				t.Errorf("class=%q reason=%q action=%t request_id_valid=%t isError=%t",
					answer.Class, answer.Reason, strings.Contains(answer.Message, tc.action), answer.RequestID == testRequest, result.IsError)
			}
			if tc.approval && (answer.Approval == nil || answer.Approval.ID != testSecretID ||
				answer.Approval.URL != srv.URL+"/console/approvals/"+testSecretID) {
				t.Error("missing the console link for the same approval")
			}
		})
	}
}
