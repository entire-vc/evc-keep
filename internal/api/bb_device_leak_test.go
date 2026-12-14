package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

// bbNoCanary checks complete captured surfaces without printing the credential
// on failure. Runtime flow tests reuse it for headers, bodies, logs and audit.
func bbNoCanary(t *testing.T, credential string, surfaces ...string) {
	t.Helper()
	probe := canary.Of(credential)
	for i, surface := range surfaces {
		if probe.In(surface) {
			t.Fatalf("credential leaked on captured surface %d", i)
		}
	}
}

// Unknown fields must never be reflected, even when they contain a credential
// in an encoded form. These requests deliberately cannot reach persistence.
// This is the pre-feature leak guard; it does not certify endpoint availability.
func TestBBDeviceFlowRejectedInputDoesNotLeak(t *testing.T) {
	credential := canary.New().Value(1) + "+/=?"
	for i, encoded := range tokenForms(credential) {
		t.Run([]string{"raw", "hex", "base64", "base64url", "percent", "reverse"}[i], func(t *testing.T) {
			if !canary.Of(credential).In(encoded) {
				t.Fatal("positive control: detector missed an encoded credential")
			}
			var logs bytes.Buffer
			h := NewRouter(obs.New(&logs), nil, Deps{})
			control := httptest.NewRecorder()
			h.ServeHTTP(control, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if control.Code != http.StatusOK || !strings.Contains(logs.String(), `"route":"/healthz"`) {
				t.Fatal("positive control: live router log capture is disconnected")
			}
			for _, path := range []string{"/v1/auth/device/start", "/v1/auth/device/poll"} {
				body, err := json.Marshal(map[string]string{"value": encoded})
				if err != nil {
					t.Fatal("encode rejected request")
				}
				req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+encoded)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code < 400 || rec.Code >= 500 {
					t.Fatalf("rejected device request status = %d", rec.Code)
				}
				bbNoCanary(t, credential, everything(rec), logs.String())
			}
		})
	}
}
