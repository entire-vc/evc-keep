package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

// This pre-feature guard covers rejected credential/device_code input at the
// real router, including the HTML response, every header and captured logs.
// Authenticated service/DB acceptance is separate: an absent route here is not
// evidence that the connect feature works.
func TestBBDeviceConnectNoLeak(t *testing.T) {
	encodings := []struct {
		name   string
		encode func(string) string
	}{
		{"raw", func(s string) string { return s }},
		{"hex", func(s string) string { return hex.EncodeToString([]byte(s)) }},
		{"base64", func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }},
		{"base64url", func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }},
		{"url", url.QueryEscape},
		{"reversed", func(s string) string {
			b := []byte(s)
			for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
				b[i], b[j] = b[j], b[i]
			}
			return string(b)
		}},
	}
	for _, enc := range encodings {
		t.Run(enc.name, func(t *testing.T) {
			credential, device := canary.New(), canary.New()
			credentialInput, deviceInput := enc.encode(credential.Value(1)), enc.encode(device.Value(1))
			for _, control := range []struct {
				c     canary.Canary
				value string
			}{{credential, credentialInput}, {device, deviceInput}} {
				if !control.c.In("positive control " + control.value) {
					t.Fatal("leak detector missed a planted encoded value")
				}
			}
			var logs bytes.Buffer
			h := NewRouter(obs.New(&logs), nil, Deps{})
			// A known logged route is a positive control for the real logger
			// capture even before connect registration exists.
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if logs.Len() == 0 {
				t.Fatal("router log capture is disconnected")
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				form := url.Values{"code": {"BCDF-GHJK"}, "device_code": {deviceInput}, "credential": {credentialInput}}
				target := "/console/connect"
				if method == http.MethodGet {
					target += "?" + form.Encode()
				}
				r := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", "https://example.com")
				r.Header.Set("X-Device-Code", deviceInput)
				r.Header.Set("Authorization", "Bearer "+credentialInput)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				surfaces := []string{w.Body.String(), logs.String()}
				for name, values := range w.Header() {
					surfaces = append(surfaces, name)
					surfaces = append(surfaces, values...)
				}
				for i, surface := range surfaces {
					if credential.In(surface) || device.In(surface) {
						t.Fatalf("credential/device_code leaked on response/log surface %d", i)
					}
				}
			}
		})
	}
}
