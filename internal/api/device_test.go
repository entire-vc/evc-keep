package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/obs"
)

func bbCache(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	if r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("Pragma") != "no-cache" {
		t.Fatal("device response may be cached")
	}
}

func TestBBDeviceFlowCacheAndClosedInput(t *testing.T) {
	h := NewRouter(obs.New(&bytes.Buffer{}), nil, Deps{})
	for _, path := range []string{"/v1/auth/device/start", "/v1/auth/device/poll"} {
		for _, method := range []string{http.MethodGet, http.MethodOptions, http.MethodPost} {
			r := httptest.NewRecorder()
			h.ServeHTTP(r, httptest.NewRequest(method, path, strings.NewReader(`{"profile":"other"}`)))
			if r.Code < 400 {
				t.Fatal("unknown field or method accepted")
			}
			bbCache(t, r)
		}
	}
}

func TestBBDeviceFlowAddressRateLimit(t *testing.T) {
	h := NewRouter(obs.New(&bytes.Buffer{}), nil, Deps{})
	for _, path := range []string{"/v1/auth/device/start", "/v1/auth/device/poll"} {
		last := 0
		for i := 0; i < 22; i++ {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"unknown":"field"}`))
			req.RemoteAddr = "192.0.2.1:" + []string{"1000", "1001"}[i%2]
			req.Header.Set("X-Forwarded-For", []string{"192.0.2.2", "192.0.2.3"}[i%2])
			r := httptest.NewRecorder()
			h.ServeHTTP(r, req)
			bbCache(t, r)
			if i == 0 && r.Code != http.StatusBadRequest {
				t.Fatal("positive control: first invalid request was not decoded")
			}
			last = r.Code
			if last == 429 && r.Header().Get("Retry-After") == "" {
				t.Fatal("rate limit omitted retry metadata")
			}
		}
		if last != 429 {
			t.Fatal("source address budget did not reject excess requests")
		}
	}
}
