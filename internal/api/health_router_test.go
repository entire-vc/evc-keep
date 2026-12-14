package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/reqid"
)

func TestNewHealthRouter_RoutesAndHeaders(t *testing.T) {
	setBuild(t, testCommit, "2026-10-26T01:02:03Z", "1.2.3")
	h := NewHealthRouter(obs.New(io.Discard), nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/version", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /version = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("GET /version Content-Type = %q, want application/json", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET /version Cache-Control = %q, want no-store", cc)
	}
	var vr VersionResult
	if err := json.NewDecoder(rec.Body).Decode(&vr); err != nil {
		t.Fatalf("decode /version: %v", err)
	}
	if vr.Commit != testCommit {
		t.Fatalf("GET /version Commit = %q, want %q", vr.Commit, testCommit)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET /readyz (nil pool) = %d, want 500", rec.Code)
	}
	if rec.Header().Get(reqid.HeaderName) == "" {
		t.Fatal("GET /readyz missing X-Request-Id header")
	}

	denied := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/healthz"},
		{http.MethodPost, "/version"},
		{http.MethodGet, "/console/login"},
		{http.MethodGet, "/console/2fa/begin"},
		{http.MethodPost, "/v1/auth/device/poll"},
		{http.MethodGet, "/orgs/00000000-0000-0000-0000-000000000000/secrets"},
		{http.MethodPost, "/v1/deployments"},
	}
	for _, tc := range denied {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s on health router = %d, want 404", tc.method, tc.path, rec.Code)
		}
	}
}
