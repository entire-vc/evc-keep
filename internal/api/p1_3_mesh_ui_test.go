package api

import (
	"crypto/tls"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestMeshUIRemovedQueryTokenAndPreauthLimitsWithoutDB(t *testing.T) {
	m := preauthRoutes(2)
	u := &meshUI{m: m, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	mux := http.NewServeMux()
	u.register(mux)

	// Query ?token= on GET /mesh/ui/secrets must fail closed with 401 and no storage/Federation touch.
	req := httptest.NewRequest(http.MethodGet, "/mesh/ui/secrets?token=fake.jwt.token", nil)
	req.TLS = &tls.ConnectionState{}
	req.RemoteAddr = "198.51.100.10:4000"
	rec, touched := serve(mux.ServeHTTP, req)
	if touched || rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("GET /mesh/ui/secrets?token=... touched=%v code=%d cookies=%d, want false/401/0",
			touched, rec.Code, len(rec.Result().Cookies()))
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("GET /mesh/ui/secrets?token=fake.jwt.token csp=%q, want frame-ancestors 'none'", csp)
	}

	// POST /mesh/ui/session applies preauthTake before parsing/Federation work:
	// two bad bodies consume burst 2, the third returns 429 before storage/Federation is touched.
	for i, want := range []int{http.StatusBadRequest, http.StatusBadRequest, http.StatusTooManyRequests} {
		sreq := httptest.NewRequest(http.MethodPost, "/mesh/ui/session", strings.NewReader(`{}`))
		sreq.TLS = &tls.ConnectionState{}
		sreq.RemoteAddr = "198.51.100.11:4000"
		sreq.Header.Set("Sec-Fetch-Site", "same-origin")
		sreq.Header.Set("Content-Type", "application/json")
		srec, stouched := serve(mux.ServeHTTP, sreq)
		if stouched || srec.Code != want {
			t.Fatalf("POST /mesh/ui/session #%d touched=%v code=%d, want false/%d", i+1, stouched, srec.Code, want)
		}
		if want == http.StatusTooManyRequests && srec.Header().Get("Retry-After") == "" {
			t.Fatal("POST /mesh/ui/session 429 missing Retry-After")
		}
	}

	// Flood of forged ?workspace=<uuid> hints on GET /mesh/ui/secrets hits 429 cleanly too.
	for i := 0; i < 3; i++ {
		wreq := httptest.NewRequest(http.MethodGet, "/mesh/ui/secrets?workspace="+uuid.NewString(), nil)
		wreq.TLS = &tls.ConnectionState{}
		wreq.RemoteAddr = "198.51.100.12:4000"
		wrec := httptest.NewRecorder()
		func() {
			defer func() { _ = recover() }()
			mux.ServeHTTP(wrec, wreq)
		}()
		if i == 2 && wrec.Code != http.StatusTooManyRequests {
			t.Fatalf("3rd invalid workspace hint code=%d, want 429", wrec.Code)
		}
	}

	// Flood of forged JWT-shaped ?token= hints carrying workspace_id claims is also bounded by preauthTake.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	for i := 0; i < 3; i++ {
		pl := base64.RawURLEncoding.EncodeToString([]byte(`{"workspace_id":"` + uuid.NewString() + `"}`))
		treq := httptest.NewRequest(http.MethodGet, "/mesh/ui/secrets?token="+hdr+"."+pl+".sig", nil)
		treq.TLS = &tls.ConnectionState{}
		treq.RemoteAddr = "198.51.100.13:4000"
		trec := httptest.NewRecorder()
		func() {
			defer func() { _ = recover() }()
			mux.ServeHTTP(trec, treq)
		}()
		if i == 2 && (trec.Code != http.StatusTooManyRequests || trec.Header().Get("Retry-After") == "") {
			t.Fatalf("3rd forged ?token= workspace hint code=%d retry=%q, want 429 with Retry-After", trec.Code, trec.Header().Get("Retry-After"))
		}
	}
}
