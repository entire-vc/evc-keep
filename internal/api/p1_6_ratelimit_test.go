package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func TestDeviceLimit_RespectsTrustedProxies(t *testing.T) {
	h := NewRouter(obs.New(io.Discard), nil, Deps{
		PublicURL:      "https://keep.example.test",
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})

	callDeviceStart := func(remoteAddr, xff string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/device/start", strings.NewReader(`{}`))
		req.RemoteAddr = remoteAddr
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Trusted proxy forwards distinct client IPs: 198.51.100.10 exhausts burst 3 on 4th request,
	// while 198.51.100.11 keeps its own bucket.
	for i := 0; i < 3; i++ {
		if rec := callDeviceStart("127.0.0.1:4444", "198.51.100.10"); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("client .10 request %d hit 429 prematurely", i+1)
		}
	}
	if rec := callDeviceStart("127.0.0.1:4444", "198.51.100.10"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("client .10 4th request status=%d, want 429", rec.Code)
	}
	if rec := callDeviceStart("127.0.0.1:4444", "198.51.100.11"); rec.Code == http.StatusTooManyRequests {
		t.Fatal("distinct forwarded client .11 shared bucket with .10")
	}

	// Untrusted peer spoofing different X-Forwarded-For headers shares one peer bucket.
	for i := 0; i < 3; i++ {
		if rec := callDeviceStart("203.0.113.9:5555", "198.51.100."+string(rune('1'+i))); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("untrusted peer request %d hit 429 prematurely", i+1)
		}
	}
	rec := callDeviceStart("203.0.113.9:5555", "198.51.100.99")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("untrusted peer 4th request with spoofed XFF status=%d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 response missing Retry-After header")
	}
}

func TestPreAuthIPLimits_Login2FAEnrollAndIntake(t *testing.T) {
	h := NewRouter(obs.New(io.Discard), nil, Deps{
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AuthIPLimit:    CatalogLimit{PerMinute: 2, Burst: 2},
		EnrollIPLimit:  CatalogLimit{PerMinute: 2, Burst: 2},
		IntakeIPLimit:  CatalogLimit{PerMinute: 2, Burst: 2},
	})

	do := func(method, path, body, xff string, useTLS bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:9000"
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if useTLS {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Auth limiter covers POST /console/login and POST /console/login/2fa.
	for i := 0; i < 2; i++ {
		if rec := do(http.MethodPost, "/console/login", "token=bad", "198.51.100.1", false); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("POST /console/login request %d hit 429 early", i+1)
		}
	}
	if rec := do(http.MethodPost, "/console/login", "token=bad", "198.51.100.1", false); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("POST /console/login 3rd request got code=%d retry=%q, want 429", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rec := do(http.MethodPost, "/console/login/2fa", "code=000000", "198.51.100.1", false); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /console/login/2fa from limited IP got code=%d, want 429", rec.Code)
	}
	if rec := do(http.MethodPost, "/console/login/2fa", "code=000000", "198.51.100.2", false); rec.Code == http.StatusTooManyRequests {
		t.Fatal("POST /console/login/2fa from fresh IP got 429 unexpectedly")
	}

	// Enroll limiter covers POST /runners/enroll over TLS.
	for i := 0; i < 2; i++ {
		if rec := do(http.MethodPost, "/runners/enroll", `{}`, "198.51.100.3", true); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("POST /runners/enroll request %d hit 429 early", i+1)
		}
	}
	if rec := do(http.MethodPost, "/runners/enroll", `{}`, "198.51.100.4", true); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("POST /runners/enroll 3rd request got code=%d retry=%q, want 429", rec.Code, rec.Header().Get("Retry-After"))
	}

	// Intake limiter covers GET and POST /input/{token}.
	if rec := do(http.MethodGet, "/input/tok-1", "", "198.51.100.4", false); rec.Code == http.StatusTooManyRequests {
		t.Fatal("GET /input/{token} 1st request hit 429 early")
	}
	if rec := do(http.MethodPost, "/input/tok-1", `{}`, "198.51.100.4", false); rec.Code == http.StatusTooManyRequests {
		t.Fatal("POST /input/{token} 2nd request hit 429 early")
	}
	if rec := do(http.MethodPost, "/input/tok-1", `{}`, "198.51.100.4", false); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("POST /input/{token} 3rd request got code=%d retry=%q, want 429", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestConsoleRecoveryLockout_HTTP403AndPreservesValidCode(t *testing.T) {
	f := newTwoFAFixture(t)
	s, _ := f.signIn(f.adminTok)
	codes := f.enroll(s)
	validCode := codes[0]
	f.setRequire(true)

	s, loc := f.signIn(f.adminTok)
	if loc != "/console/login/2fa" {
		t.Fatalf("signIn redirected to %q, want /console/login/2fa", loc)
	}
	handle := s.cookie.Value
	beforeSession, err := f.ir.LookupSession(f.ctx, handle)
	if err != nil {
		t.Fatalf("LookupSession: %v", err)
	}

	// Five wrong recovery code attempts lock the factor (403 on each).
	for i := 0; i < 5; i++ {
		rec := f.post("/console/login/2fa", s, url.Values{"recovery": {"aaaa-bbbb-cccc-dddd"}})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("wrong attempt %d status=%d, want 403", i+1, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "locked for 15 minutes") {
			t.Fatalf("wrong attempt %d missing lockout guidance", i+1)
		}
	}

	// Sixth attempt with a valid recovery code is still rejected (403) and leaves AAL at 1 and code unredeemed.
	lockedRec := f.post("/console/login/2fa", s, url.Values{"recovery": {validCode}})
	if lockedRec.Code != http.StatusForbidden {
		t.Fatalf("locked valid recovery code status=%d, want 403", lockedRec.Code)
	}
	afterSession, err := f.ir.LookupSession(f.ctx, handle)
	if err != nil || afterSession.Principal.ID != beforeSession.Principal.ID || afterSession.CSRF != beforeSession.CSRF || afterSession.AAL != identity.AAL1 {
		t.Fatalf("session state changed under locked recovery attempt: %+v err=%v", afterSession, err)
	}
	var usedAtNil bool
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE used_at IS NULL) = 10 FROM recovery_codes WHERE org_id=$1 AND user_id=$2`,
		f.org.ID, f.admin.ID).Scan(&usedAtNil); err != nil || !usedAtNil {
		t.Fatalf("expected all 10 recovery codes unused while locked (err=%v, unused10=%v)", err, usedAtNil)
	}
}

func TestEnrollRateLimitTokenAcrossIPs(t *testing.T) {
	var logs bytes.Buffer
	handler := NewRouter(obs.New(&logs), nil, Deps{})
	token := canary.New()
	if !token.In(token.Value(1)) {
		t.Fatal("canary control failed")
	}
	attempt := func(ip, value string, want int) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(runnerEnrollRequest{Token: value})
		if err != nil {
			t.Fatal("encode enrollment request")
		}
		req := httptest.NewRequest(http.MethodPost, "https://keep.example.test/runners/enroll", bytes.NewReader(body))
		req.RemoteAddr = ip
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("enrollment from %s returned %d, want %d", ip, rec.Code, want)
		}
		if token.In(rec.Body.String()) || token.In(logs.String()) {
			t.Error("enrollment token reached the response or log")
		}
		for _, values := range rec.Header() {
			for _, value := range values {
				if token.In(value) {
					t.Error("enrollment token reached a response header")
				}
			}
		}
		return rec
	}

	// An invalid CSR avoids database work, and still consumes the budget.
	attempt("192.0.2.1:1234", token.Value(1), http.StatusBadRequest)
	attempt("192.0.2.2:1234", token.Value(1), http.StatusBadRequest)
	attempt("192.0.2.3:1234", token.Value(1), http.StatusBadRequest)
	limited := attempt("192.0.2.4:1234", token.Value(1), http.StatusTooManyRequests)
	if limited.Header().Get("Retry-After") == "" {
		t.Error("token limit omitted Retry-After")
	}
	attempt("192.0.2.4:1234", canary.New().Value(1), http.StatusBadRequest)
	if logs.Len() == 0 {
		t.Error("request log was empty")
	}
}

func TestEnrollRateLimitIP(t *testing.T) {
	handler := NewRouter(obs.New(io.Discard), nil, Deps{
		EnrollIPLimit:  CatalogLimit{PerMinute: 20, Burst: 2},
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	})
	for _, tc := range []struct {
		peer, forwarded string
		want            int
	}{
		{"192.0.2.1:1234", "198.51.100.1", http.StatusBadRequest},
		{"192.0.2.1:1235", "198.51.100.2", http.StatusBadRequest},
		{"192.0.2.1:1236", "198.51.100.3", http.StatusTooManyRequests},
		{"192.0.2.2:1234", "198.51.100.3", http.StatusBadRequest},
	} {
		body, err := json.Marshal(runnerEnrollRequest{Token: canary.New().Value(1)})
		if err != nil {
			t.Fatal("encode enrollment request")
		}
		req := httptest.NewRequest(http.MethodPost, "https://keep.example.test/runners/enroll", bytes.NewReader(body))
		req.RemoteAddr = tc.peer
		req.Header.Set("X-Forwarded-For", tc.forwarded)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want || (tc.want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "") {
			t.Errorf("enrollment from %s returned %d, want %d with Retry-After on throttle", tc.peer, rec.Code, tc.want)
		}
	}
}

func TestEnrollUniformCredentialDenials(t *testing.T) {
	handler, db, _, _ := fullRouter(t)
	orgA, orgB := seedOrg(t, db), seedOrg(t, db)
	adminA, adminB := adminToken(t, db, orgA), adminToken(t, db, orgB)
	hostA, hostB := "runner-a.example.test", "runner-b.example.test"
	policy := validPolicySHA256()
	tokenA := issueEnrollToken(t, handler, orgA, adminA, hostA, policy)
	expired := issueEnrollToken(t, handler, orgB, adminB, hostB, policy)
	if _, err := db.Exec(t.Context(), `UPDATE enroll_tokens SET expires_at = now() - interval '1 minute' WHERE token_hash = $1`,
		enrolltoken.HashToken(enrolltoken.NewToken(expired))); err != nil {
		t.Fatal("expire test enrollment token")
	}
	unknown, err := enrolltoken.GenerateToken()
	if err != nil {
		t.Fatal("generate unissued test token")
	}

	csr, _ := runnerCSR(t)
	post := func(token, host, policy string) *httptest.ResponseRecorder {
		return doJSON(t, handler, http.MethodPost, "/runners/enroll",
			runnerEnrollRequest{Token: token, Host: host, PolicySHA256: policy, CSR: csr}, "", nil)
	}
	tokenB := issueEnrollToken(t, handler, orgB, adminB, hostB, policy)
	if rec := post(tokenB, hostB, policy); rec.Code != http.StatusOK {
		t.Fatalf("register host in the other org returned %d, want 200", rec.Code)
	}
	var headers http.Header
	for _, tc := range []struct {
		name, token, host, policy string
	}{
		{"unknown token", unknown.Reveal(), hostA, policy},
		{"existing host in another org", tokenA, hostB, policy},
		{"unregistered host", tokenA, "missing.example.test", policy},
		{"wrong policy", tokenA, hostA, strings.Repeat("f", 64)},
		{"expired token", expired, hostB, policy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(tc.token, tc.host, tc.policy)
			assertEnrollDenial(t, rec)
			if headers == nil {
				headers = rec.Header().Clone()
				headers.Del("X-Request-Id")
			} else {
				got := rec.Header().Clone()
				got.Del("X-Request-Id")
				if !reflect.DeepEqual(got, headers) {
					t.Error("credential rejection headers differ")
				}
			}
		})
	}

	// Use a fresh token because the negative requests exhausted tokenA's budget.
	used := issueEnrollToken(t, handler, orgA, adminA, hostA, policy)
	if rec := post(used, hostA, policy); rec.Code != http.StatusOK {
		t.Fatalf("valid credential control returned %d, want 200", rec.Code)
	}
	assertEnrollDenial(t, post(used, hostA, policy))

	for _, claimedOrg := range []string{orgB.String(), "00000000-0000-0000-0000-000000000000"} {
		rec := doJSON(t, handler, http.MethodPost, "/runners/enroll", map[string]any{
			"token": unknown.Reveal(), "host": hostA, "policy_sha256": policy, "csr": csr, "org_id": claimedOrg,
		}, "", nil)
		var body struct {
			Class     string `json:"error_class"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		}
		dec := json.NewDecoder(rec.Body)
		dec.DisallowUnknownFields()
		if rec.Code != http.StatusBadRequest || dec.Decode(&body) != nil ||
			body.Class != "invalid_argument" || body.Message != "malformed request body" || body.RequestID == "" {
			t.Errorf("caller-supplied org_id returned %d or an unexpected body shape", rec.Code)
		}
	}
}

func assertEnrollDenial(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var body struct {
		Class     string `json:"error_class"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if rec.Code != http.StatusUnauthorized || dec.Decode(&body) != nil ||
		body.Class != "unauthenticated" || body.Message != "enrollment token rejected" || body.RequestID == "" {
		t.Fatalf("credential rejection returned %d or an unexpected body shape", rec.Code)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Error("credential rejection carried trailing data")
	}
}
