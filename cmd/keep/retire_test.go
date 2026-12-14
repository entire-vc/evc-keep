package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

const (
	retireSecret  = "11111111-1111-4111-8111-111111111111"
	retireCarrier = "22222222-2222-4222-8222-222222222222"
)

func retireServer(t *testing.T, status int, answer string, seen *[]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "/orgs/test-org/secrets/" + retireSecret + "/carriers/" + retireCarrier + "/retire"
		if r.Method != http.MethodPost || r.URL.Path != want {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if seen != nil {
			var b bytes.Buffer
			_, _ = b.ReadFrom(r.Body)
			*seen = b.Bytes()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func retireArgs(extra ...string) []string {
	return append([]string{"carriers", "retire", "--secret", retireSecret, "--carrier", retireCarrier}, extra...)
}

// The CLI prints only the closed answer, never a field the server adds, and
// a server error's own message never reaches the terminal.
func TestRetireCLIPrintsOnlyTheClosedAnswer(t *testing.T) {
	c := canary.New()
	if !c.In("x" + c.Value(0)) {
		t.Fatal("canary detector is blind; the test proves nothing")
	}
	ok := `{"ok":true,"request_id":"rr-1","carrier_id":"` + retireCarrier + `","status":"retired","value":"` + c.Value(0) + `"}`
	var seen []byte
	srv := retireServer(t, http.StatusOK, ok, &seen)
	for _, asJSON := range []bool{false, true} {
		var out, errout bytes.Buffer
		args := retireArgs("--request-id", "rr-1")
		if asJSON {
			args = append(args, "--json")
		}
		if code := run(args, nil, &out, &errout, deployEnv(srv.URL)); code != 0 {
			t.Fatalf("exit %d: %s %s", code, out.String(), errout.String())
		}
		if !strings.Contains(out.String(), retireCarrier) || !strings.Contains(out.String(), "retired") ||
			c.In(out.String()) || c.In(errout.String()) || strings.Contains(out.String(), "value") {
			t.Fatalf("output: %q %q", out.String(), errout.String())
		}
	}
	if string(seen) != `{"request_id":"rr-1"}` {
		t.Fatalf("request body: %s", seen)
	}
	srv = retireServer(t, http.StatusOK, ok, &seen)
	var out, errout bytes.Buffer
	if code := run(retireArgs(), nil, &out, &errout, deployEnv(srv.URL)); code != 0 || len(seen) != 0 {
		t.Fatalf("without --request-id: exit %d, body %q", code, seen)
	}
}

func TestRetireCLIExitCodes(t *testing.T) {
	c := canary.New()
	errBody := func(class string) string {
		b, _ := json.Marshal(map[string]string{"error_class": class, "message": c.Value(1), "request_id": "rr-2"})
		return string(b)
	}
	for name, tc := range map[string]struct {
		status int
		answer string
		code   int
	}{
		"approval required": {http.StatusForbidden, errBody("approval_required"), 3},
		"not found":         {http.StatusNotFound, errBody("not_found"), 1},
		"refused":           {http.StatusForbidden, errBody("permission_denied"), 1},
		"wrong carrier":     {http.StatusOK, `{"ok":true,"request_id":"rr-2","carrier_id":"` + retireSecret + `","status":"retired"}`, 1},
		"not retired":       {http.StatusOK, `{"ok":true,"request_id":"rr-2","carrier_id":"` + retireCarrier + `","status":"registered"}`, 1},
		"not ok":            {http.StatusOK, `{"ok":false,"request_id":"rr-2","carrier_id":"` + retireCarrier + `","status":"retired"}`, 1},
		"bad request id":    {http.StatusOK, `{"ok":true,"request_id":"rr 2","carrier_id":"` + retireCarrier + `","status":"retired"}`, 1},
		// Positive control: the same shape with every field right succeeds.
		"retired": {http.StatusOK, `{"ok":true,"request_id":"rr-2","carrier_id":"` + retireCarrier + `","status":"retired"}`, 0},
	} {
		srv := retireServer(t, tc.status, tc.answer, nil)
		var out, errout bytes.Buffer
		if code := run(retireArgs(), nil, &out, &errout, deployEnv(srv.URL)); code != tc.code {
			t.Errorf("%s: exit %d, want %d: %s", name, code, tc.code, errout.String())
		}
		if c.In(out.String()) || c.In(errout.String()) {
			t.Errorf("%s: server message reached the terminal", name)
		}
		if tc.code == 3 && !strings.Contains(errout.String(), "approval_required") {
			t.Errorf("approval required not named: %s", errout.String())
		}
	}
	srv := retireServer(t, http.StatusOK, "{}", nil)
	for _, args := range [][]string{
		{"carriers", "retire", "--secret", retireSecret},
		{"carriers", "retire", "--secret", "x", "--carrier", retireCarrier},
		retireArgs("--request-id", "bad id"),
		retireArgs("extra"),
	} {
		var out, errout bytes.Buffer
		if code := run(args, nil, &out, &errout, deployEnv(srv.URL)); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
