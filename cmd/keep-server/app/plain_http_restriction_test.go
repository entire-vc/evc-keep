package app

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
)

func TestServerProcessRefusesBehindTLSProxyNonLoopback(t *testing.T) {
	bin := buildKeepServer(t)
	for _, addr := range []string{":8080", "0.0.0.0:8080"} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, bin) //nolint:gosec // G204: test-built keep-server binary
		cmd.Env = append(os.Environ(),
			"KEEP_DATABASE_URL=postgres://unused",
			"KEEP_BEHIND_TLS_PROXY=1",
			"KEEP_HTTP_ADDR="+addr,
		)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			t.Fatalf("KEEP_BEHIND_TLS_PROXY=1 with KEEP_HTTP_ADDR=%q succeeded unexpectedly", addr)
		}
		if !strings.Contains(string(out), "KEEP_BEHIND_TLS_PROXY") {
			t.Fatalf("expected KEEP_BEHIND_TLS_PROXY refusal for %q, got: %s", addr, out)
		}
	}
}

func startTestServer(t *testing.T, bin, dsn, httpAddr, runnerAddr string, behindProxy bool) *syncBuffer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	env := append(os.Environ(),
		"KEEP_DATABASE_URL="+dsn,
		"KEEP_HTTP_ADDR="+httpAddr,
		"KEEP_RUNNER_ADDR="+runnerAddr,
		"KEEP_ROOT_KEY_FILE="+serverRootKeyFile(t),
		"KEEP_ROOT_KEY_ID=plain-http-test",
		"KEEP_DEV_EPHEMERAL_TLS=1",
	)
	if behindProxy {
		env = append(env, "KEEP_BEHIND_TLS_PROXY=1")
	}

	cmd := exec.CommandContext(ctx, bin) //nolint:gosec // G204: test-built keep-server binary
	cmd.Env = env
	var out syncBuffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start keep-server: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	waitForListening(t, &out, 10*time.Second)
	return &out
}

func TestServerProcessPlainHTTPDefaultVsBehindTLSProxy(t *testing.T) {
	dsn := pgscratch.New(t, requiredLogSettingsLiteral)
	bin := buildKeepServer(t)
	migrate(t, bin, dsn)
	roleDSN := pgscratch.NewRole(t, dsn)

	httpAddr := freeAddr(t)
	runnerAddr := freeAddr(t)
	startTestServer(t, bin, roleDSN, httpAddr, runnerAddr, false)

	client := &http.Client{Timeout: 3 * time.Second}
	for _, path := range []string{"/healthz", "/readyz", "/version"} {
		resp, err := client.Get("http://" + httpAddr + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("default plain GET %s = %d, want 200", path, resp.StatusCode)
		}
	}

	denied := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/console/login"},
		{http.MethodGet, "/console/2fa/begin"},
		{http.MethodPost, "/v1/auth/device/poll"},
		{http.MethodGet, "/orgs/00000000-0000-0000-0000-000000000000/secrets"},
		{http.MethodPost, "/v1/deployments"},
	}
	for _, tc := range denied {
		req, err := http.NewRequest(tc.method, "http://"+httpAddr+tc.path, nil)
		if err != nil {
			t.Fatalf("build request %s %s: %v", tc.method, tc.path, err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request %s %s: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("default plain %s %s = %d, want 404", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Runner TLS listener enforces TLS 1.2 minimum.
	conn, err := tls.Dial("tcp", runnerAddr, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // G402: self-signed loopback test listener
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("runner TLS listener accepted TLS 1.1; want minimum TLS 1.2")
	}

	proxyHTTPAddr := freeAddr(t)
	proxyRunnerAddr := freeAddr(t)
	startTestServer(t, bin, roleDSN, proxyHTTPAddr, proxyRunnerAddr, true)

	for _, path := range []string{"/healthz", "/readyz", "/version"} {
		resp, err := client.Get("http://" + proxyHTTPAddr + path)
		if err != nil {
			t.Fatalf("proxy mode GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("proxy mode GET %s = %d, want 200", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/console/login", "/orgs/00000000-0000-0000-0000-000000000000/secrets"} {
		resp, err := client.Get("http://" + proxyHTTPAddr + path)
		if err != nil {
			t.Fatalf("proxy mode GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			t.Fatalf("proxy mode GET %s = 404, expected mounted API route", path)
		}
	}
}
