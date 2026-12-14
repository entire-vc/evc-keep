package main

// Exercise the compiled Keep binaries over TLS with a disposable Postgres database.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/runner"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// e2eRequiredLogSettings is this file's own literal copy of
// store.RequiredLogSettings plus log_statement and log_min_messages — a
// real keep-server process refuses to serve without them (store.CheckLogSettings)
// — literal, not the package value, so a change to what's required still
// has to be reflected here to pass.
var e2eRequiredLogSettings = map[string]string{
	"log_error_verbosity":         "terse",
	"log_min_error_statement":     "panic",
	"log_statement":               "'none'",
	"log_min_duration_statement":  "-1",
	"log_min_duration_sample":     "-1",
	"log_transaction_sample_rate": "0",
	"log_min_messages":            "fatal",
}

type e2eSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *e2eSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *e2eSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func e2eFreeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func buildBinary(t *testing.T, importPath, name string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", bin, importPath) //nolint:gosec // G204: fixed module import path, not external input
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build %s: %v\n%s", importPath, err, out)
	}
	return bin
}

func e2eWaitForListening(t *testing.T, out *e2eSyncBuffer, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "listening") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("keep-server did not report listening within %s: %q", timeout, out.String())
}

func e2eServerTLS(t *testing.T, dir string) (string, string, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate listener key")
	}
	defer clear(key)
	tmpl := &x509.Certificate{
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal("sign listener certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("encode listener key")
	}
	defer clear(keyDER)
	certPath, keyPath := filepath.Join(dir, "listener.pem"), filepath.Join(dir, "listener-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	if os.WriteFile(certPath, certPEM, 0600) != nil || os.WriteFile(keyPath, keyPEM, 0600) != nil {
		t.Fatal("write listener TLS fixture")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("load listener trust fixture")
	}
	return certPath, keyPath, roots
}

func e2eSecondSource(t *testing.T, backend string) *net.TCPAddr {
	t.Helper()
	candidates := []net.IP{net.IPv4(127, 0, 0, 2)}
	// Darwin may require an explicit loopback alias. Use an existing local
	// IPv4 source address in that case, without changing host networking.
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if network, ok := addr.(*net.IPNet); ok && network.IP.To4() != nil && !network.IP.IsLoopback() {
			candidates = append(candidates, network.IP)
		}
	}
	for _, ip := range candidates {
		source := &net.TCPAddr{IP: ip}
		dialer := net.Dialer{LocalAddr: source, Timeout: time.Second}
		probe, err := dialer.DialContext(t.Context(), "tcp4", backend)
		if err == nil {
			_ = probe.Close()
			return source
		}
	}
	t.Fatal("cannot connect to the listener from a second local IPv4 source")
	return nil
}

// Forward one connection as raw TCP. The runner sees the original TLS
// certificate, and Keep sees the proxy's second source address.
func e2ePassthrough(t *testing.T, backend string, source *net.TCPAddr) (string, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("listen for passthrough")
	}
	t.Cleanup(func() { _ = listener.Close() })
	result := make(chan error, 1)
	go func() {
		downstream, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer func() { _ = downstream.Close() }()
		dialer := net.Dialer{LocalAddr: source, Timeout: time.Second}
		upstream, err := dialer.DialContext(t.Context(), "tcp4", backend)
		if err != nil {
			result <- err
			return
		}
		defer func() { _ = upstream.Close() }()
		deadline := time.Now().Add(50 * time.Second)
		_ = upstream.SetDeadline(deadline)
		_ = downstream.SetDeadline(deadline)
		go func() {
			_, _ = io.Copy(upstream, downstream)
			_ = upstream.(*net.TCPConn).CloseWrite()
		}()
		// The CLI checks the full TLS response. Either side may close its
		// socket when the short-lived runner process exits.
		_, _ = io.Copy(downstream, upstream)
		result <- nil
	}()
	return "https://" + listener.Addr().String(), result
}

func e2eCheckLeaf(t *testing.T, der, caDER []byte, org uuid.UUID, runnerID, host string, issuedAt time.Time) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("parse runner certificate")
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal("parse runner CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal("runner certificate failed its organization CA or ClientAuth check")
	}
	if leaf.PublicKeyAlgorithm != x509.Ed25519 || leaf.SignatureAlgorithm != x509.PureEd25519 ||
		len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != org.String() ||
		leaf.Subject.CommonName != runnerID || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != host {
		t.Fatal("runner certificate algorithm or identity changed")
	}
	got := leaf.NotAfter.Sub(issuedAt)
	if got < 30*24*time.Hour-time.Second || got > 30*24*time.Hour+time.Minute {
		t.Errorf("runner certificate expires in %v, want 30 days from issuance", got)
	}
	return leaf
}

func TestRunnerEnrollmentLiveRoundTrip(t *testing.T) {
	serverBin := buildBinary(t, "github.com/entire-vc/evc-keep/cmd/keep-server", "keep-server")
	keepBin := buildBinary(t, "github.com/entire-vc/evc-keep/cmd/keep", "keep")
	runnerBin := buildBinary(t, "github.com/entire-vc/evc-keep/cmd/keep-runner", "keep-runner")

	dsn := pgscratch.New(t, e2eRequiredLogSettings)
	migrateCmd := exec.Command(serverBin, "migrate", "up") //nolint:gosec // G204: serverBin is this test's own build output
	migrateCmd.Env = append(os.Environ(), "KEEP_DATABASE_URL="+dsn)
	if out, err := migrateCmd.CombinedOutput(); err != nil {
		t.Fatalf("migrate up: %v\n%s", err, out)
	}
	// pgscratch.New's admin connection is a superuser in CI (see pgscratch's
	// doc) — keep-server refuses to serve as one (store.CheckNotSuperuser),
	// so the actual server process runs as the non-superuser role instead;
	// only migrate and this test's own seeding keep using the admin dsn.
	roleDSN := pgscratch.NewRole(t, dsn, "keep_app")

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	defer pool.Close()

	org, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, name) VALUES ($1, $2)`, org, "org-"+org.String()); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	admin, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, org_id, email) VALUES ($1, $2, $3)`, admin, org, "admin@example.test"); err != nil {
		t.Fatalf("seed admin user: %v", err)
	}
	membership, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO memberships (id, org_id, user_id, scope, role) VALUES ($1, $2, $3, $4, $5)`,
		membership, org, admin, tenancy.Org(org).String(), string(identity.RoleAdmin)); err != nil {
		t.Fatalf("seed admin membership: %v", err)
	}

	idr := identity.NewRepo(pool)
	adminIssued, err := idr.Issue(ctx, identity.IssueParams{OrgID: org, Kind: identity.KindUser, PrincipalID: admin, Scope: tenancy.Org(org).String()})
	if err != nil {
		t.Fatalf("issue admin token: %v", err)
	}
	// Consume the same one-time wire response as a client; token internals
	// remain readable only inside internal/identity.
	adminWire, err := adminIssued.Response().WireJSON()
	if err != nil {
		t.Fatal("encode test administrator issuance")
	}
	var adminCredential struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(adminWire, &adminCredential); err != nil {
		t.Fatal("decode test administrator issuance")
	}
	adminToken := adminCredential.Token

	host := "e2e-runner.example.test"
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(`{"version":1,"targets":[],"max_deploys_per_hour":1}`), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	credDir := filepath.Join(dir, "cred")
	certPath, keyPathTLS, serverRoots := e2eServerTLS(t, dir)

	httpAddr := e2eFreeAddr(t)
	runnerAddr := e2eFreeAddr(t)
	procCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverCmd := exec.CommandContext(procCtx, serverBin) //nolint:gosec // G204: serverBin is this test's own build output
	rootKey := make([]byte, 32)
	if _, err := rand.Read(rootKey); err != nil {
		t.Fatal("generate synthetic root")
	}
	rootFile := filepath.Join(t.TempDir(), "root-key")
	encodedRoot := make([]byte, base64.StdEncoding.EncodedLen(len(rootKey)))
	base64.StdEncoding.Encode(encodedRoot, rootKey)
	clear(rootKey)
	if err := os.WriteFile(rootFile, encodedRoot, 0600); err != nil {
		t.Fatal("write synthetic root")
	}
	clear(encodedRoot)
	serverCmd.Env = append(os.Environ(),
		"KEEP_ROOT_KEY_FILE="+rootFile,
		"KEEP_DATABASE_URL="+roleDSN,
		"KEEP_HTTP_ADDR="+httpAddr,
		"KEEP_RUNNER_ADDR="+runnerAddr,
		"KEEP_SERVER_TLS_CERT_FILE="+certPath,
		"KEEP_SERVER_TLS_KEY_FILE="+keyPathTLS,
		"KEEP_DEV_EPHEMERAL_TLS=0",
	)
	var serverOut e2eSyncBuffer
	serverCmd.Stdout = &serverOut
	serverCmd.Stderr = &serverOut
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("start keep-server: %v", err)
	}
	defer func() {
		cancel()
		_ = serverCmd.Wait()
	}()
	e2eWaitForListening(t, &serverOut, 60*time.Second)

	serverURL := "https://" + runnerAddr

	// Step 1: admin issues a one-time enrollment token via the real `keep`
	// binary.
	issueCmd := exec.Command(keepBin, "runner", "enroll-token", //nolint:gosec // G204: keepBin is this test's own build output
		"-host", host, "-policy", policyPath, "-server", serverURL, "-ttl", "1m", "-server-ca", certPath)
	issueCmd.Env = append(os.Environ(), "KEEP_ADMIN_TOKEN="+adminToken)
	var issueStdout, issueStderr bytes.Buffer
	issueCmd.Stdout = &issueStdout
	issueCmd.Stderr = &issueStderr
	if err := issueCmd.Run(); err != nil {
		t.Fatalf("keep runner enroll-token: %v\nstderr: %s", err, issueStderr.String())
	}
	token := strings.TrimSpace(issueStdout.String())
	if token == "" {
		t.Fatalf("keep runner enroll-token printed no token; stderr: %s", issueStderr.String())
	}
	tokenCanary := canary.Of(token)
	// A leak of just the random suffix, without the constant "keep_renr_"
	// prefix, would not contain the whole-token canary's base string —
	// probe the suffix on its own too.
	suffixCanary := canary.Of(strings.TrimPrefix(token, "keep_renr_"))

	// Step 2: the runner redeems the token via the real `keep-runner`
	// binary, key pair generated on this host, only the CSR leaving it.
	enrollCmd := exec.Command(runnerBin, "enroll", //nolint:gosec // G204: runnerBin is this test's own build output
		"-host", host, "-server", serverURL, "-policy", policyPath, "-cred-dir", credDir, "-server-ca", certPath)
	enrollCmd.Stdin = strings.NewReader(token + "\n")
	var enrollStdout, enrollStderr bytes.Buffer
	enrollCmd.Stdout = &enrollStdout
	enrollCmd.Stderr = &enrollStderr
	enrolledAt := time.Now()
	if err := enrollCmd.Run(); err != nil {
		t.Fatalf("keep-runner enroll: %v\nstderr: %s", err, enrollStderr.String())
	}

	// The token must never appear anywhere except keep's own sanctioned
	// stdout disclosure to the admin and the exact bytes this test itself
	// piped into keep-runner's stdin — not in keep-runner's own output, and
	// not in keep-server's process output either.
	if tokenCanary.In(enrollStdout.String()) || suffixCanary.In(enrollStdout.String()) ||
		tokenCanary.In(enrollStderr.String()) || suffixCanary.In(enrollStderr.String()) {
		t.Error("enrollment token leaked into keep-runner's own output")
	}
	if tokenCanary.In(serverOut.String()) || suffixCanary.In(serverOut.String()) {
		t.Error("enrollment token leaked into keep-server's own process output")
	}

	// keep-runner's own rejection path, run against the real binary: the
	// token is now redeemed, so a second enroll with the same token must
	// fail, and its failure output (exactly where an unsanitized wrapped
	// error is most likely to slip a raw value) must not leak it either.
	reuseCredDir := filepath.Join(t.TempDir(), "runner-cred-reuse")
	reuseCmd := exec.Command(runnerBin, "enroll", //nolint:gosec // G204: runnerBin is this test's own build output
		"-host", host, "-server", serverURL, "-policy", policyPath, "-cred-dir", reuseCredDir, "-server-ca", certPath)
	reuseCmd.Stdin = strings.NewReader(token + "\n")
	var reuseStdout, reuseStderr bytes.Buffer
	reuseCmd.Stdout = &reuseStdout
	reuseCmd.Stderr = &reuseStderr
	if err := reuseCmd.Run(); err == nil {
		t.Fatal("keep-runner enroll succeeded on a reused enrollment token")
	}
	if tokenCanary.In(reuseStdout.String()) || suffixCanary.In(reuseStdout.String()) ||
		tokenCanary.In(reuseStderr.String()) || suffixCanary.In(reuseStderr.String()) {
		t.Error("enrollment token leaked into keep-runner's token-reuse rejection output")
	}

	cred, err := runner.Load(credDir)
	if err != nil {
		t.Fatalf("load enrolled credential: %v", err)
	}
	if cred.Host != host {
		t.Fatalf("credential host = %q, want %q", cred.Host, host)
	}
	if len(cred.CertDER) == 0 || len(cred.CACertDER) == 0 || len(cred.SignPubKey) == 0 {
		t.Fatal("credential is missing certificate or key material")
	}
	for _, name := range []string{"runner_key.pem", "runner_cert.der", "org_ca.der"} {
		fi, err := os.Stat(filepath.Join(credDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o, want 0600", name, fi.Mode().Perm())
		}
	}

	// The real runner process checks secure local state before operation.
	check := func() error {
		cmd := exec.Command(runnerBin, "check", "-cred-dir", credDir, "-policy", policyPath) //nolint:gosec // Test-built binary and fixture paths.
		return cmd.Run()
	}
	if err := check(); err != nil {
		t.Fatal("runner rejected its freshly enrolled credential")
	}
	keyPath := filepath.Join(credDir, "runner_key.pem")
	if err := os.Chmod(keyPath, 0o644); err != nil { //nolint:gosec // Deliberately insecure fixture for rejection test.
		t.Fatal("widen key fixture permissions")
	}
	if err := check(); err == nil {
		t.Fatal("runner process accepted a mode 0644 private key")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal("restore key permissions")
	}
	if err := check(); err != nil {
		t.Fatal("runner still rejected credential after restoring mode 0600")
	}

	// The actual runner long-polls through a byte-for-byte L4 proxy after
	// enrolling directly. Keep sees a different TCP source for the same ID.
	initial, err := x509.ParseCertificate(cred.CertDER)
	if err != nil {
		t.Fatal("parse enrolled runner certificate")
	}
	runnerID := initial.Subject.CommonName
	e2eCheckLeaf(t, cred.CertDER, cred.CACertDER, org, runnerID, host, enrolledAt)
	source := e2eSecondSource(t, runnerAddr)
	proxyURL, proxyResult := e2ePassthrough(t, runnerAddr, source)
	pollCtx, cancelPoll := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancelPoll()
	poll := exec.CommandContext(pollCtx, runnerBin, "run", "-once", //nolint:gosec // Test-built binary and fixture paths.
		"-server", proxyURL, "-server-ca", certPath, "-cred-dir", credDir, "-policy", policyPath)
	start := time.Now()
	if err := poll.Run(); err != nil {
		t.Fatalf("keep-runner long poll through passthrough failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 24*time.Second {
		t.Fatalf("empty long poll ended after %s, want about 25 seconds", elapsed)
	}
	if err := <-proxyResult; err != nil {
		t.Fatal("TCP passthrough failed")
	}

	dialer := &net.Dialer{LocalAddr: source, Timeout: 3 * time.Second}
	newClient := func(certDER []byte, key ed25519.PrivateKey) *http.Client {
		tlsConfig := &tls.Config{RootCAs: serverRoots, MinVersion: tls.VersionTLS13}
		if certDER != nil {
			tlsConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}}
		}
		client := &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{
			DialContext: dialer.DialContext, TLSClientConfig: tlsConfig,
		}}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	do := func(ctx context.Context, client *http.Client, method, path string, body []byte, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, serverURL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("build lifecycle request")
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, res.StatusCode, want)
		}
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal("read lifecycle response")
		}
		return raw
	}
	jobsPath := "/runners/jobs/next"
	do(t.Context(), newClient(nil, nil), http.MethodGet, jobsPath, nil, http.StatusUnauthorized)
	client := newClient(cred.CertDER, cred.Key)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, cred.Key)
	if err != nil {
		t.Fatal("sign renewal CSR")
	}
	renewBody, err := json.Marshal(struct {
		CSR []byte `json:"csr"`
	}{CSR: csr})
	if err != nil {
		t.Fatal("encode renewal CSR")
	}
	renewedAt := time.Now()
	var renewed struct {
		RunnerID string `json:"runner_id"`
		CertDER  []byte `json:"certificate"`
	}
	if err := json.Unmarshal(do(t.Context(), client, http.MethodPost, "/runners/renew", renewBody, http.StatusOK), &renewed); err != nil {
		t.Fatal("decode runner renewal response")
	}
	fresh := e2eCheckLeaf(t, renewed.CertDER, cred.CACertDER, org, runnerID, host, renewedAt)
	if renewed.RunnerID != runnerID || fresh.SerialNumber.Cmp(initial.SerialNumber) == 0 {
		t.Fatal("renewal changed runner identity or reused its old certificate serial")
	}

	do(t.Context(), client, http.MethodGet, jobsPath, nil, http.StatusUnauthorized)
	freshClient := newClient(renewed.CertDER, cred.Key)
	do(t.Context(), freshClient, http.MethodGet, jobsPath, nil, http.StatusNoContent)
	revoke := exec.CommandContext(t.Context(), keepBin, "runner", "revoke", //nolint:gosec // Test-built binary and fixture paths.
		"-server", serverURL, "-server-ca", certPath, runnerID)
	revoke.Env = append(os.Environ(), "KEEP_ADMIN_TOKEN="+adminToken)
	if err := revoke.Run(); err != nil {
		t.Fatalf("keep runner revoke failed: %v", err)
	}
	var reused atomic.Bool
	traced := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
	})
	do(traced, freshClient, http.MethodGet, jobsPath, nil, http.StatusUnauthorized)
	if !reused.Load() {
		t.Fatal("revocation was not checked on the existing TLS connection")
	}
	do(t.Context(), freshClient, http.MethodPost, "/runners/renew", renewBody, http.StatusUnauthorized)
	t.Log("enrolled directly, polled through TCP passthrough from a second address, renewed, and received 401 after revocation")

	cancel()
	_ = serverCmd.Wait()
	if tokenCanary.In(serverOut.String()) || suffixCanary.In(serverOut.String()) {
		t.Error("enrollment token leaked into keep-server's own process output after the full flow")
	}
}
