package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/builtin"
	"github.com/entire-vc/evc-keep/internal/builtin/orgpki"
	"github.com/entire-vc/evc-keep/internal/config"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/provider"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
)

func writeRotateTestRootFile(t *testing.T, dir, name string, key []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatalf("write root file %s: %v", name, err)
	}
	return p
}

func TestRotateRootKeyCommand_ValidationNoDB(t *testing.T) {
	dir := t.TempDir()
	k1 := make([]byte, 32)
	k2 := make([]byte, 32)
	_, _ = rand.Read(k1)
	_, _ = rand.Read(k2)
	f1 := writeRotateTestRootFile(t, dir, "k1", k1)
	f2 := writeRotateTestRootFile(t, dir, "k2", k2)
	fZero := writeRotateTestRootFile(t, dir, "zero", make([]byte, 32))

	baseCfg := config.Config{DatabaseURL: "postgres://unused", RootKeyFile: f1, RootKeyID: "v1"}
	ctx := context.Background()

	cases := []struct {
		name string
		cfg  config.Config
		args []string
		want int
	}{
		{"missing flags", baseCfg, nil, 2},
		{"same id", baseCfg, []string{"--new-root-key-file", f2, "--new-root-key-id", "v1"}, 2},
		{"bad org", baseCfg, []string{"--new-root-key-file", f2, "--new-root-key-id", "v2", "--org", "not-uuid"}, 2},
		{"missing existing root", config.Config{DatabaseURL: "postgres://unused", RootKeyID: "v1"}, []string{"--new-root-key-file", f2, "--new-root-key-id", "v2"}, 1},
		{"zero new root", baseCfg, []string{"--new-root-key-file", fZero, "--new-root-key-id", "v2"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if code := rotateRootKeyCommand(ctx, tc.cfg, obs.New(&errBuf), tc.args, &out, &errBuf); code != tc.want {
				t.Fatalf("code = %d, want %d (stderr=%s)", code, tc.want, errBuf.String())
			}
			if out.Len() != 0 {
				t.Fatalf("unexpected stdout on refusal: %q", out.String())
			}
		})
	}
}

func TestRotateRootKeyAndPurgeKEKsCLI_EndToEnd(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	orgID := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx, `INSERT INTO organizations(id, name, key_level) VALUES ($1, $2, 'organization')`, orgID, t.Name()); err != nil {
		t.Fatalf("seed org: %v", err)
	}

	dir := t.TempDir()
	k1 := make([]byte, 32)
	k2 := make([]byte, 32)
	if _, err := rand.Read(k1); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(k2); err != nil {
		t.Fatal(err)
	}
	defer clear(k1)
	defer clear(k2)
	f1 := writeRotateTestRootFile(t, dir, "old-root", k1)
	f2 := writeRotateTestRootFile(t, dir, "new-root", k2)

	oldLocal, err := builtin.OpenLocalFile(pool, f1, "root-v1", nil, func(builtin.KeyEvent) {})
	if err != nil {
		t.Fatalf("OpenLocalFile v1: %v", err)
	}
	pkiRepo := orgpki.NewRepoFromLocal(pool, oldLocal)
	if _, err := pkiRepo.Ensure(ctx, orgID); err != nil {
		t.Fatalf("ensure org PKI: %v", err)
	}
	c := canary.New()
	sec := secret.New([]byte(c.Value(1)))
	defer sec.Wipe()
	if _, err := oldLocal.Provider(orgID.String(), "", "", "").Write(ctx, provider.Ref{Path: "cli/sec"}, sec); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	// Create and abandon a user-level KEK by switching level user -> org without envelopes left on old user KEK.
	admin := builtin.NewAdmin(pool, oldLocal.Sealer(), orgID.String(), nil)
	if _, err := admin.ChangeLevelByName(ctx, "user", "test-admin", false, nil); err != nil {
		t.Fatalf("change to user: %v", err)
	}
	if _, err := admin.ChangeLevelByName(ctx, "organization", "test-admin", true, nil); err != nil {
		t.Fatalf("change to org: %v", err)
	}

	// Run purge-keks against org: purges unreferenced retired KEK(s) and writes kek.purge audit row.
	var purgeOut, purgeErr, purgeLogs bytes.Buffer
	if code := purgeKEKs(ctx, pool, obs.New(&purgeLogs), orgID, &purgeOut, &purgeErr); code != 0 {
		t.Fatalf("purgeKEKs failed code=%d stderr=%s", code, purgeErr.String())
	}
	if !strings.Contains(purgeOut.String(), "org_id="+orgID.String()) || !strings.Contains(purgeOut.String(), "purged=") {
		t.Fatalf("unexpected purge stdout: %q", purgeOut.String())
	}
	var auditPurge int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_records WHERE org_id=$1 AND action='kek.purge'`, orgID.String()).Scan(&auditPurge); err != nil || auditPurge < 1 {
		t.Fatalf("expected kek.purge audit row, got count=%d err=%v", auditPurge, err)
	}

	// Rotate root key from root-v1 to root-v2.
	var rotOut, rotErr, rotLogs bytes.Buffer
	if code := rotateRootKeyWithPool(ctx, pool, obs.New(&rotLogs), f1, "root-v1", f2, "root-v2", orgID.String(), &rotOut, &rotErr); code != 0 {
		t.Fatalf("rotateRootKeyWithPool failed code=%d stderr=%s", code, rotErr.String())
	}
	if !strings.Contains(rotOut.String(), "new_root_key_id=root-v2") {
		t.Fatalf("unexpected rotate stdout: %q", rotOut.String())
	}
	b64Old := base64.StdEncoding.EncodeToString(k1)
	b64New := base64.StdEncoding.EncodeToString(k2)
	if strings.Contains(rotOut.String(), b64Old) || strings.Contains(rotOut.String(), b64New) ||
		strings.Contains(rotLogs.String(), b64Old) || strings.Contains(rotLogs.String(), b64New) {
		t.Fatal("root key material leaked into CLI output or logs")
	}

	// Verify both secret AND PKI CA unwrap under new root key and fail under old root key.
	newLocal, err := builtin.OpenLocalFile(pool, f2, "root-v2", nil, func(builtin.KeyEvent) {})
	if err != nil {
		t.Fatalf("OpenLocalFile v2: %v", err)
	}
	gotSec, _, err := newLocal.Provider(orgID.String(), "", "", "").Resolve(ctx, provider.Ref{Path: "cli/sec"})
	if err != nil {
		t.Fatalf("resolve secret under root-v2: %v", err)
	}
	defer gotSec.Wipe()
	wantSec := secret.New([]byte(c.Value(1)))
	defer wantSec.Wipe()
	if !gotSec.Equal(wantSec) {
		t.Fatal("secret value changed after root rotation")
	}
	if _, ok, err := orgpki.NewRepoFromLocal(pool, newLocal).Lookup(ctx, orgID); err != nil || !ok {
		t.Fatalf("PKI Lookup under root-v2 failed: ok=%v err=%v", ok, err)
	}
	if _, _, err := oldLocal.Provider(orgID.String(), "", "", "").Resolve(ctx, provider.Ref{Path: "cli/sec"}); err == nil {
		t.Fatal("old root key still unwrapped secret")
	}
	if _, _, err := orgpki.NewRepoFromLocal(pool, oldLocal).Lookup(ctx, orgID); err == nil {
		t.Fatal("old root key still unwrapped PKI")
	}
}
