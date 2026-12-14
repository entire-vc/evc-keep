package builtin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/entire-vc/evc-keep/internal/builtin/sealer"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/provider"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func writeTestRootFile(t *testing.T, dir, name string, raw []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(raw)), 0o600); err != nil {
		t.Fatalf("write root file %s: %v", name, err)
	}
	return p
}

func randomRootBytes(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand root: %v", err)
	}
	return b
}

func TestRotateRootKey_ValidationNoDB(t *testing.T) {
	dir := t.TempDir()
	oldRaw := randomRootBytes(t)
	newRaw := randomRootBytes(t)
	zeroRaw := make([]byte, 32)

	oldFile := writeTestRootFile(t, dir, "old-root", oldRaw)
	newFile := writeTestRootFile(t, dir, "new-root", newRaw)
	zeroFile := writeTestRootFile(t, dir, "zero-root", zeroRaw)

	badPerm := filepath.Join(dir, "bad-perm")
	if err := os.WriteFile(badPerm, []byte(base64.StdEncoding.EncodeToString(newRaw)), 0o644); err != nil { //nolint:gosec // G306: intentional world-readable mode to verify refusal
		t.Fatal(err)
	}

	if _, err := RotateRootKey(context.Background(), nil, oldFile, "r1", newFile, "r2", ""); err == nil {
		t.Fatal("accepted nil pool")
	}
	fakePool := &pgxpool.Pool{}
	if _, err := RotateRootKey(context.Background(), fakePool, oldFile, "r1", newFile, "r1", ""); err == nil {
		t.Fatal("accepted identical root key IDs")
	}
	if _, err := RotateRootKey(context.Background(), fakePool, oldFile, "r1", newFile, "", ""); err == nil {
		t.Fatal("accepted empty new root key ID")
	}
	if _, err := RotateRootKey(context.Background(), fakePool, oldFile, "r1", zeroFile, "r2", ""); err == nil {
		t.Fatal("accepted all-zero new root key")
	}
	if _, err := RotateRootKey(context.Background(), fakePool, oldFile, "r1", badPerm, "r2", ""); err == nil {
		t.Fatal("accepted non-0600 root key file")
	}
}

func TestRotateRootKey_RewrapsActiveRetiredAndPKIAndRollsBack(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	orgID := uuid.Must(uuid.NewV7())
	orgStr := orgID.String()

	if _, err := pool.Exec(ctx, `INSERT INTO organizations(id, name, key_level) VALUES ($1, $2, 'organization')`, orgID, t.Name()+"-org"); err != nil {
		t.Fatalf("seed org: %v", err)
	}

	dir := t.TempDir()
	oldRaw := randomRootBytes(t)
	newRaw := randomRootBytes(t)
	defer clear(oldRaw)
	defer clear(newRaw)
	oldFile := writeTestRootFile(t, dir, "old-root", oldRaw)
	newFile := writeTestRootFile(t, dir, "new-root", newRaw)

	oldLocal, err := OpenLocalFile(pool, oldFile, "root-v1", nil, nopAudit)
	if err != nil {
		t.Fatalf("OpenLocalFile old: %v", err)
	}

	c := canary.New()
	val := secret.New([]byte(c.Value(1)))
	defer val.Wipe()

	prov := oldLocal.Provider(orgStr, "", "", "")
	if _, err := prov.Write(ctx, provider.Ref{Path: "rotate/secret"}, val); err != nil {
		t.Fatalf("write secret under old root: %v", err)
	}

	// Seed a PKI KEK and a retired secret KEK so all keep_kek rows (active + retired + PKI) are covered.
	pkiVal := secret.New([]byte("pki-key-material"))
	defer pkiVal.Wipe()
	pkiRef := sealer.Ref{Store: sealer.Scope{Org: orgStr, PKI: true}, SecretID: "org-ca", Version: "1"}
	pkiEnv, err := oldLocal.Sealer().Seal(ctx, pkiRef, pkiVal)
	if err != nil {
		t.Fatalf("seal PKI under old root: %v", err)
	}

	// Retire an extra KEK via Admin change level to organization->user->organization so a retired KEK exists too.
	admin := NewAdmin(pool, oldLocal.Sealer(), orgStr, nil)
	if _, err := admin.ChangeLevel(ctx, sealer.LevelUser, "test-admin", false); err != nil {
		t.Fatalf("change level to user: %v", err)
	}
	val2 := secret.New([]byte(c.Value(2)))
	defer val2.Wipe()
	userProv := oldLocal.Provider(orgStr, "", "", "user-1")
	if _, err := userProv.Write(ctx, provider.Ref{Path: "rotate/secret-user"}, val2); err != nil {
		t.Fatalf("write user-level secret: %v", err)
	}
	if _, err := admin.ChangeLevel(ctx, sealer.LevelOrg, "test-admin", true); err != nil {
		t.Fatalf("change level back to org: %v", err)
	}

	var beforeCount, retiredCount int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE state='retired') FROM keep_kek WHERE org_id=$1`, orgStr).Scan(&beforeCount, &retiredCount); err != nil {
		t.Fatalf("count keks: %v", err)
	}
	if beforeCount < 2 || retiredCount < 1 {
		t.Fatalf("expected active+retired+PKI KEKs, got total=%d retired=%d", beforeCount, retiredCount)
	}

	res, err := RotateRootKey(ctx, pool, oldFile, "root-v1", newFile, "root-v2", orgStr)
	if err != nil {
		t.Fatalf("RotateRootKey: %v", err)
	}
	if res.Orgs != 1 || res.Rewrapped != beforeCount {
		t.Fatalf("RotateRootKey result = %+v, want orgs=1 rewrapped=%d", res, beforeCount)
	}

	// Verify DB rows all point to root-v2.
	var oldRootRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM keep_kek WHERE org_id=$1 AND root_key_id <> 'root-v2'`, orgStr).Scan(&oldRootRows); err != nil || oldRootRows != 0 {
		t.Fatalf("expected all KEKs under root-v2, found %d non-v2 rows (err=%v)", oldRootRows, err)
	}

	// Unwrap succeeds under NEW root key for both secret and PKI.
	newLocal, err := OpenLocalFile(pool, newFile, "root-v2", nil, nopAudit)
	if err != nil {
		t.Fatalf("OpenLocalFile new: %v", err)
	}
	opened, _, err := newLocal.Provider(orgStr, "", "", "").Resolve(ctx, provider.Ref{Path: "rotate/secret"})
	if err != nil {
		t.Fatalf("resolve secret under new root: %v", err)
	}
	defer opened.Wipe()
	var matched bool
	secret.Expose(opened, func(raw []byte) { matched = bytes.Equal(raw, []byte(c.Value(1))) })
	if !matched {
		t.Fatal("secret value mismatch under new root key")
	}
	plainPKI, err := newLocal.Sealer().Open(ctx, pkiRef, pkiEnv)
	if err != nil {
		t.Fatalf("PKI envelope failed to unwrap under new root: %v", err)
	}
	defer plainPKI.Wipe()
	var pkiMatched bool
	secret.Expose(plainPKI, func(raw []byte) { pkiMatched = bytes.Equal(raw, []byte("pki-key-material")) })
	if !pkiMatched {
		t.Fatal("PKI value mismatch under new root")
	}

	// Unwrap fails under OLD root key.
	if _, _, err := oldLocal.Provider(orgStr, "", "", "").Resolve(ctx, provider.Ref{Path: "rotate/secret"}); err == nil {
		t.Fatal("old root key still unwrapped rotated secret")
	}
	if _, err := oldLocal.Sealer().Open(ctx, pkiRef, pkiEnv); err == nil {
		t.Fatal("old root key still unwrapped rotated PKI")
	}

	// Atomic rollback: insert one KEK under an unknown root key ID in orgStr, then attempt rotation to root-v3.
	v3Raw := randomRootBytes(t)
	defer clear(v3Raw)
	v3File := writeTestRootFile(t, dir, "v3-root", v3Raw)
	if _, err := pool.Exec(ctx,
		`INSERT INTO keep_kek (id, org_id, domain_key, domain_org, root_key_id, wrapped, state)
		 VALUES ($1, $2, 'user', $2, 'wrong-root', '\xdeadbeef', 'retired')`,
		"corrupt-kek-"+uuid.NewString(), orgStr); err != nil {
		t.Fatalf("seed mismatched KEK: %v", err)
	}
	if _, err := RotateRootKey(ctx, pool, newFile, "root-v2", v3File, "root-v3", orgStr); !errors.Is(err, sealer.ErrRewrapKEK) {
		t.Fatalf("expected ErrRewrapKEK when one row fails, got %v", err)
	}
	var v3Count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM keep_kek WHERE org_id=$1 AND root_key_id='root-v3'`, orgStr).Scan(&v3Count); err != nil || v3Count != 0 {
		t.Fatalf("partial rotation persisted %d rows under root-v3", v3Count)
	}
}
