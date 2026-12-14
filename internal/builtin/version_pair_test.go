package builtin

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/entire-vc/evc-keep/internal/dispatch"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
)

func TestExecWithSecretVersionPairMaterial(t *testing.T) {
	ctx := context.Background()
	pool := testPool(t)
	root := make([]byte, 32)
	defer clear(root)
	if _, err := rand.Read(root); err != nil {
		t.Fatal("generate test root")
	}
	local, err := NewLocal(pool, "pair-test-root", root, nil, nopAudit)
	if err != nil {
		t.Fatal("create builtin store")
	}
	org, store, secretID, expectedID, replacementID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	job, expected, _, _, _, c := deliveryFixture(t)
	replacement := secret.New([]byte(c.Value(2)))
	defer replacement.Wipe()
	ref := "builtin://synthetic-pair-" + secretID.String()
	p := local.Provider(org.String(), "", "", "")
	key, err := p.FingerprintKey(ctx)
	if err != nil {
		t.Fatal("get store fingerprint key")
	}
	defer key.Wipe()
	writeVersion := func(value secret.Value) (string, string) {
		t.Helper()
		meta, err := p.Write(ctx, providerRef(ref), value)
		if err != nil {
			t.Fatal("write synthetic version")
		}
		fp, err := fingerprint.Compute(key, value)
		if err != nil {
			t.Fatal("fingerprint synthetic version")
		}
		return meta.Version, fp
	}
	expectedVersion, expectedFP := writeVersion(expected)
	replacementVersion, replacementFP := writeVersion(replacement)
	job.OrgID, job.Secret.Scope, job.Secret.StoreID = org.String(), "dev", store.String()
	job.ExpectedVersion, job.ExpectedFingerprint = expectedVersion, expectedFP
	job.Action, job.Target = runnerproto.ActionExec, runnerproto.Target{}
	job.Exec = &runnerproto.Exec{TemplateID: "pair-check", Digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ReplacementVersion: replacementVersion, ReplacementFingerprint: replacementFP}
	seed := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal("prepare version-pair catalog fixtures")
		}
	}
	seed(`INSERT INTO organizations(id,name) VALUES($1,'pair')`, org)
	seed(`INSERT INTO stores(id,org_id,provider,name,owner_scope_level,owner_scope_id) VALUES($1,$2,'builtin','pair','org',$2)`, store, org)
	seed(`INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref) VALUES($1,$2,'org',$2,$3,'dev','generic',$4,$5)`, secretID, org, job.Secret.Name, store, ref)
	for _, v := range []struct {
		id          uuid.UUID
		version, fp string
	}{{expectedID, expectedVersion, expectedFP}, {replacementID, replacementVersion, replacementFP}} {
		seed(`INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES($1,$2,$3,$4,$5,12)`, v.id, org, secretID, v.version, v.fp)
	}
	wire, err := runnerproto.EncodeJob(job)
	if err != nil || c.In(string(wire)) {
		t.Fatal("encode value-free job")
	}
	decoded, err := runnerproto.DecodeJob(wire)
	if err != nil || decoded.Exec.ReplacementVersion != replacementVersion || decoded.Exec.ReplacementFingerprint != replacementFP {
		t.Fatal("decode replacement metadata")
	}
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("create runner delivery identity")
	}
	pub := recipient.PublicKey().Bytes()
	snap := dispatch.Snapshot{Job: job, SecretID: secretID, VersionID: expectedID, OwnerScope: tenancy.Org(org), SecretScope: tenancy.Org(org), ProviderRef: ref, ProviderVersion: expectedVersion}
	env, err := local.SealMaterial(ctx, snap, pub)
	if err != nil {
		t.Fatal("seal catalog pair")
	}
	encoded, err := json.Marshal(env)
	if err != nil || c.In(string(encoded)) {
		t.Fatal("material envelope exposed a pair member")
	}
	pair, openedKey, err := OpenRunnerMaterial(decoded, recipient, env)
	if err != nil {
		t.Fatal("open runner envelope")
	}
	defer openedKey.Wipe()
	defer pair.Wipe()
	secret.Expose(pair, func(raw []byte) {
		var got []string
		if json.Unmarshal(raw, &got) != nil || len(got) != 2 || got[0] != c.Value(1) || got[1] != c.Value(2) {
			t.Fatal("runner received the wrong pair or order")
		}
	})
	decoded.Exec.ReplacementFingerprint = expectedFP
	if _, _, err := OpenRunnerMaterial(decoded, recipient, env); err == nil {
		t.Fatal("replacement substitution opened the envelope")
	}
	seed(`UPDATE secret_versions SET disabled=true WHERE id=$1`, replacementID)
	if env, err := local.SealMaterial(ctx, snap, pub); err == nil || len(env.Sealed) != 0 {
		t.Fatal("disabled replacement was delivered")
	}
}
