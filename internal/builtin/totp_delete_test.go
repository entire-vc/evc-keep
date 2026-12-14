package builtin

import (
	"testing"

	"github.com/entire-vc/evc-keep/pkg/provider"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
)

// The database cascade, like Erase, must destroy both seed slots. A factor
// removed outside TOTPVault must never leave decryptable orphan envelopes.
func TestTOTPDeletionCryptoErasesSeeds(t *testing.T) {
	for _, deletion := range []string{"state", "user"} {
		t.Run(deletion, func(t *testing.T) {
			f := newTOTPFixtureOn(t, databaseSecurityPool(t))
			f.enroll(newSeed(t), t0)
			f.seeds.plant(newSeed(t))
			if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
				t.Fatal(err)
			}
			_, otherUser := f.newUser(f.org)
			f.seeds.plant(newSeed(t))
			if _, err := f.v.Begin(f.ctx, f.org, otherUser, "bob@example.test", "Keep"); err != nil {
				t.Fatal(err)
			}
			queries := map[string]string{
				"state": `DELETE FROM console_totp WHERE org_id = $1 AND user_id = $2`,
				"user":  `DELETE FROM users WHERE org_id = $1 AND id = $2`,
			}
			if _, err := f.pool.Exec(f.ctx, queries[deletion], f.org, f.user); err != nil {
				t.Fatal("delete factor owner")
			}
			for _, slot := range []string{totpPending, totpActive} {
				rows := f.slotRows(slot)
				if len(rows) == 0 {
					t.Fatal("positive control: no seed envelopes inspected")
				}
				for _, status := range rows {
					if status != "erased" {
						t.Errorf("%s envelope outlived deleted %s: %s", slot, deletion, status)
					}
				}
			}
			var otherStatus string
			if err := f.pool.QueryRow(f.ctx, `SELECT status FROM keep_envelope WHERE store_org = $1 AND secret_id = $2`,
				f.org.String(), totpPath(otherUser, totpPending)).Scan(&otherStatus); err != nil {
				t.Fatal("read other user's envelope")
			}
			if otherStatus != "active" {
				t.Errorf("other user's envelope: %s, want active", otherStatus)
			}
		})
	}
}

func TestTOTPDeletionPreservesOtherScopes(t *testing.T) {
	f := newTOTPFixtureOn(t, databaseSecurityPool(t))
	f.enroll(newSeed(t), t0)
	otherOrg, _ := f.newUser(uuid.New())
	providers := []*Provider{
		f.v.local.Provider(otherOrg.String(), "", "", ""),
		f.v.local.Provider(f.org.String(), "other-workspace", "", ""),
		f.v.local.Provider(f.org.String(), "other-workspace", "other-project", ""),
		f.v.local.Provider(f.org.String(), "", "", "other-user"),
	}
	ref := provider.Ref{Path: totpPath(f.user, totpActive)}
	for i, p := range providers {
		value := secret.New(newSeed(t))
		_, err := p.Write(f.ctx, ref, value)
		value.Wipe()
		if err != nil {
			t.Fatalf("plant independent scope control %d", i)
		}
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM console_totp WHERE org_id = $1 AND user_id = $2`, f.org, f.user); err != nil {
		t.Fatal("delete factor state")
	}
	for i, p := range providers {
		value, _, err := p.Resolve(f.ctx, ref)
		value.Wipe()
		if err != nil {
			t.Errorf("deleting factor damaged independent scope %d", i)
		}
	}
}
