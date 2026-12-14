package builtin

import (
	"testing"

	"github.com/entire-vc/evc-keep/pkg/provider"
	"github.com/entire-vc/evc-keep/pkg/secret"
)

func TestTOTPConfirmIsAtomic(t *testing.T) {
	f := newTOTPFixtureOn(t, databaseSecurityPool(t))
	seed := newSeed(t)
	f.seeds.plant(seed)
	if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
		t.Fatal(err)
	}
	// Reject the state update after the seed promotion. The transaction must
	// leave the pending seed usable and must not publish an active version.
	if _, err := f.pool.Exec(f.ctx, `ALTER TABLE console_totp ADD CONSTRAINT totp_reject_confirmation CHECK (confirmed_at IS NULL)`); err != nil {
		t.Fatal("install confirmation failure")
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, t0), t0); ok || err == nil {
		t.Fatal("confirmation did not report the rejected state update")
	}
	if rows := f.slotRows(totpPending); len(rows) != 1 || rows[1] != "active" {
		t.Fatalf("failed confirmation changed pending versions: %v", rows)
	}
	if rows := f.slotRows(totpActive); len(rows) != 0 {
		t.Fatalf("failed confirmation published active versions: %v", rows)
	}
	if ok, err := f.v.Enrolled(f.ctx, f.org, f.user); ok || err != nil {
		t.Fatal("failed confirmation changed enrollment state")
	}
	if _, err := f.pool.Exec(f.ctx, `ALTER TABLE console_totp DROP CONSTRAINT totp_reject_confirmation`); err != nil {
		t.Fatal("remove confirmation failure")
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, t0), t0); !ok || err != nil {
		t.Fatal("rolled-back pending seed cannot be confirmed")
	}
}

// A repair may have removed the state row already. Erase must still destroy
// orphan envelopes; it cannot rely exclusively on the row's DELETE trigger.
func TestTOTPEraseCleansOrphanSeeds(t *testing.T) {
	f := newTOTPFixture(t)
	p := f.v.local.Provider(f.org.String(), "", "", "")
	for _, slot := range []string{totpPending, totpActive} {
		value := secret.New(newSeed(t))
		_, err := p.Write(f.ctx, provider.Ref{Path: totpPath(f.user, slot)}, value)
		value.Wipe()
		if err != nil {
			t.Fatal("plant orphan seed")
		}
	}
	var count int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM console_totp WHERE org_id = $1 AND user_id = $2`, f.org, f.user).Scan(&count); err != nil || count != 0 {
		t.Fatal("positive control: orphan has a state row")
	}
	if err := f.v.Erase(f.ctx, f.org, f.user); err != nil {
		t.Fatal("erase orphan seeds")
	}
	for _, slot := range []string{totpPending, totpActive} {
		if rows := f.slotRows(slot); len(rows) != 1 || rows[1] != "erased" {
			t.Errorf("orphan %s seed survived Erase: %v", slot, rows)
		}
	}
}
