package store

import (
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
)

// 00070 adds the state of the console second factor. The downgrade drops the
// table and crypto-erases every sealed TOTP seed (nothing older can read
// them), and nothing else; the upgrade brings the table back, empty, with the
// same constraints.
func TestConsoleTOTPMigration_DowngradeShown(t *testing.T) {
	dsn := pgscratch.New(t, nil)
	ctx := pgscratch.Context(t)
	db, err := OpenMigrationDB(ctx, dsn)
	if err != nil {
		t.Fatal("open migration database")
	}
	defer func() { _ = db.Close() }()
	provider, err := NewProvider(db)
	if err != nil {
		t.Fatal("create migration provider")
	}
	// Start from a database where provider_ref uniqueness 69 has really been applied. The
	// console migration must work without enabling out-of-order migrations.
	if _, err := provider.UpTo(ctx, 69); err != nil {
		t.Fatal("migrate to provider_ref uniqueness 69")
	}
	var baseMigrationID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id = 69 AND is_applied`).Scan(&baseMigrationID); err != nil {
		t.Fatal("provider_ref uniqueness 69 was not applied")
	}
	var absent bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('console_totp') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("console state exists before console 70")
	}
	if _, err := provider.UpTo(ctx, 70); err != nil {
		t.Fatal("upgrade from provider_ref uniqueness 69 to console 70")
	}
	const (
		org   = "22222222-2222-2222-2222-222222222222"
		user  = "44444444-4444-4444-4444-444444444444"
		other = "55555555-5555-5555-5555-555555555555"
	)
	for _, q := range []string{
		`INSERT INTO organizations (id, name) VALUES ('` + org + `', 'migration-org'), ('` + other + `', 'other-org')`,
		`INSERT INTO users (id, org_id, email) VALUES ('` + user + `', '` + org + `', 'a@example.test')`,
		`INSERT INTO keep_kek (id, org_id, domain_key, domain_org, root_key_id, wrapped, state) VALUES ('kek-m', '` + org + `', 'user', '` + org + `', 'r1', '\x00', 'active')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}
	const insert = `INSERT INTO console_totp (org_id, user_id, confirmed_at, last_step, failed_count) VALUES ($1, $2, $3, $4, $5)`
	if _, err := db.ExecContext(ctx, insert, org, user, "2026-11-15T00:00:00Z", 60000000, 0); err != nil {
		t.Fatalf("new table rejected a valid row: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM console_totp`); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]any{
		"user of another organisation": {other, user, nil, nil, 0},
		"unknown user":                 {org, other, nil, nil, 0},
		"negative failure count":       {org, user, nil, nil, -1},
		"failure count above five":     {org, user, nil, nil, 6},
		"negative step":                {org, user, "2026-11-15T00:00:00Z", -1, 0},
		"step without confirmation":    {org, user, nil, 5, 0},
	} {
		if _, err := db.ExecContext(ctx, insert, args...); err == nil {
			t.Errorf("table accepted: %s", name)
		}
	}
	if _, err := db.ExecContext(ctx, insert, org, user, nil, nil, 0); err != nil {
		t.Fatalf("pending row rejected: %v", err)
	}
	if _, err := db.ExecContext(ctx, insert, org, user, nil, nil, 0); err == nil {
		t.Error("a second row for the same user was accepted")
	}
	env := `INSERT INTO keep_envelope (store_org, secret_id, name, version, kek_id, wrapped_dek, ciphertext, status)
		VALUES ($1, $2, $2, $3, 'kek-m', '\x01', '\x02', 'active')`
	seedPath := "identity/" + user + "/totp/active"
	for _, id := range []string{seedPath, "identity/" + user + "/totp/pending", "builtin://identity/" + user + "/totp/active", "mesh/x/events_secret"} {
		if _, err := db.ExecContext(ctx, env, org, id, 1); err != nil {
			t.Fatalf("setup envelope %s: %v", id, err)
		}
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, user); err != nil {
		t.Fatalf("deleting a user with a factor: %v", err)
	}
	var left int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM console_totp`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("a deleted user's factor state stayed: %d %v", left, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM keep_envelope
		WHERE store_org = $1 AND secret_id IN ($2, $3)
		AND status = 'erased' AND wrapped_dek IS NULL AND kek_id IS NULL`,
		org, seedPath, "identity/"+user+"/totp/pending").Scan(&left); err != nil || left != 2 {
		t.Fatal("user deletion left decryptable seed versions")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, org_id, email) VALUES ($1, $2, 'a@example.test')`, user, org); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, insert, org, user, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	// Fresh versions ensure the downgrade's own erasure is exercised, not
	// merely the trigger that ran when the earlier user was deleted.
	for _, id := range []string{seedPath, "identity/" + user + "/totp/pending"} {
		if _, err := db.ExecContext(ctx, env, org, id, 2); err != nil {
			t.Fatal("plant live downgrade envelope")
		}
	}

	if _, err := provider.DownTo(ctx, 69); err != nil {
		t.Fatal("downgrade failed")
	}
	var gone bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('console_totp') IS NULL`).Scan(&gone); err != nil || !gone {
		t.Fatal("downgrade left the state table behind")
	}
	if err := db.QueryRowContext(ctx, `SELECT to_regprocedure('console_totp_erase_seeds()') IS NULL`).Scan(&gone); err != nil || !gone {
		t.Fatal("downgrade left the seed-erasure trigger function behind")
	}
	rows, err := db.QueryContext(ctx, `SELECT secret_id, status, wrapped_dek IS NULL, kek_id IS NULL FROM keep_envelope ORDER BY secret_id`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for rows.Next() {
		var (
			id, status      string
			noDEK, noKEKRef bool
		)
		if err := rows.Scan(&id, &status, &noDEK, &noKEKRef); err != nil {
			t.Fatal(err)
		}
		erased := status == "erased" && noDEK && noKEKRef
		if previous, seen := got[id]; seen {
			erased = erased && previous
		}
		got[id] = erased
	}
	if rows.Err() != nil {
		t.Fatal("iterate downgraded envelopes")
	}
	_ = rows.Close()
	for id, wantErased := range map[string]bool{
		seedPath: true, "identity/" + user + "/totp/pending": true,
		"builtin://identity/" + user + "/totp/active": false, "mesh/x/events_secret": false,
	} {
		if erased, ok := got[id]; !ok || erased != wantErased {
			t.Errorf("after the downgrade %s: erased=%v (present %v), want erased=%v", id, erased, ok, wantErased)
		}
	}
	var retainedID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id = 69 AND is_applied`).Scan(&retainedID); err != nil || retainedID != baseMigrationID {
		t.Fatal("console downgrade changed applied provider_ref uniqueness 69")
	}
	if _, err := provider.UpTo(ctx, 70); err != nil {
		t.Fatal("upgrade after the downgrade failed")
	}
	if _, err := db.ExecContext(ctx, insert, org, user, nil, nil, 0); err != nil {
		t.Fatalf("upgraded table rejected a valid row again: %v", err)
	}
}
