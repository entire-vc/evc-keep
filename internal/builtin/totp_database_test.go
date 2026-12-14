package builtin

import (
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/jackc/pgx/v5"
)

// Report locations only; a failing leak witness never prints a cell's data.
func totpDatabaseLeaks(t *testing.T, f *totpFixture, det seedDetector) []string {
	t.Helper()
	// Derive the surface from the live schema, including future tables and
	// metadata outside the vault. Collect names before borrowing another
	// connection for rows, so even a one-connection pool can run this check.
	inventory, err := f.pool.Query(f.ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename`)
	if err != nil {
		t.Fatal("query TOTP database inventory")
	}
	var tables []string
	for inventory.Next() {
		var table string
		if err := inventory.Scan(&table); err != nil {
			t.Fatal("scan TOTP database inventory")
		}
		tables = append(tables, table)
	}
	inventory.Close()
	if inventory.Err() != nil || len(tables) == 0 {
		t.Fatal("positive control: TOTP database inventory unreadable or empty")
	}
	var matches []string
	read := 0
	for _, table := range tables {
		func() {
			rows, err := f.pool.Query(f.ctx, "SELECT row_to_json(r)::text FROM "+pgx.Identifier{"public", table}.Sanitize()+" r")
			if err != nil {
				t.Fatal("read seed leak surface: " + table)
			}
			defer rows.Close()
			for rows.Next() {
				var row string
				if err := rows.Scan(&row); err != nil {
					t.Fatal("scan seed leak surface: " + table)
				}
				read++
				if det.In(row) {
					matches = append(matches, table)
				}
			}
			if rows.Err() != nil {
				t.Fatal("iterate seed leak surface: " + table)
			}
		}()
	}
	if read == 0 {
		t.Fatal("positive control: no database rows inspected")
	}
	return matches
}

func TestTOTPSeedDatabaseInventory(t *testing.T) {
	f := newTOTPFixtureOn(t, databaseSecurityPool(t))
	seed := []byte(canary.New().Value(1))[:totpSeedBytes]
	det := newSeedDetector(seed)
	f.seeds.plant(seed)
	if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
		t.Fatal(err)
	}
	if got := totpDatabaseLeaks(t, f, det); len(got) != 0 {
		t.Fatalf("baseline leak locations: %v", got)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE organizations SET name = $1 WHERE id = $2`, string(seed), f.org); err != nil {
		t.Fatal("plant metadata control")
	}
	if got := totpDatabaseLeaks(t, f, det); len(got) != 1 || got[0] != "organizations" {
		t.Errorf("metadata leak was not caught: %v", got)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE organizations SET name = 'ordinary metadata' WHERE id = $1`, f.org); err != nil {
		t.Fatal("remove metadata control")
	}
	// A new table must automatically become a leak surface too.
	if _, err := f.pool.Exec(f.ctx, `CREATE TABLE totp_leak_probe (value BYTEA)`); err != nil {
		t.Fatal("create future surface")
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO totp_leak_probe VALUES ($1)`, seed); err != nil {
		t.Fatal("plant bytea control")
	}
	if got := totpDatabaseLeaks(t, f, det); len(got) != 1 || got[0] != "totp_leak_probe" {
		t.Errorf("future bytea surface was not inspected: %v", got)
	}
}
