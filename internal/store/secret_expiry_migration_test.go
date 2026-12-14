package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestSecretExpiryMigration(t *testing.T) {
	ctx := context.Background()
	db := testMigrationDB(t)
	p, err := NewProvider(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 80); err != nil {
		t.Fatal(err)
	}
	const org = "019a0000-0000-7000-8000-0000000000a1"
	const secret = "019a0000-0000-7000-8000-0000000000b1"
	const st = "019a0000-0000-7000-8000-0000000000c1"
	for _, q := range []string{
		`INSERT INTO organizations(id,name,key_level) VALUES('` + org + `','expiry migration','user')`,
		`INSERT INTO stores(id,org_id,provider,name,owner_scope_level,owner_scope_id) VALUES('` + st + `','` + org + `','builtin','expiry','org','` + org + `')`,
		`INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref,description) VALUES('` + secret + `','` + org + `','org','` + org + `','expiry','credential','generic','` + st + `','builtin://expiry/one','preserved metadata')`,
		`INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES(gen_random_uuid(),'` + org + `','` + secret + `','1','metadata-fingerprint',9)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func(query string) string {
		t.Helper()
		var row string
		if err := db.QueryRowContext(ctx, query).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := snapshot(`SELECT to_jsonb(s)::text FROM secrets s`)
	versions := snapshot(`SELECT to_jsonb(v)::text FROM secret_versions v`)
	columns := snapshot(`SELECT string_agg(column_name,',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name='secrets'`)
	if _, err := p.UpTo(ctx, 84); err != nil {
		t.Fatal(err)
	}
	if snapshot(`SELECT (to_jsonb(s)-'expires_at'-'rotate_every')::text FROM secrets s`) != before || snapshot(`SELECT to_jsonb(v)::text FROM secret_versions v`) != versions {
		t.Fatal("upgrade changed existing metadata")
	}
	var expiry sql.NullTime
	var period sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT expires_at,rotate_every FROM secrets`).Scan(&expiry, &period); err != nil || expiry.Valid || period.Valid {
		t.Fatal("existing row did not default to null policy")
	}
	deadline := time.Date(2035, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := db.ExecContext(ctx, `UPDATE secrets SET expires_at=$1,rotate_every=3600`, deadline); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT expires_at,rotate_every FROM secrets`).Scan(&expiry, &period); err != nil || !expiry.Valid || !expiry.Time.Equal(deadline) || !period.Valid || period.Int64 != 3600 {
		t.Fatal("deadlines did not round trip")
	}
	for _, valid := range []any{int64(1), int64(2147483647), nil} {
		if _, err := db.ExecContext(ctx, `UPDATE secrets SET rotate_every=$1`, valid); err != nil {
			t.Fatal("DB rejected valid interval boundary or null")
		}
		if err := db.QueryRowContext(ctx, `SELECT rotate_every FROM secrets`).Scan(&period); err != nil {
			t.Fatal("read interval boundary failed")
		}
		if valid == nil {
			if period.Valid {
				t.Fatal("null interval did not round trip")
			}
		} else if !period.Valid || period.Int64 != valid.(int64) {
			t.Fatal("interval boundary did not round trip")
		}
	}
	for _, invalid := range []int64{0, -1, 2147483648, 9223372036854775807} {
		_, err := db.ExecContext(ctx, `UPDATE secrets SET rotate_every=$1`, invalid)
		var constraint *pgconn.PgError
		if !errors.As(err, &constraint) || constraint.Code != "23514" {
			t.Fatal("DB did not reject out-of-range interval with CHECK")
		}
	}
	if snapshot(`SELECT count(*)::text FROM information_schema.columns WHERE table_schema='public' AND table_name='secrets' AND column_name='rotation_due_at'`) != "0" {
		t.Fatal("computed deadline persisted")
	}
	if _, err := p.DownTo(ctx, 80); err != nil {
		t.Fatal(err)
	}
	if snapshot(`SELECT string_agg(column_name,',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name='secrets'`) != columns {
		t.Fatal("downgrade did not restore schema")
	}
	if snapshot(`SELECT to_jsonb(s)::text FROM secrets s`) != before || snapshot(`SELECT to_jsonb(v)::text FROM secret_versions v`) != versions {
		t.Fatal("downgrade changed existing metadata")
	}
	if _, err := p.UpTo(ctx, 84); err != nil {
		t.Fatal(err)
	}
	t.Log("migration 00084: up, metadata preservation, deadlines, down to 00080, re-up: PASS")
}
