package store

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/pressly/goose/v3"
)

func TestBBDeviceFlowMigrationDownUp(t *testing.T) {
	ctx := pgscratch.Context(t)
	db := testMigrationDB(t)
	p, err := NewProvider(db)
	if err != nil {
		t.Fatal("provider")
	}
	if _, err = p.Up(ctx); err != nil {
		t.Fatal("migration up failed")
	}
	if _, err = p.DownTo(ctx, 80); err != nil {
		t.Fatal("migration down failed")
	}
	var absent bool
	if db.QueryRowContext(ctx, `SELECT to_regclass('device_requests') IS NULL AND to_regprocedure('keep_device_frozen()') IS NULL`).Scan(&absent) != nil || !absent {
		t.Fatal("device migration left schema objects behind")
	}
	if _, err = p.Up(ctx); err != nil {
		t.Fatal("migration second up failed")
	}
	var present bool
	if db.QueryRowContext(ctx, `SELECT to_regclass('device_requests') IS NOT NULL AND to_regprocedure('keep_device_frozen()') IS NOT NULL`).Scan(&present) != nil || !present {
		t.Fatal("device migration did not restore its schema objects")
	}
}

func TestBBDeviceFlowUpgradeFromAcceptedSchema(t *testing.T) {
	ctx := pgscratch.Context(t)
	db := testMigrationDB(t)
	files, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		t.Fatal("list accepted migrations")
	}
	accepted := fstest.MapFS{}
	for _, name := range files {
		if strings.HasSuffix(name, "_device_flow.sql") {
			continue
		}
		raw, err := migrationFiles.ReadFile(name)
		if err != nil {
			t.Fatal("read accepted migration")
		}
		accepted[strings.TrimPrefix(name, "migrations/")] = &fstest.MapFile{Data: raw}
	}
	baseline, err := goose.NewProvider(goose.DialectPostgres, db, accepted)
	if err != nil {
		t.Fatal("accepted schema provider")
	}
	if _, err := baseline.UpTo(ctx, 84); err != nil {
		t.Fatal("accepted schema migration")
	}
	var control bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('device_requests') IS NULL AND EXISTS (
		SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='secrets' AND column_name='expires_at'
	)`).Scan(&control); err != nil || !control {
		t.Fatal("accepted schema positive control")
	}
	provider, err := NewProvider(db)
	if err != nil {
		t.Fatal("device schema provider")
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("upgrade from accepted schema: %v", err)
	}
	var present bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('device_requests') IS NOT NULL AND to_regprocedure('keep_device_frozen()') IS NOT NULL`).Scan(&present); err != nil || !present {
		t.Fatal("device upgrade did not install schema objects")
	}
}
