package store

import (
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
)

// A database already on the parent schema must accept the decision migration
// through the ordinary provider, without enabling out-of-order migrations.
func TestBBDecisionMigrationUpgradeFromParent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parent int64
	}{
		{"main84", 84},
		{"device85", 85},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := pgscratch.Context(t)
			db := testMigrationDB(t)
			p, err := NewProvider(db)
			if err != nil {
				t.Fatal("create decision provider")
			}
			if _, err := p.UpTo(ctx, tc.parent); err != nil {
				t.Fatal("apply parent schema")
			}
			current, _, err := p.GetVersions(ctx)
			if err != nil || current != tc.parent {
				t.Fatal("existing parent schema positive control missing")
			}
			var present bool
			if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM information_schema.columns WHERE table_schema='public' AND table_name='approval_requests' AND column_name='requester_session_ref')`).Scan(&present); err != nil || present {
				t.Fatal("parent schema already contains decision metadata")
			}
			if _, err := p.Up(ctx); err != nil {
				if strings.Contains(err.Error(), "missing (out-of-order)") {
					t.Fatal("ordinary upgrade refused: missing out-of-order migration")
				}
				t.Fatal("ordinary upgrade from existing parent schema refused")
			}
			if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM information_schema.columns WHERE table_schema='public' AND table_name='approval_requests' AND column_name='requester_session_ref')`).Scan(&present); err != nil || !present {
				t.Fatal("decision metadata missing after upgrade")
			}
			status, err := CheckSchema(ctx, p)
			if err != nil || status.Current < 86 || status.Current != status.Required {
				t.Fatal("ordinary upgrade did not reach the supported schema")
			}
			var definition string
			if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='approval_requests'::regclass AND conname='approval_requests_requester_via_check'`).Scan(&definition); err != nil || !strings.Contains(definition, "bb-plugin") {
				t.Fatal("closed requester profile missing after upgrade")
			}
		})
	}
}

func TestBBDecisionMigrationDowngrade(t *testing.T) {
	ctx := pgscratch.Context(t)
	db, err := OpenMigrationDB(ctx, pgscratch.New(t, nil))
	if err != nil {
		t.Fatal("open migration database")
	}
	defer func() { _ = db.Close() }()
	p, err := NewProvider(db)
	if err != nil {
		t.Fatal("create provider")
	}
	if _, err = p.Up(ctx); err != nil {
		t.Fatal("upgrade schema")
	}
	constraint := func() string {
		var value string
		if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='approval_requests'::regclass AND conname='approval_requests_requester_via_check'`).Scan(&value); err != nil {
			t.Fatal("read requester constraint")
		}
		return value
	}
	if !strings.Contains(constraint(), "bb-plugin") {
		t.Fatal("upgrade did not admit the closed profile")
	}
	if _, err = p.DownTo(ctx, 85); err != nil {
		t.Fatal("downgrade decision migration")
	}
	status, err := CheckSchema(ctx, p)
	if err != nil || status.Current != 85 || !status.Behind() {
		t.Fatal("downgrade did not stop at the device schema")
	}
	var devicePresent bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.device_requests') IS NOT NULL`).Scan(&devicePresent); err != nil || !devicePresent {
		t.Fatal("decision downgrade removed the device schema")
	}
	if strings.Contains(constraint(), "bb-plugin") || !strings.Contains(constraint(), "mesh-plugin") {
		t.Fatal("downgrade did not restore previous requester registry")
	}
	if _, err = p.Up(ctx); err != nil || !strings.Contains(constraint(), "bb-plugin") {
		t.Fatal("upgrade after downgrade failed")
	}
}
