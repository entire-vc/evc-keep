package store

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestProvisionAgentMigration_DowngradeShown(t *testing.T) {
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
	if _, err := provider.UpTo(ctx, 78); err != nil {
		t.Fatal("migrate to previous schema")
	}
	check := func() ([]string, bool) {
		t.Helper()
		var definition string
		var validated bool
		if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid), convalidated
			FROM pg_constraint WHERE conrelid = 'audit_records'::regclass
			AND conname = 'audit_records_action_closed'`).Scan(&definition, &validated); err != nil {
			t.Fatal("read closed action constraint")
		}
		var actions []string
		for _, match := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(definition, -1) {
			actions = append(actions, match[1])
		}
		slices.Sort(actions)
		return actions, validated
	}
	// 00078 validates the list; the downgrade preserves its content as NOT VALID.
	previous, _ := check()
	if !slices.Contains(previous, "org.console_oidc.changed") {
		t.Fatal("previous closed action registry is missing")
	}
	newActions := []string{"agent.provision", "agent.grant", "agent.revoke"}
	wantUp := append(slices.Clone(previous), newActions...)
	slices.Sort(wantUp)
	seq := 0
	insert := func(action string, allowed bool) {
		t.Helper()
		seq++
		_, err := db.ExecContext(ctx, `INSERT INTO audit_records
			(id, org_id, org_seq, ts, request_id, scope, actor_type, actor_id, actor_via, action, result_status, prev_hash, hash)
			VALUES ($1, 'migration-org', $2, now(), 'migration-request', 'org:migration-org',
			'system', 'operator', 'cli', $3, 'ok', repeat('0',64), repeat('0',64))`, fmt.Sprintf("%026d", seq), seq, action)
		if allowed {
			if err != nil {
				t.Fatalf("registry rejected action %s", action)
			}
			return
		}
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "23514" || pgerr.ConstraintName != "audit_records_action_closed" {
			t.Fatalf("closed registry did not reject action %s", action)
		}
	}
	assertUp := func() {
		t.Helper()
		if _, err := provider.UpTo(ctx, 79); err != nil {
			t.Fatal("upgrade agent action registry")
		}
		if actions, validated := check(); validated || !slices.Equal(actions, wantUp) {
			t.Fatal("upgrade did not add exactly the three agent actions as NOT VALID")
		}
		for _, action := range newActions {
			insert(action, true)
		}
		insert("agent.approve", false)
	}
	assertUp()
	if _, err := provider.DownTo(ctx, 78); err != nil {
		t.Fatal("downgrade agent action registry")
	}
	if actions, validated := check(); validated || !slices.Equal(actions, previous) {
		t.Fatal("downgrade did not restore the previous registry as NOT VALID")
	}
	for _, action := range newActions {
		var history int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action = $1`, action).Scan(&history); err != nil || history != 1 {
			t.Fatal("downgrade lost agent action history")
		}
		insert(action, false)
	}
	for _, action := range previous {
		insert(action, true)
	}
	assertUp()
}
