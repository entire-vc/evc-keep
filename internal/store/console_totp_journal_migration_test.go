package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/jackc/pgx/v5/pgconn"
)

// 00077 adds the journal actions of the console second factor. It starts from
// a database where console AAL 76 has really been applied; its Down restores
// 76's closed list exactly: the history of the two actions stays (NOT VALID),
// new ones are refused, and every earlier action is still accepted.
func TestConsoleTOTPJournalMigration_PreservesAdoption(t *testing.T) {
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
	if _, err := provider.UpTo(ctx, 76); err != nil {
		t.Fatal("apply console AAL migration 76")
	}
	var original76 int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id=76 AND is_applied`).Scan(&original76); err != nil {
		t.Fatal("console AAL migration 76 is not applied")
	}
	const insert = `INSERT INTO audit_records
		(id, org_id, org_seq, ts, request_id, scope, actor_type, actor_id, actor_via, action, result_status, prev_hash, hash)
		VALUES ($1, 'migration-org', $2, now(), 'migration-request', 'org:migration-org', 'user', 'migration-admin', 'api', $3, 'ok', repeat('0',64), repeat('0',64))`
	seq := 0
	appendAction := func(action string) error {
		seq++
		_, err := db.ExecContext(ctx, insert, fmt.Sprintf("01J8ZZZZZZZZZZZZZZZZZZZ%03d", seq), seq, action)
		return err
	}
	// Actions of the earlier migrations: the console journal upgrade and
	// downgrade must keep accepting them at every step.
	previous := []string{"carrier.adopt.requested", "carrier.adopt.policy_decision", "carrier.adopt.result", "mesh.approvals_channel"}
	appendPrevious := func() {
		t.Helper()
		for _, action := range previous {
			if err := appendAction(action); err != nil {
				t.Fatalf("registry rejected %s: %v", action, err)
			}
		}
	}
	appendPrevious()
	if _, err := provider.UpTo(ctx, 77); err != nil {
		t.Fatal("upgrade console AAL 76 to console journal 77")
	}
	appendPrevious()
	if err := appendAction("carrier.retire"); err != nil {
		t.Fatal("console journal rejected carrier.retire")
	}
	for _, action := range []string{"identity.totp_enrolled", "identity.totp_reset"} {
		if err := appendAction(action); err != nil {
			t.Fatal("console journal rejected its action")
		}
	}
	if _, err := provider.DownTo(ctx, 76); err != nil {
		t.Fatal("downgrade console journal")
	}
	appendPrevious()
	var pgerr *pgconn.PgError
	if err := appendAction("identity.totp_enrolled"); !errors.As(err, &pgerr) || pgerr.Code != "23514" || pgerr.ConstraintName != "audit_records_action_closed" {
		t.Fatal("downgraded registry did not refuse a new console journal action")
	}
	if err := appendAction("identity.session_aal_raised"); err != nil {
		t.Fatal("downgraded registry rejected the preceding console action")
	}
	// carrier.retire (00075) sits in 76's list: the journal Down must keep it.
	if err := appendAction("carrier.retire"); err != nil {
		t.Fatal("downgraded registry rejected carrier.retire")
	}
	var retained76 int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id=76 AND is_applied`).Scan(&retained76); err != nil || retained76 != original76 {
		t.Fatal("console journal downgrade replaced applied migration 76")
	}
	if _, err := provider.UpTo(ctx, 77); err != nil {
		t.Fatal("restore console journal after downgrade")
	}
	for _, version := range []int64{76, 75, 64} {
		if _, err := provider.DownTo(ctx, version); err != nil {
			t.Fatalf("downgrade to %d: %v", version, err)
		}
		appendPrevious()
	}
	var previousCount, consoleCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action LIKE 'carrier.adopt.%' OR action = 'mesh.approvals_channel'`).Scan(&previousCount); err != nil || previousCount != 24 {
		t.Fatal("console migration path lost earlier journal history")
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action IN ('identity.totp_enrolled','identity.totp_reset','identity.session_aal_raised')`).Scan(&consoleCount); err != nil || consoleCount != 3 {
		t.Fatal("console downgrade lost journal history")
	}
}
