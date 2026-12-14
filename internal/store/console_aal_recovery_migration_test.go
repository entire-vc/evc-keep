package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/jackc/pgx/v5/pgconn"
)

// 00076 adds the session level, recovery code hashes, the organization's
// console 2FA setting, the enrollment window and their journal actions. The
// setting is off by default; the downgrade removes the new tables and
// columns, keeps the journal history of the new actions and refuses new
// records of them; the upgrade works again.
func TestConsoleAALRecoveryMigration_DowngradeShown(t *testing.T) {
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
	// Start from a database where approvals channel 64 has really been
	// applied, then everything up to carrier retire 75: the console migration
	// must work without enabling out-of-order migrations and must keep the
	// actions 75 added.
	if _, err := provider.UpTo(ctx, 64); err != nil {
		t.Fatal("migrate to approvals channel 64")
	}
	var channelVersionID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id=64 AND is_applied`).Scan(&channelVersionID); err != nil {
		t.Fatal("approvals channel migration 64 is not applied")
	}
	const insert = `INSERT INTO audit_records
		(id, org_id, org_seq, ts, request_id, scope, actor_type, actor_id, actor_via, action, result_status, prev_hash, hash)
		VALUES ($1, 'migration-org', $2, now(), 'migration-request', 'org:migration-org', 'user', 'migration-admin', 'api', $3, 'ok', repeat('0',64), repeat('0',64))`
	// Actions of the earlier migrations: the console upgrade and downgrade
	// must keep accepting them at every step.
	previousActions := []string{"carrier.adopt.requested", "carrier.adopt.policy_decision", "carrier.adopt.result", "mesh.approvals_channel"}
	insertPrevious := func(first int) {
		t.Helper()
		for i, action := range previousActions {
			seq := first + i
			if _, err := db.ExecContext(ctx, insert, fmt.Sprintf("01J8ZZZZZZZZZZZZZZZZZZZ%03d", seq), seq, action); err != nil {
				t.Fatalf("registry rejected %s: %v", action, err)
			}
		}
	}
	// carrier.retire exists only from 75 on: every step from there must keep
	// accepting it.
	insertRetire := func(seq int) {
		t.Helper()
		if _, err := db.ExecContext(ctx, insert, fmt.Sprintf("01J8ZZZZZZZZZZZZZZZZZZZR%02d", seq), seq, "carrier.retire"); err != nil {
			t.Fatalf("registry rejected carrier.retire: %v", err)
		}
	}
	insertPrevious(5)
	if _, err := provider.UpTo(ctx, 75); err != nil {
		t.Fatal("upgrade approvals channel 64 to carrier retire 75")
	}
	var retireVersionID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id=75 AND is_applied`).Scan(&retireVersionID); err != nil {
		t.Fatal("carrier retire migration 75 is not applied")
	}
	insertPrevious(9)
	insertRetire(30)
	if _, err := provider.UpTo(ctx, 76); err != nil {
		t.Fatal("upgrade carrier retire 75 to console AAL 76")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO organizations (id, name) VALUES ('00000000-0000-7000-8000-000000000001', 'm')`); err != nil {
		t.Fatal("seed organization")
	}
	var require bool
	if err := db.QueryRowContext(ctx, `SELECT console_require_2fa FROM organizations`).Scan(&require); err != nil || require {
		t.Fatal("console_require_2fa is not off by default")
	}
	var aalDefault string
	if err := db.QueryRowContext(ctx, `SELECT column_default FROM information_schema.columns
		WHERE table_name='console_sessions' AND column_name='aal'`).Scan(&aalDefault); err != nil || aalDefault != "1" {
		t.Fatalf("console_sessions.aal default is %q, want 1", aalDefault)
	}
	if _, err := db.ExecContext(ctx, insert, "01J8ZZZZZZZZZZZZZZZZZZZZZA", 1, "identity.recovery_code_used"); err != nil {
		t.Fatal("new migration rejected identity.recovery_code_used")
	}
	insertPrevious(13)
	insertRetire(31)
	if _, err := provider.DownTo(ctx, 75); err != nil {
		t.Fatalf("downgrade failed: %v", err)
	}
	for _, q := range []string{
		`SELECT 1 FROM recovery_codes`,
		`SELECT 1 FROM console_enroll_windows`,
		`SELECT console_require_2fa FROM organizations`,
		`SELECT aal FROM console_sessions`,
	} {
		if _, err := db.ExecContext(ctx, q); err == nil {
			t.Fatalf("downgrade left %q working", q)
		}
	}
	var history int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action = 'identity.recovery_code_used'`).Scan(&history); err != nil || history != 1 {
		t.Fatal("downgrade lost identity.recovery_code_used history")
	}
	_, err = db.ExecContext(ctx, insert, "01J8ZZZZZZZZZZZZZZZZZZZZZB", 2, "org.console_require_2fa.changed")
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "23514" || pgerr.ConstraintName != "audit_records_action_closed" {
		t.Fatal("downgraded registry did not reject a new org.console_require_2fa.changed record")
	}
	if _, err := db.ExecContext(ctx, insert, "01J8ZZZZZZZZZZZZZZZZZZZZZC", 3, "carrier.discover"); err != nil {
		t.Fatal("downgraded registry rejected the previous action")
	}
	insertPrevious(17)
	insertRetire(32)
	var retainedRetireID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id=75 AND is_applied`).Scan(&retainedRetireID); err != nil || retainedRetireID != retireVersionID {
		t.Fatal("console AAL downgrade replaced applied migration 75")
	}
	// The downgrade stops at 75: re-applying 75 would validate its CHECK
	// against the console history this migration's Down keeps.
	var previousHistory int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action LIKE 'carrier.adopt.%' OR action = 'mesh.approvals_channel'`).Scan(&previousHistory); err != nil || previousHistory != 16 {
		t.Fatal("console upgrades or downgrades lost earlier journal history")
	}
	var retainedChannelID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM goose_db_version WHERE version_id=64 AND is_applied`).Scan(&retainedChannelID); err != nil || retainedChannelID != channelVersionID {
		t.Fatal("console upgrades or downgrades replaced applied migration 64")
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action = 'carrier.retire'`).Scan(&previousHistory); err != nil || previousHistory != 3 {
		t.Fatal("console upgrade or downgrade lost carrier.retire history")
	}
	if _, err := provider.UpTo(ctx, 76); err != nil {
		t.Fatal("upgrade after the downgrade failed")
	}
	insertRetire(33)
	if _, err := db.ExecContext(ctx, insert, "01J8ZZZZZZZZZZZZZZZZZZZZZD", 4, "identity.session_aal_raised"); err != nil {
		t.Fatal("upgraded registry rejected identity.session_aal_raised")
	}
	if err := db.QueryRowContext(ctx, `SELECT console_require_2fa FROM organizations`).Scan(&require); err != nil || require {
		t.Fatal("console_require_2fa is not off after the upgrade")
	}
}
