package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/jackc/pgx/v5/pgconn"
)

// Exercise both a new installation and an installation that has actually
// applied published migration 64 or 77 before the OIDC migration arrives. The
// latter must never depend on allowing missing migrations below that version.
func TestConsoleOIDCMigration(t *testing.T) {
	for _, upgrade := range []int64{0, 64, 77} {
		name := "fresh"
		if upgrade != 0 {
			name = fmt.Sprintf("upgrade_from_%d", upgrade)
		}
		t.Run(name, func(t *testing.T) {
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
			seq := 0
			insert := func(action string) error {
				seq++
				_, err := db.ExecContext(ctx, `INSERT INTO audit_records
					(id, org_id, org_seq, ts, request_id, scope, actor_type, actor_id, actor_via, action, result_status, prev_hash, hash)
					VALUES ($1, 'migration-org', $2, now(), 'migration-request', 'org:migration-org', 'user', 'migration-admin', 'api', $3, 'ok', repeat('0',64), repeat('0',64))`,
					fmt.Sprintf("01J8ZZZZZZZZZZZZZZZZZZY%03d", seq), seq, action)
				return err
			}
			adoption := []string{"carrier.adopt.requested", "carrier.adopt.policy_decision", "carrier.adopt.result", "mesh.approvals_channel"}
			acceptAdoption := func() {
				t.Helper()
				for _, action := range adoption {
					if err := insert(action); err != nil {
						var pgerr *pgconn.PgError
						constraint := ""
						if errors.As(err, &pgerr) {
							constraint = pgerr.ConstraintName
						}
						t.Fatalf("registry rejected existing action %s (constraint %q)", action, constraint)
					}
				}
			}
			if upgrade != 0 {
				if _, err := provider.UpTo(ctx, upgrade); err != nil {
					t.Fatal("apply published migration baseline")
				}
				status, err := CheckSchema(ctx, provider)
				if err != nil || status.Current != upgrade {
					t.Fatal("published schema baseline positive control missing")
				}
				var obsolete int
				if err := db.QueryRowContext(ctx, `SELECT count(*) FROM goose_db_version WHERE is_applied AND (version_id BETWEEN 55 AND 58 OR version_id BETWEEN 60 AND 63)`).Scan(&obsolete); err != nil || obsolete != 0 {
					t.Fatal("reserved migration gaps 55-58 and 60-63 were filled")
				}
				acceptAdoption()
			}
			if _, err := provider.UpTo(ctx, 78); err != nil {
				t.Fatal("apply console OIDC migration")
			}
			status, err := CheckSchema(ctx, provider)
			if err != nil || status.Current != 78 {
				t.Fatal("console OIDC schema 78 positive control missing")
			}
			acceptAdoption()
			if err := insert("carrier.retire"); err != nil {
				t.Fatal("OIDC migration removed carrier retirement action")
			}
			if err := insert("org.console_oidc.changed"); err != nil {
				t.Fatal("OIDC audit action refused")
			}
			const org = "00000000-0000-7000-8000-000000000001"
			if _, err := db.ExecContext(ctx, `INSERT INTO organizations (id,name) VALUES ($1,'migration test')`, org); err != nil {
				t.Fatal("seed organization")
			}
			var enabled, tokenLogin bool
			if err := db.QueryRowContext(ctx, `SELECT console_oidc_enabled, console_token_login FROM organizations WHERE id=$1`, org).Scan(&enabled, &tokenLogin); err != nil || enabled || !tokenLogin {
				t.Fatal("migration changed default login policy")
			}
			if _, err := db.ExecContext(ctx, `INSERT INTO console_sessions
				(id_hash,org_id,kind,principal_id,csrf,expires_at,auth_method,oidc_issuer,oidc_client_id,oidc_subject_scheme,oidc_subject_ref)
				VALUES (decode(repeat('ab',32),'hex'),$1,'u',$1,repeat('a',52),now()+interval '1 hour','oidc','https://idp.invalid','console-test','oidc','test-sub')`, org); err != nil {
				t.Fatal("seed OIDC session without a native token")
			}
			if _, err := provider.DownTo(ctx, 77); err != nil {
				t.Fatal("roll back OIDC migration to the applied 77")
			}
			var count int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM console_sessions`).Scan(&count); err != nil || count != 0 {
				t.Fatal("OIDC credential survived rollback")
			}
			var nullable string
			if err := db.QueryRowContext(ctx, `SELECT is_nullable FROM information_schema.columns WHERE table_schema='public' AND table_name='console_sessions' AND column_name='token_hash'`).Scan(&nullable); err != nil || nullable != "NO" {
				t.Fatal("rollback did not restore the native token requirement")
			}
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND ((table_name='organizations' AND column_name='console_oidc_enabled') OR (table_name='console_sessions' AND column_name='auth_method'))`).Scan(&count); err != nil || count != 0 {
				t.Fatal("rollback retained OIDC configuration columns")
			}
			acceptAdoption()
			if err := insert("carrier.retire"); err != nil {
				t.Fatal("OIDC rollback removed carrier retirement action")
			}
			if err := insert("identity.totp_enrolled"); err != nil {
				t.Fatal("OIDC rollback removed the preceding second-factor action")
			}
			var pgerr *pgconn.PgError
			if err := insert("org.console_oidc.changed"); !errors.As(err, &pgerr) || pgerr.Code != "23514" || pgerr.ConstraintName != "audit_records_action_closed" {
				t.Fatal("rolled-back registry accepted a new OIDC action")
			}
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action='org.console_oidc.changed'`).Scan(&count); err != nil || count != 1 {
				t.Fatal("rollback removed OIDC audit history")
			}
			// Reapplying 78 must accept retained OIDC history. Then walk the
			// complete console rollback while preserving adoption and history.
			if _, err := provider.UpTo(ctx, 78); err != nil {
				t.Fatal("reapply OIDC migration with retained history")
			}
			if _, err := provider.DownTo(ctx, 64); err != nil {
				t.Fatal("roll back console stack to published schema 64")
			}
			acceptAdoption()
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE action IN ('org.console_oidc.changed','identity.totp_enrolled')`).Scan(&count); err != nil || count != 2 {
				t.Fatal("console rollback to 64 removed audit history")
			}
		})
	}
}
