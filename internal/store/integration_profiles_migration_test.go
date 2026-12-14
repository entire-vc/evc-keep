package store

import (
	"fmt"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/google/uuid"
)

func TestBBPluginProfileMigration(t *testing.T) {
	ctx := pgscratch.Context(t)
	db, err := OpenMigrationDB(ctx, pgscratch.New(t, nil))
	if err != nil {
		t.Fatal("open migration DB")
	}
	defer func() { _ = db.Close() }()
	p, err := NewProvider(db)
	if err != nil {
		t.Fatal("create provider")
	}
	if _, err = p.UpTo(ctx, 81); err != nil {
		t.Fatal("upgrade profiles")
	}
	org, user, agent, profileToken, legacyToken, mismatchedToken := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES($1,'migration')`, []any{org}},
		{`INSERT INTO users(id,org_id,email) VALUES($1,$2,'test@example.test')`, []any{user, org}},
		{`INSERT INTO agents(id,org_id,sponsor_user_id,name,integration_profile) VALUES($1,$2,$3,'bb-plugin:test','bb-plugin')`, []any{agent, org, user}},
		{`INSERT INTO tokens(id,org_id,kind,principal_id,token_hash,last4,scope,integration_profile) VALUES($1,$2,'a',$3,decode(repeat('01',32),'hex'),'test',$4,'bb-plugin')`, []any{profileToken, org, agent, "org:" + org.String()}},
		{`INSERT INTO tokens(id,org_id,kind,principal_id,token_hash,last4,scope) VALUES($1,$2,'u',$3,decode(repeat('02',32),'hex'),'test',$4)`, []any{legacyToken, org, user, "org:" + org.String()}},
		{`INSERT INTO tokens(id,org_id,kind,principal_id,token_hash,last4,scope) VALUES($1,$2,'a',$3,decode(repeat('03',32),'hex'),'test',$4)`, []any{mismatchedToken, org, agent, "org:" + org.String()}},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatal("migration fixture")
		}
	}
	seq := 0
	insertVia := func(via string, allowed bool) {
		t.Helper()
		seq++
		_, err := db.ExecContext(ctx, `INSERT INTO audit_records(id,org_id,org_seq,ts,request_id,scope,actor_type,actor_id,actor_via,action,result_status,prev_hash,hash) VALUES($1,'migration-org',$2,now(),'migration-request','org:migration-org','agent','integration',$3,'deploy.requested','ok',repeat('0',64),repeat('0',64))`, fmt.Sprintf("%026d", seq), seq, via)
		if (err == nil) != allowed {
			t.Fatal("audit provenance registry wrong")
		}
	}
	insertVia("bb-plugin", true)
	insertVia("unknown", false)
	for _, sql := range []string{
		`UPDATE agents SET integration_profile='unknown' WHERE id=$1`,
		`UPDATE tokens SET integration_profile='unknown' WHERE principal_id=$1`,
	} {
		if _, err := db.ExecContext(ctx, sql, agent); err == nil {
			t.Fatal("profile registry open")
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE tokens SET integration_profile='bb-plugin' WHERE id=$1`, legacyToken); err == nil {
		t.Fatal("profile attached to human token")
	}
	if _, err = p.DownTo(ctx, 80); err != nil {
		t.Fatal("downgrade profiles")
	}
	var revoked, legacyLive bool
	if db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM tokens WHERE id=$1`, profileToken).Scan(&revoked) != nil || !revoked {
		t.Fatal("downgrade widened integration token")
	}
	if db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM tokens WHERE id=$1`, mismatchedToken).Scan(&revoked) != nil || !revoked {
		t.Fatal("downgrade widened an unmarked token of the integration agent")
	}
	if db.QueryRowContext(ctx, `SELECT revoked_at IS NULL FROM tokens WHERE id=$1`, legacyToken).Scan(&legacyLive) != nil || !legacyLive {
		t.Fatal("downgrade changed legacy credential")
	}
	var history int
	if db.QueryRowContext(ctx, `SELECT count(*) FROM audit_records WHERE actor_via='bb-plugin'`).Scan(&history) != nil || history != 1 {
		t.Fatal("downgrade lost provenance history")
	}
	insertVia("bb-plugin", false)
	insertVia("api", true)
	if _, err = p.UpTo(ctx, 81); err != nil {
		t.Fatal("re-upgrade profiles")
	}
	insertVia("bb-plugin", true)
}
