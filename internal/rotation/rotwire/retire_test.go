package rotwire

import (
	"context"
	"errors"
	"testing"

	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestRotationSkipsRetiredCarriers: the carriers a rotation lays the new
// version into are the managed ones; a retired carrier is not in the list,
// and one retired mid-run is refused instead of deployed to.
func TestRotationSkipsRetiredCarriers(t *testing.T) {
	ctx := context.Background()
	dsn := pgscratch.New(t, nil)
	db, err := store.OpenMigrationDB(ctx, dsn)
	if err != nil {
		t.Fatal("open migration database")
	}
	p, err := store.NewProvider(db)
	if err != nil {
		t.Fatal("open migrations")
	}
	if _, err = p.Up(ctx); err != nil {
		t.Fatal("migrate")
	}
	_ = db.Close()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("open pool")
	}
	t.Cleanup(pool.Close)
	org, sid, sec := uuid.New(), uuid.New(), uuid.New()
	live, retired, late := uuid.New(), uuid.New(), uuid.New()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1,'rotation-retire')`, []any{org}},
		{`INSERT INTO stores(id,org_id,provider,name,owner_scope_level,owner_scope_id) VALUES ($1,$2,'builtin','test','org',$2)`, []any{sid, org}},
		{`INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref) VALUES ($1,$2,'org',$2,'ROT','test','password',$3,'test/rot')`, []any{sec, org, sid}},
		{`INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES ($1,$2,$3,'v1','kfp1:k1:abcdefghijklmnop',12)`, []any{uuid.New(), org, sec}},
	} {
		if _, err = pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	for i, id := range []uuid.UUID{live, retired, late} {
		if _, err = pool.Exec(ctx, `INSERT INTO carriers(id,org_id,secret_id,version,host,target_kind,target_path,last_fp,state)
		 VALUES ($1,$2,$3,'v1','rot-host','env-file',$4,'kfp1:k1:abcdefghijklmnop','registered')`, id, org, sec, "/srv/rot-"+string(rune('a'+i))+".env"); err != nil {
			t.Fatalf("insert carrier: %v", err)
		}
	}
	retire := func(id uuid.UUID) {
		if _, err := pool.Exec(ctx, `UPDATE carriers SET state='retired',retired_at=now() WHERE id=$1`, id); err != nil {
			t.Fatalf("retire: %v", err)
		}
	}
	retire(retired)
	svc := carriers.NewService(pool)
	ref := rotation.Ref{OrgID: org, SecretID: sec}
	list, err := Lister{Source: svc}.List(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range list {
		got[c.ID] = true
	}
	if len(got) != 2 || !got[live.String()] || !got[late.String()] || got[retired.String()] {
		t.Fatalf("rotation carriers: %v", got)
	}
	retire(late)
	d := &Deployer{Pool: pool, Carriers: svc}
	if _, err = d.carrier(ctx, ref, late.String()); !errors.Is(err, ErrRefused) {
		t.Fatalf("a carrier retired mid-run was not refused: %v", err)
	}
	if c, err := d.carrier(ctx, ref, live.String()); err != nil || c.ID != live {
		t.Fatalf("live carrier: %v", err)
	}
}
