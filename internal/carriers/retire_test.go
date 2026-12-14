package carriers

import (
	"errors"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/entire-vc/evc-keep/internal/testutil/pgscratch"
	"github.com/google/uuid"
)

func (f fixture) state(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var s string
	must(t, f.pool.QueryRow(ctx, `SELECT state||'|'||updated_at::text||'|'||coalesce(retired_at::text,'') FROM carriers WHERE id=$1`, id).Scan(&s))
	return s
}

func (f fixture) retire(id uuid.UUID, rid string, actor audit.Actor) (RetireResult, error) {
	return NewRetirer(f.pool, audit.NewJournal(f.pool)).Retire(ctx, RetireRequest{OrgID: f.org, SecretID: f.id, CarrierID: id, RequestID: rid, Actor: actor})
}

var retireAdmin = audit.Actor{Type: audit.ActorUser, ID: uuid.NewString(), Via: audit.ViaAPI}

// TestRetireRefusesEveryNonHuman: an agent, a service and a user acting for
// a sponsor are each the ErrNotFound of an absent carrier, and the row stays.
func TestRetireRefusesEveryNonHuman(t *testing.T) {
	f := setup(t)
	c := register(t, f)
	before := f.state(t, c.ID)
	for name, actor := range map[string]audit.Actor{
		"agent":     {Type: audit.ActorAgent, ID: uuid.NewString(), SponsorID: uuid.NewString(), Via: audit.ViaAPI},
		"service":   {Type: audit.ActorService, ID: uuid.NewString(), Via: audit.ViaAPI},
		"sponsored": {Type: audit.ActorUser, ID: uuid.NewString(), SponsorID: uuid.NewString(), Via: audit.ViaAPI},
		"anonymous": {Type: audit.ActorUser, Via: audit.ViaAPI},
	} {
		if _, err := f.retire(c.ID, "retire-nonhuman", actor); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s retired or distinguishable: %v", name, err)
		}
	}
	if f.state(t, c.ID) != before {
		t.Fatal("a refused retire changed the carrier")
	}
	// Positive control: the same carrier is retirable by a human.
	if res, err := f.retire(c.ID, "retire-human", retireAdmin); err != nil || res.State != Retired {
		t.Fatalf("human retire: %+v %v", res, err)
	}
}

// TestRetiredCarrierLeavesManagement: a retired carrier is out of List, in
// ListIncludingRetired with its time, untouched by verify marks, retired
// again idempotently, and only a registration on evidence requested after
// the retire revives it.
func TestRetiredCarrierLeavesManagement(t *testing.T) {
	f := setup(t)
	c := register(t, f)
	for _, foreign := range []uuid.UUID{f.other} {
		if _, err := NewRetirer(f.pool, audit.NewJournal(f.pool)).Retire(ctx, RetireRequest{OrgID: foreign, SecretID: f.id, CarrierID: c.ID, RequestID: "retire-foreign", Actor: retireAdmin}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("foreign org retire: %v", err)
		}
	}
	// Positive control: before the retire the secret's summary counts it.
	sum, err := f.repo.Summary(ctx, f.org)
	must(t, err)
	if sum[f.id].Total != 1 {
		t.Fatalf("summary before retire: %+v", sum)
	}
	if _, err = f.retire(c.ID, "retire-1", retireAdmin); err != nil {
		t.Fatal(err)
	}
	retired := f.state(t, c.ID)
	if sum, err = f.repo.Summary(ctx, f.org); err != nil || sum[f.id].Total != 0 {
		t.Fatalf("summary counts a retired carrier: %+v %v", sum, err)
	}
	if res, err := f.retire(c.ID, "retire-2", retireAdmin); err != nil || res.State != Retired || f.state(t, c.ID) != retired {
		t.Fatalf("repeat: %+v %v", res, err)
	}
	got, err := f.repo.List(ctx, f.org, f.id)
	must(t, err)
	if len(got) != 0 {
		t.Fatalf("List shows a retired carrier: %+v", got)
	}
	got, err = f.repo.ListIncludingRetired(ctx, f.org, f.id)
	must(t, err)
	if len(got) != 1 || got[0].State != Retired || got[0].RetiredAt == nil {
		t.Fatalf("ListIncludingRetired: %+v", got)
	}
	for name, op := range map[string]func() error{
		"ok":      func() error { return f.repo.MarkOK(ctx, f.org, c.ID, f.fp) },
		"stale":   func() error { return f.repo.MarkStale(ctx, f.org, c.ID, f.fp) },
		"unknown": func() error { return f.repo.MarkUnknown(ctx, f.org, c.ID) },
	} {
		if err := op(); !errors.Is(err, ErrNotFound) {
			t.Errorf("mark %s on a retired carrier: %v", name, err)
		}
	}
	if f.state(t, c.ID) != retired {
		t.Fatal("a verify mark revived a retired carrier")
	}
	var n int
	must(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_records WHERE org_id=$1 AND action='carrier.retire'`, f.org).Scan(&n))
	if n != 1 {
		t.Fatalf("carrier.retire records: %d", n)
	}
	if _, err = f.repo.Register(ctx, f.org, f.in); !errors.Is(err, ErrDeployment) || f.state(t, c.ID) != retired {
		t.Fatalf("a registration on evidence older than the retire revived the carrier: %v", err)
	}
	in := f.in
	must(t, f.pool.QueryRow(ctx, `SELECT retired_at + interval '1 second' FROM carriers WHERE id=$1`, c.ID).Scan(&in.EvidenceAt))
	again, err := f.repo.Register(ctx, f.org, in)
	must(t, err)
	if again.ID != c.ID || again.State != Registered || again.RetiredAt != nil {
		t.Fatalf("a deployment after the retire did not revive the carrier: %+v", again)
	}
}

// TestRetireMigrationDowngradeKeepsCarriers: up→down→up keeps every carrier;
// a downgrade with a retired carrier is refused and changes nothing.
func TestRetireMigrationDowngradeKeepsCarriers(t *testing.T) {
	db, err := store.OpenMigrationDB(ctx, pgscratch.New(t, nil))
	must(t, err)
	t.Cleanup(func() { _ = db.Close() })
	p, err := store.NewProvider(db)
	must(t, err)
	_, err = p.Up(ctx)
	must(t, err)
	org, sid, sec, carrier := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	_, err = db.ExecContext(ctx, `INSERT INTO organizations(id,name) VALUES ($1,'retire-migration')`, org)
	must(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO stores(id,org_id,provider,name,owner_scope_level,owner_scope_id) VALUES ($1,$2,'builtin','test','org',$2)`, sid, org)
	must(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO secrets(id,org_id,scope_level,scope_id,name,class,type,store_id,provider_ref) VALUES ($1,$2,'org',$2,'MIG','test','password',$3,'test/mig')`, sec, org, sid)
	must(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO secret_versions(id,org_id,secret_id,provider_version,fingerprint,length) VALUES ($1,$2,$3,'v1','kfp1:k1:abcdefghijklmnop',12)`, uuid.New(), org, sec)
	must(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO carriers(id,org_id,secret_id,version,host,target_kind,target_path,last_fp,state)
	 VALUES ($1,$2,$3,'v1','mig-host','env-file','/srv/mig.env','kfp1:k1:abcdefghijklmnop','registered')`, carrier, org, sec)
	must(t, err)
	has := func() bool {
		var present bool
		must(t, db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='carriers' AND column_name='retired_at')`).Scan(&present))
		return present
	}
	count := func() int {
		var n int
		must(t, db.QueryRowContext(ctx, `SELECT count(*) FROM carriers WHERE id=$1 AND state='registered'`, carrier).Scan(&n))
		return n
	}
	_, err = p.DownTo(ctx, 74)
	must(t, err)
	if has() || count() != 1 {
		t.Fatal("downgrade kept the retire column or lost the carrier")
	}
	_, err = p.Up(ctx)
	must(t, err)
	if !has() || count() != 1 {
		t.Fatal("upgrade did not restore the retire column or lost the carrier")
	}
	if _, err = db.ExecContext(ctx, `UPDATE carriers SET state='retired' WHERE id=$1`, carrier); err == nil {
		t.Fatal("a retired carrier without retired_at was accepted")
	}
	_, err = db.ExecContext(ctx, `UPDATE carriers SET state='retired',retired_at=now() WHERE id=$1`, carrier)
	must(t, err)
	// The older CHECKs would refuse too; the guard's own message proves the
	// refusal is deliberate and not an accident of constraint order.
	const retained = "retired carriers and retire approvals must be retained"
	if _, err = p.DownTo(ctx, 74); err == nil || !strings.Contains(err.Error(), retained) {
		t.Fatalf("downgrade with a retired carrier was not refused by the guard: %v", err)
	}
	var state string
	must(t, db.QueryRowContext(ctx, `SELECT state FROM carriers WHERE id=$1`, carrier).Scan(&state))
	if !has() || state != "retired" {
		t.Fatalf("refused downgrade changed the schema or the carrier: %s", state)
	}
	// A retire approval alone (the carrier itself not retired) also holds the
	// downgrade: dropping it would erase who asked and who decided.
	_, err = db.ExecContext(ctx, `UPDATE carriers SET state='registered',retired_at=NULL WHERE id=$1`, carrier)
	must(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO approval_requests(id,org_id,retire_carrier_id,retire_secret_id,retire_request_id,binding_hash,target_key,requester_type,requester_id,requester_via)
	 VALUES ($1,$2,$3,$4,'mig-retire-1',$5,$5,'user',$6,'api')`, uuid.New(), org, carrier, sec, make([]byte, 32), uuid.NewString())
	must(t, err)
	if _, err = p.DownTo(ctx, 74); err == nil || !strings.Contains(err.Error(), retained) {
		t.Fatalf("downgrade with a retire approval was not refused by the guard: %v", err)
	}
	if !has() {
		t.Fatal("refused downgrade changed the schema")
	}
}
