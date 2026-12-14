package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func TestConsoleAlertsRequiresAAL2EvenWhenOrgDoesNot(t *testing.T) {
	f := newTwoFAFixture(t)
	low, _ := f.signIn(f.adminTok)
	page := f.req(http.MethodGet, "/console/alerts", low, nil, nil)
	if page.Code != http.StatusSeeOther || page.Header().Get("Location") != "/console/login/2fa" {
		t.Fatalf("AAL1 alerts page returned HTTP %d", page.Code)
	}
	data := f.req(http.MethodGet, "/console/alerts/channels", low, nil, nil)
	post := f.post("/console/alerts/channels/webhook/test", low, nil)
	if data.Code != http.StatusForbidden || post.Code != http.StatusForbidden {
		t.Fatalf("AAL1 alerts GET returned HTTP %d, POST returned HTTP %d", data.Code, post.Code)
	}
}

func TestIncidentConsoleScopeAALAndAudit(t *testing.T) {
	f := newTwoFAFixture(t)
	store := f.mustStore("default", tenancy.Org(f.org.ID))
	ref, err := f.cat.CreateRef(f.ctx, catalog.CreateRefInput{
		Org: f.org.ID, Scope: tenancy.Org(f.org.ID), Name: "db-password", Class: "credential",
		Type: "generic", ProviderRef: "builtin://default/db-password", StoreID: store.ID,
	})
	if err != nil {
		t.Fatal("seed secret reference")
	}
	if _, err := f.cat.AddVersion(f.ctx, f.org.ID, ref.ID, "7", carrierVersionFP, 12); err != nil {
		t.Fatal("seed secret version")
	}
	detector := canary.New()
	carrier := uuid.New()
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO carriers
		(id,org_id,secret_id,version,host,target_kind,target_path,last_fp,state)
		VALUES($1,$2,$3,'7','carrier.example.test','env-file',$4,$5,'registered')`,
		carrier, f.org.ID, ref.ID, "/srv/"+detector.Value(1), carrierVersionFP); err != nil {
		t.Fatal("seed carrier")
	}
	repo := rotation.NewIncidentRepo(f.pool, audit.NewJournal(f.pool))
	add := func(org, secret uuid.UUID, carrierIDs ...string) rotation.ActiveIncident {
		t.Helper()
		run := uuid.New()
		rec := rotation.IncidentRecord{Ref: rotation.Ref{OrgID: org, SecretID: secret}, RunID: run,
			Class: rotation.ClassDeployFailed, Carriers: carrierIDs}
		if added, err := repo.RecordOpen(f.ctx, rec); err != nil || !added {
			t.Fatal("record incident")
		}
		if added, err := repo.RecordOpen(f.ctx, rec); err != nil || added {
			t.Fatal("duplicate open changed the incident")
		}
		items, err := repo.ListActive(f.ctx, org, &run, 25, 0)
		if err != nil || len(items) != 1 {
			t.Fatal("load active incident")
		}
		return items[0]
	}
	item := add(f.org.ID, ref.ID, carrier.String())
	foreign := add(seedOrg(t, f.pool), uuid.New())
	path := "/console/incidents/" + item.ID.String()
	low, _ := f.signIn(f.adminTok)
	if rec := f.post(path+"/close", low, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("AAL1 close returned HTTP %d", rec.Code)
	}
	page := func(session *consoleSession, suffix string) string {
		t.Helper()
		rec := f.req(http.MethodGet, "/console/incidents"+suffix, session, nil, nil)
		if rec.Code != http.StatusOK || detector.In(rec.Body.String()) || detector.In(f.logbuf.String()) {
			t.Fatalf("incident view failed or leaked carrier target, HTTP %d", rec.Code)
		}
		return rec.Body.String()
	}
	body := page(low, "")
	for _, expected := range []string{item.RunID.String(), carrier.String(), "carrier.example.test", "unconfirmed"} {
		if !strings.Contains(body, expected) {
			t.Fatal("incident response is missing run or carrier metadata")
		}
	}
	if strings.Contains(body, foreign.RunID.String()) || strings.Contains(body, path+"/close") {
		t.Fatal("response contains a foreign incident or AAL2 control")
	}
	f.enroll(low)
	login, _ := f.signIn(f.adminTok)
	if rec := f.req(http.MethodGet, "/console/incidents", login, nil, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != consoleSecondStep {
		t.Fatalf("incident view for session awaiting required second factor returned HTTP %d", rec.Code)
	}
	f.totp.nextCode("111111")
	high := f.raise(login, url.Values{"code": {f.totp.code}})
	if rec := f.post(path+"/close", high, url.Values{"csrf": {"invalid"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("close without valid CSRF returned HTTP %d", rec.Code)
	}
	if rec := f.post("/console/incidents/"+foreign.ID.String()+"/close", high, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-org close returned HTTP %d", rec.Code)
	}
	if rec := f.post(path+"/acknowledge", high, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("AAL2 acknowledgment returned HTTP %d", rec.Code)
	}
	if !strings.Contains(page(high, "?run="+item.RunID.String()), "Acknowledged") {
		t.Fatal("acknowledgment is missing from filtered incident view")
	}
	if rec := f.post(path+"/close", high, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("AAL2 close returned HTTP %d", rec.Code)
	}
	if strings.Contains(page(high, ""), item.RunID.String()) {
		t.Fatal("closed incident is still active")
	}
	if rec := f.post(path+"/close", high, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("repeated close returned HTTP %d", rec.Code)
	}
	for _, action := range []audit.Action{audit.ActionRotationIncidentAcknowledged, audit.ActionRotationIncidentClosed} {
		var n int
		err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_records
			WHERE org_id=$1 AND actor_id=$2 AND actor_via='console' AND target_path=$3 AND action=$4`,
			f.org.ID.String(), f.admin.ID.String(), path, string(action)).Scan(&n)
		if err != nil || n != 1 {
			t.Fatalf("expected one scoped audit record for %s", action)
		}
	}
	result, err := audit.Verify(f.ctx, f.pool, f.org.ID.String())
	if err != nil || !result.OK {
		t.Fatal("incident decisions broke the audit chain")
	}
	t.Log("AAL1 close 403; AAL2 acknowledgment and close 303; foreign and repeated close 404; valid audit chain")
}
