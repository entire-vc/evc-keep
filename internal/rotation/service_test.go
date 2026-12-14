package rotation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A failed carrier leaves the run failed: the report names no version and no
// fingerprint, marks the carrier stale, and the old version is never revoked.
func TestServiceFailedCarrierActivatesNothing(t *testing.T) {
	x, f := newFx(t), newFakes(3)
	f.deployErr[cid(2)] = errors.New("boom")
	s := NewService(New(x.pool, f.deps())).WithJournal(audit.NewJournal(x.pool))
	id, err := startPlain(s, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	rep, err := s.Report(x.ctx, x.ref, id)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Failed || rep.Done || rep.Class != ClassDeployFailed || rep.Version != "" || rep.Fingerprint != "" {
		t.Fatalf("a failed run must activate nothing: %+v", rep)
	}
	if f.revokes != 0 {
		t.Fatalf("old version revoked %d times after a failed carrier", f.revokes)
	}
	states := map[string]CarrierStatus{}
	for _, c := range rep.Carriers {
		states[c.CarrierID] = c
	}
	if len(states) != 3 || states[cid(2)].State != CarrierStale || states[cid(2)].Phase != PhaseDeploy {
		t.Fatalf("carrier 2 must be stale in deploy: %+v", rep.Carriers)
	}
	// The failed carrier names its closed class; the others name none.
	if states[cid(2)].Class != ClassDeployFailed || states[cid(1)].Class != ClassNone || states[cid(3)].Class != ClassNone {
		t.Fatalf("per-carrier class: %+v", rep.Carriers)
	}
	// Carrier 1 took the layout but the run stopped before it was verified:
	// nothing is confirmed on the new version, so it is stale too.
	if c1 := states[cid(1)]; c1.State != CarrierStale || c1.Phase != PhaseVerify {
		t.Fatalf("carrier 1 must be stale in verify: %+v", c1)
	}
}

func TestServiceDoneReportsVersionAndFingerprint(t *testing.T) {
	x, f := newFx(t), newFakes(2)
	s := NewService(New(x.pool, f.deps())).WithJournal(audit.NewJournal(x.pool))
	id, err := startPlain(s, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	rep, err := s.Report(x.ctx, x.ref, id)
	if err != nil || !rep.Done || rep.Failed || rep.Version != "2" || rep.Fingerprint != fpNew || f.revokes != 1 {
		t.Fatalf("got %+v %v revokes=%d", rep, err, f.revokes)
	}
	for _, c := range rep.Carriers {
		if c.Phase != PhaseVerify || c.State != CarrierOK {
			t.Fatalf("a done run has every carrier verified: %+v", rep.Carriers)
		}
	}
}

// A run is visible only under its own secret and organization.
func TestServiceReportOfAnotherSecretIsUnavailable(t *testing.T) {
	x, f := newFx(t), newFakes(1)
	s := NewService(New(x.pool, f.deps())).WithJournal(audit.NewJournal(x.pool))
	id, err := startPlain(s, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	for name, ref := range map[string]Ref{
		"other secret": {OrgID: x.ref.OrgID, SecretID: uuid.New()},
		"other org":    {OrgID: uuid.New(), SecretID: x.ref.SecretID},
	} {
		if _, err := s.Report(x.ctx, ref, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: want ErrNotFound, got %v", name, err)
		}
	}
	if _, err := s.Report(x.ctx, x.ref, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown run: want ErrNotFound, got %v", err)
	}
}

// Start while a run of the secret is active is a conflict, not a second run.
func TestServiceStartWhileActiveConflicts(t *testing.T) {
	x, f := newFx(t), newFakes(1)
	f.gate = make(chan struct{})
	f.entered = make(chan struct{}, 1)
	s := NewService(New(x.pool, f.deps())).WithJournal(audit.NewJournal(x.pool))
	if _, err := startPlain(s, x.ctx, x.ref); err != nil {
		t.Fatal(err)
	}
	<-f.entered
	if _, err := startPlain(s, x.ctx, x.ref); !errors.Is(err, ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	close(f.gate)
	s.Wait()
}

// The canary goes into every collaborator's error text; the report never has it.
func TestServiceReportNeverHoldsTheValue(t *testing.T) {
	c := canary.New()
	v := c.Value(1)
	if !c.In("x"+v) || !c.In(strings.ToUpper(v)) {
		t.Fatal("canary detector is blind")
	}
	for name, setup := range map[string]func(*fakes){
		"deploy": func(f *fakes) { f.deployErr[cid(2)] = errors.New("deploy of " + v) },
		"verify": func(f *fakes) { f.verifyErr[cid(2)] = errors.New("read " + v) },
		"badfp":  func(f *fakes) { f.verifyFP[cid(2)] = v },
		"revoke": func(f *fakes) { f.revokeErr = errors.New("revoke " + v) },
	} {
		t.Run(name, func(t *testing.T) {
			x, f := newFx(t), newFakes(3)
			setup(f)
			s := NewService(New(x.pool, f.deps())).WithJournal(audit.NewJournal(x.pool))
			id, err := startPlain(s, x.ctx, x.ref)
			if err != nil {
				t.Fatal(err)
			}
			s.Wait()
			rep, err := s.Report(x.ctx, x.ref, id)
			if err != nil || len(rep.Carriers) == 0 {
				t.Fatalf("interception saw nothing: %v", err)
			}
			if dump := fmt.Sprintf("%+v %#v", rep, rep); c.In(dump) {
				t.Fatalf("canary reached the report (%d bytes inspected)", len(dump))
			}
		})
	}
}

type panickingVersions struct {
	*fakes
	text string
}

func (p panickingVersions) Prepare(context.Context, Ref, uuid.UUID) (Version, error) {
	panic(p.text)
}

// A collaborator that panics with the canary takes down neither the process
// nor the report; the report holds no canary.
func TestServicePanicInACollaboratorStopsOnlyTheRun(t *testing.T) {
	c := canary.New()
	v := c.Value(1)
	x, f := newFx(t), newFakes(1)
	d := f.deps()
	d.Versions = panickingVersions{f, "prepare of " + v}
	s := NewService(New(x.pool, d)).WithJournal(audit.NewJournal(x.pool))
	id, err := startPlain(s, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	rep, err := s.Report(x.ctx, x.ref, id)
	if err != nil || rep.Done {
		t.Fatalf("got %+v %v", rep, err)
	}
	if dump := fmt.Sprintf("%+v %#v", rep, rep); c.In(dump) {
		t.Fatalf("canary reached the report (%d bytes inspected)", len(dump))
	}
	// The run is terminal with a fixed class and the secret can be rotated again.
	if !rep.Failed || rep.Class != ClassInternalError {
		t.Fatalf("panicked run not failed with internal_error: %+v", rep)
	}
	if _, err := startPlain(s, x.ctx, x.ref); err != nil {
		t.Fatalf("next rotation blocked by the panicked run: %v", err)
	}
	s.Wait()
}

// A run another caller holds under a live lease is not failed from outside.
func TestFailAbandonedLeavesALeasedRunAlone(t *testing.T) {
	x := newFx(t)
	st := &store{pool: x.pool}
	id := uuid.New()
	if err := st.start(x.ctx, x.ref, id); err != nil {
		t.Fatal(err)
	}
	if _, err := st.claim(x.ctx, id, "owner", time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := st.failAbandoned(x.ctx, id, ClassInternalError, time.Now()); err != nil {
		t.Fatal(err)
	}
	if run, err := st.load(x.ctx, id); err != nil || run.State != StateNewVersion {
		t.Fatalf("leased run touched: %+v %v", run, err)
	}
}

// A finished run keeps its state, and a run whose lease has expired is failed.
func TestFailAbandonedKeepsFinishedAndAppliesExpiredLease(t *testing.T) {
	x, f := newFx(t), newFakes(1)
	st := &store{pool: x.pool}
	res, err := New(x.pool, f.deps()).Rotate(x.ctx, x.ref, Options{})
	if err != nil || res.State != StateDone {
		t.Fatalf("setup: %+v %v", res, err)
	}
	run, err := st.load(x.ctx, res.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.failAbandoned(x.ctx, run.ID, ClassInternalError, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.load(x.ctx, run.ID); got.State != StateDone || got.Class != ClassNone {
		t.Fatalf("done run overwritten: %+v", got)
	}

	id := uuid.New()
	if err := st.start(x.ctx, x.ref, id); err != nil {
		t.Fatal(err)
	}
	if _, err := st.claim(x.ctx, id, "gone", time.Now(), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := st.failAbandoned(x.ctx, id, ClassInternalError, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.load(x.ctx, id); got.State != StateFailed || got.Class != ClassInternalError {
		t.Fatalf("expired lease not failed: %+v", got)
	}
}

type panickingDeployer struct {
	*fakes
	text string
}

func (p panickingDeployer) Deploy(context.Context, Ref, uuid.UUID, Carrier, string) error {
	panic(p.text)
}

type panickingVerifier struct {
	*fakes
	text string
}

func (p panickingVerifier) Verify(context.Context, Ref, Carrier, string) (Report, error) {
	panic(p.text)
}

// A collaborator that panics runs on a worker goroutine or on the run's own:
// the process survives, the run is failed with a fixed class, and the canary
// is nowhere, neither in the report nor in anything the process prints.
// The scenario runs in a child process: with a recover removed the child dies,
// and a recover that prints the panic value writes to the runtime's stderr,
// which only a separate process lets the test read.
func TestServicePanicInACollaboratorStopsOnlyTheRunAndPrintsNothing(t *testing.T) {
	if os.Getenv("KEEP_DATABASE_URL") == "" {
		t.Skip("KEEP_DATABASE_URL not set — see CONTRIBUTING.md")
	}
	for _, which := range []string{"prepare", "deploy", "verify"} {
		t.Run(which, func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			c := canary.New()
			cmd := exec.Command(exe, "-test.run=^TestServicePanicChild$", "-test.v", "-test.count=1") //nolint:gosec // G204: test-controlled arguments
			cmd.Env = append(os.Environ(), "KEEP_PANIC_CHILD="+which, "KEEP_PANIC_VALUE="+c.Value(1))
			out, err := cmd.CombinedOutput()
			// Never print the child's output: a leaking child prints the panic value.
			if c.In(string(out)) {
				t.Fatalf("the panic value of a %s reached the process output (%d bytes withheld)", which, len(out))
			}
			if err != nil || !strings.Contains(string(out), "--- PASS: TestServicePanicChild") {
				t.Fatalf("the process did not survive a panicking %s (err=%v, %d bytes of child output withheld)", which, err, len(out))
			}
		})
	}
}

// TestServicePanicChild is the body of the test above; it only runs as its child.
func TestServicePanicChild(t *testing.T) {
	which, v := os.Getenv("KEEP_PANIC_CHILD"), os.Getenv("KEEP_PANIC_VALUE")
	if which == "" {
		return // not a skip: it is only the child's body, and a skip would trip the no-silent-skip guards
	}
	c := canary.Of(v)
	x, f := newFx(t), newFakes(2)
	d := f.deps()
	switch which {
	case "prepare":
		d.Versions = panickingVersions{f, which + " of " + v}
	case "deploy":
		d.Deployer = panickingDeployer{f, which + " of " + v}
	default:
		d.Verifier = panickingVerifier{f, which + " of " + v}
	}
	s := NewService(New(x.pool, d)).WithJournal(audit.NewJournal(x.pool))
	id, err := startPlain(s, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	rep, err := s.Report(x.ctx, x.ref, id)
	if err != nil || !rep.Failed || rep.Done || rep.Class != ClassInternalError || f.revokes != 0 {
		t.Fatalf("got %+v %v revokes=%d", rep, err, f.revokes)
	}
	if dump := fmt.Sprintf("%+v %#v", rep, rep); c.In(dump) {
		t.Fatalf("canary reached the report (%d bytes inspected)", len(dump))
	}
}

// startPlain starts a rotation of an ordinary (non-prod) secret and returns the run id.
func startPlain(s *Service, ctx context.Context, ref Ref) (uuid.UUID, error) {
	st, err := s.Start(ctx, ref, Origin{Actor: audit.Actor{Type: audit.ActorUser, ID: "tester", Via: audit.ViaAPI},
		Scope: "org:" + ref.OrgID.String(), Name: "db-password", Class: "credential"})
	return st.RunID, err
}

// Between the failed state and the recorded incident the run is not final: its
// owner still holds the lease and is opening the incident. The report says so,
// and once the incident is recorded the failure is final and carries it.
func TestServiceReportSettlesOnlyWithTheIncident(t *testing.T) {
	x, f := newFx(t), newFakes(2)
	f.deployErr[cid(1)] = errors.New("write failed")
	e := New(x.pool, f.deps())
	s := NewService(e).WithJournal(audit.NewJournal(x.pool))
	var mid RunReport
	var midErr error
	var seen int
	e.afterFence = func(kind string) {
		if kind != "incident" {
			return
		}
		seen++
		// The run of this secret: the hook runs before Start's caller sees the id.
		var run uuid.UUID
		if midErr = x.pool.QueryRow(x.ctx, `SELECT id FROM rotation_runs WHERE secret_id=$1`, x.ref.SecretID).Scan(&run); midErr == nil {
			mid, midErr = s.Report(x.ctx, x.ref, run)
		}
	}
	id, err := startPlain(s, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if seen != 1 || midErr != nil {
		t.Fatalf("the incident window was not observed: seen=%d err=%v", seen, midErr)
	}
	if !mid.Failed || mid.IncidentOpened || !mid.Settling {
		t.Fatalf("a failed run whose incident is being opened must be settling: %+v", mid)
	}
	rep, err := s.Report(x.ctx, x.ref, id)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Failed || !rep.IncidentOpened || rep.Settling || rep.Class != ClassDeployFailed {
		t.Fatalf("the final failure carries its incident: %+v", rep)
	}
}

type reportStepsTracer struct{ beforeSteps func() }

func (tr reportStepsTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM rotation_steps") {
		tr.beforeSteps()
	}
	return ctx
}

func (reportStepsTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestServiceReportReadsIncidentAndLeaseFromSameRowVersion(t *testing.T) {
	x, f := newFx(t), newFakes(2)
	f.deployErr[cid(1)] = errors.New("write failed")
	workerEngine := New(x.pool, f.deps())
	worker := NewService(workerEngine).WithJournal(audit.NewJournal(x.pool))
	reachedIncident, finishIncident := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(finishIncident) })
	defer func() {
		release()
		worker.Wait()
	}()
	workerEngine.afterFence = func(kind string) {
		if kind == "incident" {
			close(reachedIncident)
			<-finishIncident
		}
	}
	id, err := startPlain(worker, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-reachedIncident:
	case <-time.After(30 * time.Second):
		t.Fatal("the worker never reached its incident")
	}

	cfg := x.pool.Config()
	cfg.ConnConfig.Tracer = reportStepsTracer{beforeSteps: func() {
		// Report has read the failed run. Let the worker commit its incident
		// and release its lease before Report can issue any further reads.
		release()
		worker.Wait()
	}}
	readerPool, err := pgxpool.NewWithConfig(x.ctx, cfg)
	if err != nil {
		t.Fatal("open report reader pool")
	}
	defer readerPool.Close()
	reader := NewService(New(readerPool, f.deps()))
	mid, err := reader.Report(x.ctx, x.ref, id)
	if err != nil {
		t.Fatal(err)
	}
	if !mid.Failed || mid.IncidentOpened || !mid.Settling {
		t.Fatalf("the report must use the live lease from the row it read: failed=%v incident_opened=%v settling=%v",
			mid.Failed, mid.IncidentOpened, mid.Settling)
	}
	final, err := reader.Report(x.ctx, x.ref, id)
	if err != nil {
		t.Fatal(err)
	}
	if !final.Failed || !final.IncidentOpened || final.Settling {
		t.Fatalf("the next report must see the recorded incident: failed=%v incident_opened=%v settling=%v",
			final.Failed, final.IncidentOpened, final.Settling)
	}
}

// An incident that could not be opened leaves a failed run with no live owner:
// it is final as it is, never a run that looks active forever.
func TestServiceReportFinalWhenTheIncidentFailed(t *testing.T) {
	x, f := newFx(t), newFakes(2)
	f.deployErr[cid(1)] = errors.New("write failed")
	f.incErr = errors.New("journal down")
	s := NewService(New(x.pool, f.deps())).WithJournal(audit.NewJournal(x.pool))
	id, err := startPlain(s, x.ctx, x.ref)
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	rep, err := s.Report(x.ctx, x.ref, id)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Failed || rep.IncidentOpened || rep.Settling {
		t.Fatalf("a failure whose incident could not be opened is final without it: %+v", rep)
	}
}

// Settling needs all of: a failed run, an incident still owed and an owner
// whose lease is live. A lease left behind by an owner that died and ran out
// is no owner: the failure is final, never a run that looks active forever.
func TestServiceReportSettlingNeedsALiveOwnerAndAnOwedIncident(t *testing.T) {
	for name, c := range map[string]struct {
		until    time.Duration
		incident bool
		class    Class
		settling bool
	}{
		"live owner, incident owed":     {until: time.Minute, class: ClassDeployFailed, settling: true},
		"expired lease left behind":     {until: -time.Minute, class: ClassDeployFailed},
		"live owner, incident recorded": {until: time.Minute, incident: true, class: ClassDeployFailed},
		"live owner, superseded":        {until: time.Minute, class: ClassSuperseded},
	} {
		t.Run(name, func(t *testing.T) {
			x, f := newFx(t), newFakes(2)
			f.deployErr[cid(1)] = errors.New("write failed")
			f.incErr = errors.New("journal down")
			s := NewService(New(x.pool, f.deps())).WithJournal(audit.NewJournal(x.pool))
			id, err := startPlain(s, x.ctx, x.ref)
			if err != nil {
				t.Fatal(err)
			}
			s.Wait()
			if _, err := x.pool.Exec(x.ctx, `UPDATE rotation_runs SET lease_owner='other', lease_until=$2, incident_opened=$3, error_class=$4 WHERE id=$1 AND state='failed'`,
				id, time.Now().Add(c.until), c.incident, string(c.class)); err != nil {
				t.Fatal(err)
			}
			rep, err := s.Report(x.ctx, x.ref, id)
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Failed || rep.Settling != c.settling {
				t.Fatalf("want settling=%v: %+v", c.settling, rep)
			}
		})
	}
}
