package builtin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/entire-vc/evc-keep/internal/builtin/sealer"
	"github.com/entire-vc/evc-keep/pkg/provider"
)

// seedReader hands out the planted seeds in turn, one per Begin, so a test
// knows the seed the vault sealed and can play the authenticator app.
type seedReader struct {
	mu    sync.Mutex
	seeds [][]byte
}

func (r *seedReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seeds) == 0 {
		return 0, errors.New("seedReader: no seed planted")
	}
	n := copy(p, r.seeds[0])
	r.seeds = r.seeds[1:]
	return n, nil
}

func (r *seedReader) plant(seed []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seeds = append(r.seeds, append([]byte(nil), seed...))
}

type totpFixture struct {
	t       *testing.T
	ctx     context.Context
	pool    *pgxpool.Pool
	v       *TOTPVault
	seeds   *seedReader
	org     uuid.UUID
	user    uuid.UUID
	dataDir string
	logs    *bytes.Buffer
	events  *[]KeyEvent
}

// newTOTPFixture opens a Local the way the server does, from a root key file
// in a data directory, with a debug logger and a key-event sink the leak test
// reads back, and creates one organisation with one user.
func newTOTPFixture(t *testing.T) *totpFixture {
	t.Helper()
	return newTOTPFixtureOn(t, testPool(t))
}

// newTOTPFixtureOn is newTOTPFixture over a given pool (a small one for the
// connection budget test).
func newTOTPFixtureOn(t *testing.T, pool *pgxpool.Pool) *totpFixture {
	t.Helper()
	f := &totpFixture{t: t, ctx: context.Background(), pool: pool, dataDir: t.TempDir(), logs: &bytes.Buffer{}, events: &[]KeyEvent{}}
	root := make([]byte, 32)
	if _, err := rand.Read(root); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(f.dataDir, "root.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(root)), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	log := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &mu, w: f.logs}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	local, err := OpenLocal(pool, keyPath, log, func(e KeyEvent) { mu.Lock(); *f.events = append(*f.events, e); mu.Unlock() })
	if err != nil {
		t.Fatal("open local backend")
	}
	f.v = local.TOTPVault()
	f.seeds = &seedReader{}
	f.v.rand = f.seeds
	f.org, f.user = f.newUser(uuid.New())
	return f
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// newUser creates org (if new) and a user in it.
func (f *totpFixture) newUser(org uuid.UUID) (uuid.UUID, uuid.UUID) {
	f.t.Helper()
	user := uuid.New()
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO organizations (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING`, org, "totp-"+org.String()); err != nil {
		f.t.Fatalf("organization: %v", err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO users (id, org_id, email) VALUES ($1, $2, $3)`, user, org, user.String()+"@example.test"); err != nil {
		f.t.Fatalf("user: %v", err)
	}
	return org, user
}

func newSeed(t *testing.T) []byte {
	t.Helper()
	s := make([]byte, totpSeedBytes)
	if _, err := rand.Read(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// enroll begins and confirms with seed at now; the confirm uses step now.
func (f *totpFixture) enroll(seed []byte, now time.Time) {
	f.t.Helper()
	f.seeds.plant(seed)
	if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
		f.t.Fatalf("begin: %v", err)
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, now), now); !ok || err != nil {
		f.t.Fatalf("confirm: %v %v", ok, err)
	}
}

// slotRows returns the status and whether a wrapped DEK is kept for every
// version of a slot.
func (f *totpFixture) slotRows(slot string) map[int64]string {
	f.t.Helper()
	rows, err := f.pool.Query(f.ctx, `SELECT version, status, wrapped_dek IS NOT NULL, kek_id IS NOT NULL FROM keep_envelope
		WHERE store_org = $1 AND secret_id = $2 ORDER BY version`, f.org.String(), totpPath(f.user, slot))
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var (
			v             int64
			status        string
			wrapped, kekd bool
		)
		if err := rows.Scan(&v, &status, &wrapped, &kekd); err != nil {
			f.t.Fatal(err)
		}
		if status == "erased" && (wrapped || kekd) {
			status = "erased-but-wrapped"
		}
		out[v] = status
	}
	if rows.Err() != nil {
		f.t.Fatal("iterate TOTP seed versions")
	}
	return out
}

// t0 is a fixed instant in the middle of a step.
var t0 = time.Unix(1_800_000_015, 0).UTC()

func TestTOTPBeginReturnsAnOtpauthURIForTheSealedSeed(t *testing.T) {
	f := newTOTPFixture(t)
	seed := newSeed(t)
	f.seeds.plant(seed)
	uri, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep Console")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Keep Console:alice@example.test" {
		t.Fatalf("not an otpauth TOTP URI with label issuer:account: %v", err)
	}
	q := u.Query()
	got, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(q.Get("secret"))
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatal("the URI does not carry the sealed seed in unpadded base32")
	}
	if q.Get("issuer") != "Keep Console" || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Fatalf("URI parameters: %v", q)
	}
	if rows := f.slotRows(totpPending); len(rows) != 1 || rows[1] != "active" {
		t.Fatalf("pending slot after Begin: %v", rows)
	}
	if rows := f.slotRows(totpActive); len(rows) != 0 {
		t.Fatalf("Begin wrote an active seed: %v", rows)
	}
	if ok, err := f.v.Enrolled(f.ctx, f.org, f.user); ok || err != nil {
		t.Fatalf("enrolled before Confirm: %v %v", ok, err)
	}
	// A seed drawn by Begin itself (crypto/rand) is 20 bytes and new each time.
	f.v.rand = nil
	a, err1 := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep")
	b, err2 := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep")
	ua, _ := url.Parse(a)
	ub, _ := url.Parse(b)
	sa, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(ua.Query().Get("secret"))
	if err1 != nil || err2 != nil || len(sa) != 20 || ua.Query().Get("secret") == ub.Query().Get("secret") {
		t.Fatalf("crypto/rand seeds: %v %v len=%d", err1, err2, len(sa))
	}
}

func TestTOTPConfirmThenVerifyAcceptsEachStepOnce(t *testing.T) {
	f := newTOTPFixture(t)
	seed := newSeed(t)
	f.seeds.plant(seed)
	if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, t0), t0); ok || !errors.Is(err, ErrTOTPNotEnrolled) {
		t.Fatalf("verify before confirm: %v %v", ok, err)
	}
	wrong := totpTestNow(newSeed(t), t0)
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, wrong, t0); ok || err != nil {
		t.Fatalf("confirm with a wrong code: %v %v", ok, err)
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, t0), t0); !ok || err != nil {
		t.Fatalf("confirm: %v %v", ok, err)
	}
	if ok, err := f.v.Enrolled(f.ctx, f.org, f.user); !ok || err != nil {
		t.Fatalf("not enrolled after Confirm: %v %v", ok, err)
	}
	if rows := f.slotRows(totpPending); rows[1] != "erased" {
		t.Fatalf("pending seed not erased by Confirm: %v", rows)
	}
	// The enrollment is used up: confirming again has nothing to confirm.
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, t0), t0); ok || !errors.Is(err, ErrTOTPNoPending) {
		t.Fatalf("a second Confirm: %v %v", ok, err)
	}
	// The code that confirmed cannot also sign in.
	if ok, _ := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, t0), t0); ok {
		t.Fatal("the confirming code was accepted again by Verify")
	}
	next := t0.Add(totpTestPeriod * time.Second)
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, next), next); !ok || err != nil {
		t.Fatalf("verify of the next step: %v %v", ok, err)
	}
	if ok, _ := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, next), next); ok {
		t.Fatal("a step was accepted twice")
	}
	// An older step still inside the window is refused too.
	later := next.Add(totpTestPeriod * time.Second)
	if ok, _ := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, t0), later.Add(-totpTestPeriod*time.Second)); ok {
		t.Fatal("a step before the last accepted one was accepted")
	}
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, later), later); !ok || err != nil {
		t.Fatalf("verify of a later step: %v %v", ok, err)
	}
}

// Two requests with the same valid code at once: exactly one signs in.
func TestTOTPConcurrentReplayAcceptsOnce(t *testing.T) {
	// A plain race lets the first check commit before the others even open
	// their transactions, and then a vault reading the state without a row
	// lock passes too. The overlap is forced instead: a blocker holds the
	// user's row lock until every check is queued on a lock, so all of them
	// decide after the same commit. Locked reads queue on the SELECT and see
	// the step the winner recorded; unlocked reads take the old state at
	// once, queue on the UPDATE and all accept.
	const checks = 4
	app := "keep-totp-replay-" + uuid.NewString()[:8]
	pool := testPoolParams(t, checks+2, map[string]string{"application_name": app})
	f := newTOTPFixtureOn(t, pool)
	seed := newSeed(t)
	f.enroll(seed, t0)
	next := t0.Add(totpTestPeriod * time.Second)
	code := totpTestNow(seed, next)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	blocker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("blocker: %v", err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT 1 FROM console_totp WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, f.org, f.user); err != nil {
		t.Fatalf("blocker lock: %v", err)
	}

	type result struct {
		ok  bool
		err error
	}
	results := make(chan result, checks)
	for range checks {
		go func() {
			cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer ccancel()
			ok, err := f.v.Verify(cctx, f.org, f.user, code, next)
			results <- result{ok, err}
		}()
	}

	for waiting := 0; waiting != checks; {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE application_name = $1 AND wait_event_type = 'Lock'`, app).Scan(&waiting); err != nil {
			t.Fatalf("waiting checks after %d queued: %v", waiting, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("blocker commit: %v", err)
	}

	n := 0
	for range checks {
		select {
		case r := <-results:
			if r.err != nil {
				t.Fatalf("concurrent check: %v", r.err)
			}
			if r.ok {
				n++
			}
		case <-ctx.Done():
			t.Fatal("concurrent checks did not finish in time")
		}
	}
	if n != 1 {
		t.Fatalf("%d of %d concurrent requests accepted the same code", n, checks)
	}
}

// Every operation needs the one connection its transaction holds. A vault
// call that borrowed a second pooled connection while its transaction holds
// the user's row lock would hang here: on a one-connection pool any single
// call, and on a two-connection pool four concurrent checks of one user,
// each waiting for a connection or for the lock the other holds. Every call
// runs under a deadline so a regression fails in seconds instead of hanging.
func TestTOTPDoesNotExhaustPool(t *testing.T) {
	bounded := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 10*time.Second)
	}
	t.Run("one connection", func(t *testing.T) {
		f := newTOTPFixtureOn(t, testPoolSized(t, 1))
		seed := newSeed(t)
		f.seeds.plant(seed)
		ctx, cancel := bounded()
		defer cancel()
		if _, err := f.v.Begin(ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
			t.Fatalf("begin: %v", err)
		}
		if ok, err := f.v.Confirm(ctx, f.org, f.user, totpTestNow(seed, t0), t0); !ok || err != nil {
			t.Fatalf("confirm: %v %v", ok, err)
		}
		next := t0.Add(totpTestPeriod * time.Second)
		if ok, err := f.v.Verify(ctx, f.org, f.user, totpTestNow(seed, next), next); !ok || err != nil {
			t.Fatalf("verify: %v %v", ok, err)
		}
		if err := f.v.Erase(ctx, f.org, f.user); err != nil {
			t.Fatalf("erase: %v", err)
		}
	})
	t.Run("concurrent checks", func(t *testing.T) {
		f := newTOTPFixtureOn(t, testPoolSized(t, 2))
		seed := newSeed(t)
		f.enroll(seed, t0)
		next := t0.Add(totpTestPeriod * time.Second)
		code := totpTestNow(seed, next)
		const callers = 4
		var wg sync.WaitGroup
		oks, errs := make([]bool, callers), make([]error, callers)
		for i := range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := bounded()
				defer cancel()
				oks[i], errs[i] = f.v.Verify(ctx, f.org, f.user, code, next)
			}()
		}
		wg.Wait()
		n := 0
		for i := range callers {
			if errs[i] != nil {
				t.Errorf("verify %d: %v (a call needs a second connection again)", i, errs[i])
			}
			if oks[i] {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d of %d concurrent checks accepted the code", n, callers)
		}
	})
}

// A seed's envelope is bound to the user it was sealed for: moving user A's
// sealed active seed into user B's slot does not make A's codes sign in as B,
// and B's check fails closed instead of reading it.
func TestTOTPSeedIsBoundToItsUser(t *testing.T) {
	f := newTOTPFixture(t)
	seedA, seedB := newSeed(t), newSeed(t)
	userA := f.user
	f.enroll(seedA, t0)
	_, userB := f.newUser(f.org)
	f.user = userB
	f.enroll(seedB, t0)
	next := t0.Add(totpTestPeriod * time.Second)
	if ok, err := f.v.Verify(f.ctx, f.org, userA, totpTestNow(seedA, next), next); !ok || err != nil {
		t.Fatalf("positive control: A's own code: %v %v", ok, err)
	}
	tag, err := f.pool.Exec(f.ctx, `UPDATE keep_envelope b SET kek_id = a.kek_id, wrapped_dek = a.wrapped_dek, ciphertext = a.ciphertext
		FROM keep_envelope a
		WHERE a.store_org = $1 AND a.secret_id = $2 AND a.status = 'active'
		  AND b.store_org = $1 AND b.secret_id = $3 AND b.status = 'active'`,
		f.org.String(), totpPath(userA, totpActive), totpPath(userB, totpActive))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("swap envelopes: %v rows=%d", err, tag.RowsAffected())
	}
	ok, err := f.v.Verify(f.ctx, f.org, userB, totpTestNow(seedA, next), next)
	if ok {
		t.Fatal("A's seed, moved into B's slot, signed in as B")
	}
	if err == nil {
		t.Fatal("B's check read a seed sealed for A without an error")
	}
}

func TestTOTPLocksAfterFiveFailuresForFifteenMinutes(t *testing.T) {
	f := newTOTPFixture(t)
	seed := newSeed(t)
	f.enroll(seed, t0)
	now := t0.Add(5 * time.Minute)
	// wrong is a well-formed code that matches no step of the window at at.
	wrong := func(at time.Time) string {
		s := totpTestStep(at)
		in := map[string]bool{totpTestAt(seed, s-1): true, totpTestAt(seed, s): true, totpTestAt(seed, s+1): true}
		w := []byte(totpTestAt(seed, s))
		for in[string(w)] {
			w[0] = '0' + (w[0]-'0'+1)%10
		}
		return string(w)
	}
	// A success resets the count: four failures, a success, four failures.
	for i := range 4 {
		if ok, err := f.v.Verify(f.ctx, f.org, f.user, wrong(now), now); ok || err != nil {
			t.Fatalf("failure %d: %v %v", i+1, ok, err)
		}
	}
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, now), now); !ok || err != nil {
		t.Fatalf("success after four failures: %v %v", ok, err)
	}
	now = now.Add(time.Minute)
	for i := range 4 {
		if ok, err := f.v.Verify(f.ctx, f.org, f.user, wrong(now), now); ok || err != nil {
			t.Fatalf("failure %d after the reset: %v %v", i+1, ok, err)
		}
	}
	// The fifth failure in a row blocks the factor.
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, wrong(now), now); ok || !errors.Is(err, ErrTOTPLocked) {
		t.Fatalf("fifth failure: %v %v", ok, err)
	}
	for _, d := range []time.Duration{0, time.Minute, totpLockout - time.Second} {
		at := now.Add(d)
		if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, at), at); ok || !errors.Is(err, ErrTOTPLocked) {
			t.Fatalf("right code %v into the lockout: %v %v", d, ok, err)
		}
	}
	// A right code also cannot confirm a new enrollment during the lockout.
	f.seeds.plant(seed)
	if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, now), now); ok || !errors.Is(err, ErrTOTPLocked) {
		t.Fatalf("confirm during the lockout: %v %v", ok, err)
	}
	after := now.Add(totpLockout + time.Second)
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, after), after); !ok || err != nil {
		t.Fatalf("right code after the lockout: %v %v", ok, err)
	}
}

// Confirm of a new seed replaces the active one and crypto-erases it; until
// then the old seed still signs in.
func TestTOTPConfirmReplacesAndErasesTheOldSeed(t *testing.T) {
	f := newTOTPFixture(t)
	oldSeed, newS := newSeed(t), newSeed(t)
	f.enroll(oldSeed, t0)
	at := t0.Add(time.Minute)
	f.seeds.plant(newS)
	if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(oldSeed, at), at); !ok || err != nil {
		t.Fatalf("old seed during re-enrollment: %v %v", ok, err)
	}
	at = at.Add(time.Minute)
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(newS, at), at); !ok || err != nil {
		t.Fatalf("confirm new seed: %v %v", ok, err)
	}
	if rows := f.slotRows(totpActive); len(rows) != 2 || rows[1] != "erased" || rows[2] != "active" {
		t.Fatalf("active slot after the replacement: %v", rows)
	}
	if rows := f.slotRows(totpPending); rows[1] != "erased" || rows[2] != "erased" {
		t.Fatalf("pending slot after the replacement: %v", rows)
	}
	at = at.Add(time.Minute)
	if ok, _ := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(oldSeed, at), at); ok {
		t.Fatal("the replaced seed still signs in")
	}
	at = at.Add(time.Minute)
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(newS, at), at); !ok || err != nil {
		t.Fatalf("new seed: %v %v", ok, err)
	}
}

// A second Begin erases the first pending seed: only the newest URI can confirm.
func TestTOTPBeginReplacesThePendingSeed(t *testing.T) {
	f := newTOTPFixture(t)
	first, second := newSeed(t), newSeed(t)
	f.seeds.plant(first)
	f.seeds.plant(second)
	for range 2 {
		if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
			t.Fatal(err)
		}
	}
	if rows := f.slotRows(totpPending); rows[1] != "erased" || rows[2] != "active" {
		t.Fatalf("pending slot after two Begins: %v", rows)
	}
	if ok, _ := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(first, t0), t0); ok {
		t.Fatal("the first, replaced pending seed confirmed")
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(second, t0), t0); !ok || err != nil {
		t.Fatalf("confirm with the newest seed: %v %v", ok, err)
	}
}

func TestTOTPEraseCryptoErasesAndResets(t *testing.T) {
	f := newTOTPFixture(t)
	seed := newSeed(t)
	f.enroll(seed, t0)
	f.seeds.plant(newSeed(t))
	if _, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep"); err != nil {
		t.Fatal(err)
	}
	if a, p := f.slotRows(totpActive), f.slotRows(totpPending); a[1] != "active" || p[2] != "active" {
		t.Fatalf("positive control: nothing open before Erase: %v %v", a, p)
	}
	if err := f.v.Erase(f.ctx, f.org, f.user); err != nil {
		t.Fatal(err)
	}
	for _, slot := range []string{totpActive, totpPending} {
		for v, st := range f.slotRows(slot) {
			if st != "erased" {
				t.Errorf("%s v%d after Erase: %s", slot, v, st)
			}
		}
	}
	p := f.v.local.Provider(f.org.String(), "", "", "")
	if _, _, err := p.Resolve(f.ctx, provider.Ref{Path: totpPath(f.user, totpActive)}); err == nil {
		t.Error("the active seed still resolves after Erase")
	}
	var rows int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM console_totp WHERE org_id = $1 AND user_id = $2`, f.org, f.user).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("state row kept: %d %v", rows, err)
	}
	if ok, err := f.v.Enrolled(f.ctx, f.org, f.user); ok || err != nil {
		t.Errorf("enrolled after Erase: %v %v", ok, err)
	}
	at := t0.Add(time.Hour)
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, at), at); ok || !errors.Is(err, ErrTOTPNotEnrolled) {
		t.Errorf("verify after Erase: %v %v", ok, err)
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, at), at); ok || !errors.Is(err, ErrTOTPNoPending) {
		t.Errorf("confirm after Erase: %v %v", ok, err)
	}
	if err := f.v.Erase(f.ctx, f.org, f.user); err != nil {
		t.Errorf("a repeated Erase: %v", err)
	}
	// A fresh enrollment works again from scratch.
	f.enroll(newSeed(t), at)
}

// Erase of one user leaves another user's factor in the same organisation alone.
func TestTOTPEraseIsPerUser(t *testing.T) {
	f := newTOTPFixture(t)
	seed := newSeed(t)
	f.enroll(seed, t0)
	_, other := f.newUser(f.org)
	if err := f.v.Erase(f.ctx, f.org, other); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Minute)
	if ok, err := f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, at), at); !ok || err != nil {
		t.Fatalf("another user's Erase touched this factor: %v %v", ok, err)
	}
}

func TestTOTPRefusesInvalidRequests(t *testing.T) {
	f := newTOTPFixture(t)
	otherOrg, _ := f.newUser(uuid.New())
	for name, c := range map[string]struct {
		org, user       uuid.UUID
		account, issuer string
	}{
		"nil organisation":         {uuid.Nil, f.user, "a", "Keep"},
		"nil user":                 {f.org, uuid.Nil, "a", "Keep"},
		"user of another org":      {otherOrg, f.user, "a", "Keep"},
		"unknown user":             {f.org, uuid.New(), "a", "Keep"},
		"empty account":            {f.org, f.user, "", "Keep"},
		"empty issuer":             {f.org, f.user, "a", ""},
		"colon in issuer":          {f.org, f.user, "a", "Ke:ep"},
		"colon in account":         {f.org, f.user, "a:b", "Keep"},
		"control char in account":  {f.org, f.user, "a\nb", "Keep"},
		"invalid utf-8 in account": {f.org, f.user, "a\xffb", "Keep"},
		"overlong issuer":          {f.org, f.user, "a", string(bytes.Repeat([]byte("k"), totpLabelMax+1))},
	} {
		f.seeds.plant(newSeed(t))
		if uri, err := f.v.Begin(f.ctx, c.org, c.user, c.account, c.issuer); uri != "" || !errors.Is(err, ErrTOTPInvalid) {
			t.Errorf("%s: %q %v", name, uri, err)
		}
	}
	if ok, err := f.v.Confirm(f.ctx, f.org, f.user, "123456", t0); ok || !errors.Is(err, ErrTOTPNoPending) {
		t.Errorf("confirm without Begin: %v %v", ok, err)
	}
	if ok, err := f.v.Verify(f.ctx, uuid.Nil, f.user, "123456", t0); ok || !errors.Is(err, ErrTOTPInvalid) {
		t.Errorf("verify for a nil organisation: %v %v", ok, err)
	}
}

// The seed's path has no provider scheme, so no catalog reference can name
// it: provider.ValidRef refuses the bare path, and the closest valid
// reference, builtin://identity/..., is another secret id in the same store
// and finds nothing. Everything that resolves a secret for a caller (API,
// MCP, exec templates, runner delivery, intake) goes through a catalog
// provider_ref, and the Mesh secret namespace cannot leave mesh/<ws>/secrets/.
func TestTOTPSeedPathIsUnreachableThroughTheCatalog(t *testing.T) {
	f := newTOTPFixture(t)
	f.enroll(newSeed(t), t0)
	p := f.v.local.Provider(f.org.String(), "", "", "")
	path := totpPath(f.user, totpActive)
	if _, _, err := p.Resolve(f.ctx, provider.Ref{Path: path}); err != nil {
		t.Fatalf("positive control: the seed is not stored at %s: %v", path, err)
	}
	for _, ref := range []string{path, "/" + path, "identity/" + f.user.String() + "/totp/pending"} {
		if provider.ValidRef(ref) {
			t.Errorf("catalog accepts %q as a provider reference", ref)
		}
	}
	for _, ref := range []string{"builtin://" + path, "builtin:///" + path, "builtin://./" + path} {
		if !provider.ValidRef(ref) {
			continue
		}
		_, _, err := p.Resolve(f.ctx, provider.Ref{Path: ref})
		if !errors.Is(err, provider.ErrNotFound) {
			t.Errorf("catalog reference %q reached a stored secret: %v", ref, err)
		}
	}
	for _, ref := range []string{"../../identity/" + f.user.String() + "/totp/active", "..%2fidentity"} {
		if _, err := meshSecretPath(uuid.NewString(), ref); err == nil {
			t.Errorf("mesh secret ref %q escapes the workspace namespace", ref)
		}
	}
	// The scoped stores of the tenancy model do not see the org store's seed either.
	ws := New(f.pool, p.seal, sealer.Scope{Org: f.org.String(), Workspace: uuid.NewString()}, nil)
	if _, _, err := ws.Resolve(f.ctx, provider.Ref{Path: path}); !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("a workspace store resolved the organisation's seed path: %v", err)
	}
}
