package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/jackc/pgx/v5/pgxpool"
)

// codeLeaks reports whether any recovery code or session handle, in its
// display form or with the group separators and the handle prefix stripped
// (the random part alone is the whole secret), appears in haystack in any encoding the
// canary detector knows.
func codeLeaks(haystack string, codes []string) bool {
	for _, c := range codes {
		bare := strings.TrimPrefix(strings.ReplaceAll(c, "-", ""), sessionPrefix)
		if canary.Of(c).In(haystack) || canary.Of(bare).In(haystack) {
			return true
		}
	}
	return false
}

// RecoveryCodes is the one value that carries the codes after
// IssueRecoveryCodes returns. Every text-shaped path out of it (fmt verbs,
// JSON, slog through obs and through a bare handler, the same value nested
// in another struct) prints [REDACTED].
func TestRecoveryCodesNeverLeakThroughFormatJSONOrLog(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)

	rc, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatal("issue recovery codes")
	}
	assertRecoveryCodesRedacted(t, rc)
}

// The same renderings without a database, so the redaction guard never
// skips: a set built the way IssueRecoveryCodes builds one.
func TestRecoveryCodesRedactedWithoutDatabase(t *testing.T) {
	codes := make([]string, 0, RecoveryCodeCount)
	for len(codes) < RecoveryCodeCount {
		raw := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal("random")
		}
		codes = append(codes, displayRecoveryCode(lower(b32.EncodeToString(raw))))
	}
	assertRecoveryCodesRedacted(t, RecoveryCodes{p: &codes})
}

func assertRecoveryCodesRedacted(t *testing.T, rc RecoveryCodes) {
	t.Helper()
	codes := RevealRecoveryCodes(rc)
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("got %d codes, want %d", len(codes), RecoveryCodeCount)
	}
	// Positive control: the detector finds the codes where they are.
	if !codeLeaks(strings.Join(codes, "\n"), codes) || !codeLeaks(strings.ReplaceAll(codes[3], "-", ""), codes) {
		t.Fatal("the leak detector is blind to the codes")
	}

	nested := struct {
		Codes RecoveryCodes
		Note  string
	}{rc, "nested"}
	rendered := map[string]string{}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%t"} {
		rendered["fmt "+verb] = fmt.Sprintf(verb, rc)
		rendered["fmt nested "+verb] = fmt.Sprintf(verb, nested)
	}
	rendered["Sprint"] = fmt.Sprint(rc)
	rendered["String"] = rc.String()
	rendered["GoString"] = rc.GoString()
	if b, err := json.Marshal(rc); err == nil {
		rendered["json"] = string(b)
	}
	if b, err := json.Marshal(nested); err == nil {
		rendered["json nested"] = string(b)
	}
	if b, err := rc.MarshalText(); err == nil {
		rendered["text"] = string(b)
	}
	var obsBuf, rawJSON, rawText bytes.Buffer
	slog.New(obs.NewHandler(&obsBuf, slog.LevelDebug)).Info("codes", "user_id", rc)
	slog.New(slog.NewJSONHandler(&rawJSON, nil)).Info("codes", "codes", rc, "nested", nested)
	slog.New(slog.NewTextHandler(&rawText, nil)).Info("codes", "codes", rc)
	rendered["slog obs"] = obsBuf.String()
	rendered["slog json"] = rawJSON.String()
	rendered["slog text"] = rawText.String()
	for name, out := range rendered {
		if out == "" {
			t.Errorf("%s rendered nothing: this check proves nothing", name)
		}
		if codeLeaks(out, codes) {
			t.Errorf("RecoveryCodes leaked through %s: %q", name, out)
		}
	}
	if !strings.Contains(rendered["fmt %+v"], "[REDACTED]") {
		t.Errorf("fmt %%+v does not say [REDACTED]: %q", rendered["fmt %+v"])
	}
}

// The database holds only SHA-256 of each code; a read of the whole table
// as text finds no code in any encoding, and the hash of each code is
// there (positive control: the query sees what is stored).
func TestRecoveryCodesStoredOnlyAsSHA256(t *testing.T) {
	db := testDB(t)
	repo := NewRepo(db)
	ctx := context.Background()
	org := seedOrg(t, db)
	user := seedUser(t, db, org)

	rc, err := repo.IssueRecoveryCodes(ctx, org, user)
	if err != nil {
		t.Fatal("issue recovery codes")
	}
	codes := RevealRecoveryCodes(rc)
	rows, err := db.Query(ctx, `SELECT r::text, encode(r.code_hash, 'hex') FROM recovery_codes r WHERE org_id=$1 AND user_id=$2`, org, user)
	if err != nil {
		t.Fatalf("read recovery codes: %v", err)
	}
	defer rows.Close()
	stored := map[string]bool{}
	var all strings.Builder
	for rows.Next() {
		var text, h string
		if err := rows.Scan(&text, &h); err != nil {
			t.Fatalf("scan: %v", err)
		}
		stored[h] = true
		all.WriteString(text)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if len(stored) != RecoveryCodeCount {
		t.Fatalf("%d rows stored, want %d", len(stored), RecoveryCodeCount)
	}
	if codeLeaks(all.String(), codes) {
		t.Fatal("a recovery code is stored in the clear")
	}
	for i, c := range codes {
		sum := sha256.Sum256([]byte(strings.ReplaceAll(c, "-", "")))
		if !stored[hex.EncodeToString(sum[:])] {
			t.Errorf("code %d is not stored as its SHA-256", i)
		}
	}
}

// One canary run through the whole lifecycle: issue, redeem, redeem again,
// redeem a canary as a code, open and raise a session, raise with a stale
// and a canary handle and a canary method. Neither a code, nor a session
// handle, nor the canary reaches an error, the journal or the service log
// the journal writes.
func TestRecoveryAndSessionSecretsNeverReachErrorsJournalOrLog(t *testing.T) {
	repo, token, p, _ := openSessionFixture(t, KindUser)
	ctx := context.Background()
	c := canary.New()
	var logBuf bytes.Buffer
	repo = repo.WithJournal(audit.NewJournal(repo.db.(*pgxpool.Pool)).WithLogger(obs.New(&logBuf)))

	rc, err := repo.IssueRecoveryCodes(ctx, p.OrgID, p.ID)
	if err != nil {
		t.Fatal("issue recovery codes")
	}
	codes := RevealRecoveryCodes(rc)
	var errs []string
	note := func(err error) {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	ok, err := repo.UseRecoveryCode(ctx, p.OrgID, p.ID, codes[0])
	note(err)
	if !ok {
		t.Fatal("a fresh recovery code was refused")
	}
	_, err = repo.UseRecoveryCode(ctx, p.OrgID, p.ID, codes[0])
	note(err)
	_, err = repo.UseRecoveryCode(ctx, p.OrgID, p.ID, c.Value(1))
	note(err)

	handle, opened, err := repo.OpenSession(ctx, token)
	if err != nil {
		t.Fatal("open session")
	}
	raised, raisedSession, err := repo.RaiseSession(ctx, handle, "recovery")
	if err != nil {
		t.Fatal("raise session")
	}
	_, _, err = repo.RaiseSession(ctx, handle, "totp")
	note(err)
	_, _, err = repo.RaiseSession(ctx, "ks_"+c.Value(2), "totp")
	note(err)
	_, _, err = repo.RaiseSession(ctx, raised, c.Value(3))
	note(err)
	_, err = repo.LookupSession(ctx, handle)
	note(err)
	if len(errs) < 3 {
		t.Fatalf("only %d errors collected: the refusals this test reads did not happen", len(errs))
	}

	var journal strings.Builder
	rows, err := repo.db.Query(ctx, `SELECT a::text, action, result_status FROM audit_records a WHERE org_id=$1`, p.OrgID.String())
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	actions := map[string]int{}
	for rows.Next() {
		var text, action, status string
		if err := rows.Scan(&text, &action, &status); err != nil {
			t.Fatalf("scan journal: %v", err)
		}
		actions[action+"/"+status]++
		journal.WriteString(text)
	}
	rows.Close()
	// Positive control: the journal this test reads holds the events of the
	// lifecycle above, so an empty haystack cannot pass.
	for _, want := range []string{
		"identity.recovery_codes_issued/ok", "identity.recovery_code_used/ok",
		"identity.recovery_code_used/failed", "identity.session_aal_raised/ok",
	} {
		if actions[want] == 0 {
			t.Errorf("journal has no %s record: %v", want, actions)
		}
	}
	if logBuf.Len() == 0 {
		t.Fatal("the journal logged nothing: this check proves nothing")
	}

	secrets := append([]string{handle, raised, opened.CSRF, raisedSession.CSRF}, codes...)
	for name, out := range map[string]string{
		"errors":      strings.Join(errs, "\n"),
		"journal":     journal.String(),
		"service log": logBuf.String(),
	} {
		if codeLeaks(out, secrets) {
			t.Errorf("a recovery code, session handle or CSRF token reached the %s: %s", name, out)
		}
		if c.In(out) {
			t.Errorf("the canary reached the %s: %s", name, out)
		}
	}
}
