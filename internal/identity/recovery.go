package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	// RecoveryCodeCount is how many codes one set holds.
	RecoveryCodeCount = 10
	// recoveryCodeBytes is the randomness of one code: 80 bits, well above
	// the 50 the design asks for, and exactly 16 base32 characters.
	recoveryCodeBytes = 10
	recoveryCodeLen   = recoveryCodeBytes * 8 / 5
	recoveryGroup     = 4

	recoveryMaxFailures = 5
	recoveryLockWindow  = 15 * time.Minute
)

// ErrRecoveryLocked is returned once five recovery-code attempts fail within
// recoveryLockWindow, before opening any database transaction or taking
// audit_chain_heads row locks.
var ErrRecoveryLocked = errors.New("identity: recovery factor locked")

type recoveryKey struct{ org, user uuid.UUID }

type recoveryAttemptState struct {
	failed      int
	windowStart time.Time
	lockedUntil time.Time
}

type recoveryLockout struct {
	mu     sync.Mutex
	states map[recoveryKey]recoveryAttemptState
	now    func() time.Time
}

func newRecoveryLockout() *recoveryLockout {
	return &recoveryLockout{
		states: make(map[recoveryKey]recoveryAttemptState),
		now:    time.Now,
	}
}

func (l *recoveryLockout) locked(org, user uuid.UUID) bool {
	if l == nil {
		return false
	}
	now := l.now()
	k := recoveryKey{org: org, user: user}
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.states[k]
	return ok && now.Before(st.lockedUntil)
}

func (l *recoveryLockout) recordFailure(org, user uuid.UUID) bool {
	if l == nil {
		return false
	}
	now := l.now()
	k := recoveryKey{org: org, user: user}
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.states[k]
	if !st.lockedUntil.IsZero() && !now.Before(st.lockedUntil) {
		st = recoveryAttemptState{}
	}
	if st.windowStart.IsZero() || now.Sub(st.windowStart) >= recoveryLockWindow {
		st.windowStart = now
		st.failed = 0
	}
	st.failed++
	if st.failed >= recoveryMaxFailures {
		st.lockedUntil = now.Add(recoveryLockWindow)
		st.failed = 0
		l.states[k] = st
		return true
	}
	l.states[k] = st
	return false
}

func (l *recoveryLockout) reset(org, user uuid.UUID) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.states, recoveryKey{org: org, user: user})
	l.mu.Unlock()
}

var errRecoveryCodesNoDecode = errors.New("identity: RecoveryCodes cannot be decoded from text")

// RecoveryCodes is a freshly issued set of recovery codes: the only place
// their text exists once [Repo.IssueRecoveryCodes] returns. The database
// keeps SHA-256 of each code only. Every text-shaped path out of this type
// (fmt verbs, JSON, text marshaling, slog) prints [REDACTED]; the codes are
// read with [RevealRecoveryCodes] by the page that shows them once.
type RecoveryCodes struct{ p *[]string }

// RevealRecoveryCodes returns the codes in display form (xxxx-xxxx-xxxx-xxxx).
// It is for the one response that shows a new set to its owner; nothing
// else reads them.
func RevealRecoveryCodes(c RecoveryCodes) []string {
	if c.p == nil {
		return nil
	}
	return append([]string(nil), *c.p...)
}

// Len is the number of codes in the set.
func (c RecoveryCodes) Len() int {
	if c.p == nil {
		return 0
	}
	return len(*c.p)
}

func (c RecoveryCodes) redacted() string {
	return fmt.Sprintf("RecoveryCodes{n:%d codes:%s}", c.Len(), redacted)
}

func (c RecoveryCodes) String() string             { return c.redacted() }
func (c RecoveryCodes) GoString() string           { return c.redacted() }
func (c RecoveryCodes) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.redacted()) }
func (RecoveryCodes) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (RecoveryCodes) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (c RecoveryCodes) LogValue() slog.Value       { return slog.StringValue(c.redacted()) }
func (*RecoveryCodes) UnmarshalText([]byte) error  { return errRecoveryCodesNoDecode }
func (*RecoveryCodes) UnmarshalJSON([]byte) error  { return errRecoveryCodesNoDecode }

// normalizeRecoveryCode turns what a person typed into the canonical code:
// lower case, without group separators or spaces. ok is false for anything
// that cannot be a code, so it never reaches the database.
func normalizeRecoveryCode(code string) (string, bool) {
	if len(code) > 4*recoveryCodeLen {
		return "", false
	}
	var b strings.Builder
	for _, r := range code {
		switch {
		case r == '-' || r == ' ':
		case r >= 'a' && r <= 'z', r >= '2' && r <= '7':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		default:
			return "", false
		}
	}
	if b.Len() != recoveryCodeLen {
		return "", false
	}
	return b.String(), true
}

// hashRecoveryCode is the only form of a code the database holds.
func hashRecoveryCode(normalized string) []byte {
	sum := sha256.Sum256([]byte(normalized))
	return sum[:]
}

func displayRecoveryCode(normalized string) string {
	var b strings.Builder
	for i := 0; i < len(normalized); i += recoveryGroup {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(normalized[i : i+recoveryGroup])
	}
	return b.String()
}

// IssueRecoveryCodes replaces the user's recovery codes with a new set of
// [RecoveryCodeCount] codes and returns them once. The previous set, used or
// not, stops working in the same transaction. The caller decides who may ask
// (the console requires AAL2 for a new set).
func (r *Repo) IssueRecoveryCodes(ctx context.Context, org, user uuid.UUID) (RecoveryCodes, error) {
	if err := r.principalExists(ctx, KindUser, org, user); err != nil {
		return RecoveryCodes{}, err
	}
	codes := make([]string, 0, RecoveryCodeCount)
	hashes := make([][]byte, 0, RecoveryCodeCount)
	seen := map[string]bool{}
	for len(codes) < RecoveryCodeCount {
		raw := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(raw); err != nil {
			return RecoveryCodes{}, fmt.Errorf("identity: issue recovery codes: %w", err)
		}
		n := lower(b32.EncodeToString(raw))
		if seen[n] {
			continue
		}
		seen[n] = true
		codes = append(codes, displayRecoveryCode(n))
		hashes = append(hashes, hashRecoveryCode(n))
	}

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return RecoveryCodes{}, fmt.Errorf("identity: issue recovery codes: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// One issuance per user at a time: the user's row lock orders concurrent
	// replacements, so each deletes the set the previous one committed and
	// exactly one set survives. NO KEY UPDATE does not block foreign-key
	// checks against the user.
	var locked int
	err = tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id=$1 AND org_id=$2 FOR NO KEY UPDATE`, user, org).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryCodes{}, ErrPrincipalNotFound
	}
	if err != nil {
		return RecoveryCodes{}, fmt.Errorf("identity: issue recovery codes: database error")
	}
	if _, err = tx.Exec(ctx, `DELETE FROM recovery_codes WHERE org_id=$1 AND user_id=$2`, org, user); err != nil {
		return RecoveryCodes{}, fmt.Errorf("identity: issue recovery codes: database error")
	}
	if _, err = tx.Exec(ctx, `INSERT INTO recovery_codes(org_id,user_id,code_hash) SELECT $1,$2,h FROM unnest($3::bytea[]) AS h`,
		org, user, hashes); err != nil {
		return RecoveryCodes{}, fmt.Errorf("identity: issue recovery codes: database error")
	}
	p := Principal{Kind: KindUser, ID: user, OrgID: org}
	rec, err := r.journal.AppendTx(ctx, tx, principalRecord(ctx, p, audit.ActionRecoveryCodesIssued, audit.StatusOK,
		fmt.Sprintf("count=%d", RecoveryCodeCount)))
	if err != nil {
		return RecoveryCodes{}, fmt.Errorf("identity: issue recovery codes: journal error")
	}
	if err = tx.Commit(ctx); err != nil {
		return RecoveryCodes{}, fmt.Errorf("identity: issue recovery codes: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	r.recoveryLock.reset(org, user)
	return RecoveryCodes{p: &codes}, nil
}

// UseRecoveryCode redeems one of the user's recovery codes: true exactly
// once per code, false for a used, unknown, replaced or malformed code. The
// code is found by its SHA-256 and marked used in the same statement, so two
// concurrent redemptions of one code give one true. Five failed attempts
// within 15 minutes lock the recovery factor for 15 minutes and fail closed
// with [ErrRecoveryLocked] before taking any audit_chain_heads row lock.
func (r *Repo) UseRecoveryCode(ctx context.Context, org, user uuid.UUID, code string) (bool, error) {
	if r.recoveryLock.locked(org, user) {
		return false, ErrRecoveryLocked
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("identity: use recovery code: database error")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	used := false
	if n, ok := normalizeRecoveryCode(code); ok {
		tag, err := tx.Exec(ctx, `UPDATE recovery_codes SET used_at=now()
		 WHERE org_id=$1 AND user_id=$2 AND code_hash=$3 AND used_at IS NULL`, org, user, hashRecoveryCode(n))
		if err != nil {
			return false, fmt.Errorf("identity: use recovery code: database error")
		}
		used = tag.RowsAffected() == 1
	}
	status := audit.StatusFailed
	if used {
		status = audit.StatusOK
	}
	p := Principal{Kind: KindUser, ID: user, OrgID: org}
	rec, err := r.journal.AppendTx(ctx, tx, principalRecord(ctx, p, audit.ActionRecoveryCodeUsed, status, ""))
	if err != nil {
		return false, fmt.Errorf("identity: use recovery code: journal error")
	}
	if err = tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("identity: use recovery code: database error")
	}
	r.journal.LogCommitted(ctx, rec)
	if used {
		r.recoveryLock.reset(org, user)
		return true, nil
	}
	if r.recoveryLock.recordFailure(org, user) {
		return false, ErrRecoveryLocked
	}
	return false, nil
}
