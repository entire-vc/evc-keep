package builtin

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/provider"
	"github.com/entire-vc/evc-keep/pkg/secret"
)

const (
	totpSeedBytes   = 20
	totpMaxFailures = 5
	totpLockout     = 15 * time.Minute
	totpLabelMax    = 128
)

var (
	// ErrTOTPLocked is returned while the factor is blocked after
	// totpMaxFailures failed codes in a row, and by the failure that blocks it.
	ErrTOTPLocked = errors.New("builtin: totp factor locked")
	// ErrTOTPNotEnrolled is Verify for a user without a confirmed factor.
	ErrTOTPNotEnrolled = errors.New("builtin: totp not enrolled")
	// ErrTOTPNoPending is Confirm without an enrollment begun by Begin.
	ErrTOTPNoPending = errors.New("builtin: no totp enrollment in progress")
	// ErrTOTPInvalid is a nil organisation or user, a user outside the
	// organisation, or an account or issuer label that cannot be put in an
	// otpauth URI.
	ErrTOTPInvalid = errors.New("builtin: invalid totp request")

	errTOTPVault = errors.New("builtin: totp vault unavailable")
)

// TOTPVault keeps the console second factor of people: a 20-byte TOTP seed
// per user, born here, sealed in the organisation's own store under
// identity/<user_id>/totp/{pending,active}, and never readable again outside
// this file. The seed leaves the zone exactly once, inside the otpauth URI
// Begin returns for the enrollment page; afterwards only a bool does. The
// state beside it (confirmed, last accepted step, failures, lockout) is a row
// of console_totp, which holds nothing derived from the seed.
//
// The path has no provider scheme, so no catalog provider_ref (always
// "<scheme>://...", provider.ValidRef) can name it, and nothing that resolves
// through the catalog (API, MCP, exec, runner delivery) can reach it.
type TOTPVault struct {
	local *Local
	rand  io.Reader // nil means crypto/rand
}

// TOTPVault returns the vault over this Local's sealer and pool.
func (l *Local) TOTPVault() *TOTPVault { return &TOTPVault{local: l} }

const (
	totpPending = "pending"
	totpActive  = "active"
)

func totpPrefix(user uuid.UUID) string { return "identity/" + user.String() + "/totp/" }

func totpPath(user uuid.UUID, slot string) string { return totpPrefix(user) + slot }

// txProvider is the organisation's provider with every store and sealer call
// bound to tx. Every read, write and erasure of a seed goes through it, so an
// operation commits its seed changes together with the state row, and needs
// the one connection tx owns and no other: a second pooled connection taken
// while tx holds the row lock lets as many concurrent requests as the pool has
// connections wait on each other forever (TestTOTPDoesNotExhaustPool).
func (t *TOTPVault) txProvider(org uuid.UUID, tx pgx.Tx) *Provider {
	p := t.local.Provider(org.String(), "", "", "")
	p.db = p.db.withTx(tx)
	p.seal = p.seal.WithStore(p.db)
	return p
}

type totpState struct {
	confirmed   bool
	hasStep     bool
	lastStep    int64
	failed      int
	lockedUntil time.Time
}

func (s totpState) locked(now time.Time) bool { return now.Before(s.lockedUntil) }

// begin opens the transaction every operation runs in and locks the user's
// state row, so two codes checked at once are decided one after the other.
// create inserts the row first when it is missing (Begin); a user that is not
// in org is ErrTOTPInvalid. found is false when the user has no row.
func (t *TOTPVault) begin(ctx context.Context, org, user uuid.UUID, create bool) (pgx.Tx, totpState, bool, error) {
	tx, err := t.local.pool.BeginTx(ctx, readCommitted)
	if err != nil {
		return nil, totpState{}, false, errTOTPVault
	}
	if create {
		if _, err := tx.Exec(ctx, `INSERT INTO console_totp (org_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, org, user); err != nil {
			_ = tx.Rollback(ctx)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return nil, totpState{}, false, ErrTOTPInvalid
			}
			return nil, totpState{}, false, errTOTPVault
		}
	}
	var (
		st        totpState
		confirmed *time.Time
		step      *int64
		locked    *time.Time
	)
	err = tx.QueryRow(ctx, `SELECT confirmed_at, last_step, failed_count, locked_until FROM console_totp
		WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, org, user).Scan(&confirmed, &step, &st.failed, &locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return tx, totpState{}, false, nil
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, totpState{}, false, errTOTPVault
	}
	st.confirmed = confirmed != nil
	if step != nil {
		st.hasStep, st.lastStep = true, *step
	}
	if locked != nil {
		st.lockedUntil = *locked
	}
	return tx, st, true, nil
}

// eraseSlot crypto-erases, inside tx, every open version of one slot except
// keep (a version label, or "" for all of them).
func (t *TOTPVault) eraseSlot(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, slot, keep string) error {
	p := t.txProvider(org, tx)
	path := totpPath(user, slot)
	versions, err := p.db.openUnder(ctx, p.scope, path)
	if err != nil {
		return errTOTPVault
	}
	for _, v := range versions {
		if v.secretID != path || versionString(v.version) == keep {
			continue
		}
		if err := p.Erase(ctx, provider.Ref{Path: v.secretID, Version: versionString(v.version)}); err != nil {
			return errTOTPVault
		}
	}
	return nil
}

func validTOTPLabel(s string) bool {
	if s == "" || len(s) > totpLabelMax || !utf8.ValidString(s) || strings.ContainsRune(s, ':') {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Begin draws a new 20-byte seed from crypto/rand, seals it as the pending
// enrollment of user (an earlier pending one is erased; an active factor is
// left as it is until Confirm) and returns the otpauth URI that carries it.
// The URI is the only time the seed leaves the zone: the caller shows it once
// and keeps no copy.
func (t *TOTPVault) Begin(ctx context.Context, org, user uuid.UUID, account, issuer string) (otpauthURI string, err error) {
	if org == uuid.Nil || user == uuid.Nil || !validTOTPLabel(account) || !validTOTPLabel(issuer) {
		return "", ErrTOTPInvalid
	}
	tx, _, _, err := t.begin(ctx, org, user, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	src := t.rand
	if src == nil {
		src = rand.Reader
	}
	raw := make([]byte, totpSeedBytes)
	defer clear(raw)
	if _, err := io.ReadFull(src, raw); err != nil {
		return "", errTOTPVault
	}
	seed := secret.New(raw)
	defer seed.Wipe()

	p := t.txProvider(org, tx)
	if err := p.checkAvailable(ctx); err != nil {
		return "", errTOTPVault
	}
	meta, err := p.writeTx(ctx, tx, provider.Ref{Path: totpPath(user, totpPending)}, seed)
	if err != nil {
		return "", errTOTPVault
	}
	if err := t.eraseSlot(ctx, tx, org, user, totpPending, meta.Version); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", errTOTPVault
	}
	return keyURI(seed, account, issuer), nil
}

// keyURI is the Key URI an authenticator app scans: label
// "issuer:account", the seed in unpadded base32, and the parameters
// VerifyTOTP checks with.
func keyURI(seed secret.Value, account, issuer string) string {
	var b32 string
	secret.Expose(seed, func(b []byte) { b32 = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b) })
	q := url.Values{
		"secret": {b32}, "issuer": {issuer}, "algorithm": {"SHA1"},
		"digits": {"6"}, "period": {"30"},
	}
	return "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(account) + "?" + q.Encode()
}

// fail records one failed code inside tx and commits it. The fifth failure in
// a row blocks the factor for totpLockout and is answered ErrTOTPLocked.
func (t *TOTPVault) fail(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, st totpState, now time.Time) (bool, error) {
	failed := st.failed + 1
	var lockedUntil *time.Time
	if failed >= totpMaxFailures {
		until := now.Add(totpLockout)
		lockedUntil, failed = &until, 0
	}
	if _, err := tx.Exec(ctx, `UPDATE console_totp SET failed_count = $3, locked_until = $4
		WHERE org_id = $1 AND user_id = $2`, org, user, failed, lockedUntil); err != nil {
		return false, errTOTPVault
	}
	if err := tx.Commit(ctx); err != nil {
		return false, errTOTPVault
	}
	if lockedUntil != nil {
		return false, ErrTOTPLocked
	}
	return false, nil
}

// Confirm checks code against the pending seed. On success the pending seed
// becomes the active one, the earlier active seed and the pending copy are
// crypto-erased, and the matched step is recorded so the same code cannot
// sign in afterwards. A wrong code counts toward the lockout.
func (t *TOTPVault) Confirm(ctx context.Context, org, user uuid.UUID, code string, now time.Time) (bool, error) {
	if org == uuid.Nil || user == uuid.Nil {
		return false, ErrTOTPInvalid
	}
	tx, st, found, err := t.begin(ctx, org, user, false)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if !found {
		return false, ErrTOTPNoPending
	}
	if st.locked(now) {
		return false, ErrTOTPLocked
	}
	p := t.txProvider(org, tx)
	pending, _, err := p.Resolve(ctx, provider.Ref{Path: totpPath(user, totpPending)})
	if errors.Is(err, provider.ErrNotFound) || errors.Is(err, provider.ErrDisabled) {
		return false, ErrTOTPNoPending
	}
	if err != nil {
		return false, errTOTPVault
	}
	defer pending.Wipe()
	step, ok := fingerprint.VerifyTOTP(pending, code, now)
	if !ok {
		return t.fail(ctx, tx, org, user, st, now)
	}
	meta, err := p.writeTx(ctx, tx, provider.Ref{Path: totpPath(user, totpActive)}, pending)
	if err != nil {
		return false, errTOTPVault
	}
	if err := t.eraseSlot(ctx, tx, org, user, totpActive, meta.Version); err != nil {
		return false, err
	}
	if err := t.eraseSlot(ctx, tx, org, user, totpPending, ""); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE console_totp SET confirmed_at = $3, last_step = $4, failed_count = 0, locked_until = NULL
		WHERE org_id = $1 AND user_id = $2`, org, user, now, step); err != nil {
		return false, errTOTPVault
	}
	if err := tx.Commit(ctx); err != nil {
		return false, errTOTPVault
	}
	return true, nil
}

// Verify checks code against the active seed. A step at or before the last
// accepted one is refused (a code is good for one sign-in), and every refusal
// counts toward the lockout: the fifth in a row blocks the factor for
// totpLockout, during which every code, right or not, is ErrTOTPLocked.
func (t *TOTPVault) Verify(ctx context.Context, org, user uuid.UUID, code string, now time.Time) (bool, error) {
	if org == uuid.Nil || user == uuid.Nil {
		return false, ErrTOTPInvalid
	}
	tx, st, found, err := t.begin(ctx, org, user, false)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if !found || !st.confirmed {
		return false, ErrTOTPNotEnrolled
	}
	if st.locked(now) {
		return false, ErrTOTPLocked
	}
	active, _, err := t.txProvider(org, tx).Resolve(ctx, provider.Ref{Path: totpPath(user, totpActive)})
	if err != nil {
		// Confirmed but unreadable: refuse, never fall back to "no factor".
		return false, errTOTPVault
	}
	defer active.Wipe()
	step, ok := fingerprint.VerifyTOTP(active, code, now)
	if !ok || (st.hasStep && step <= st.lastStep) {
		return t.fail(ctx, tx, org, user, st, now)
	}
	if _, err := tx.Exec(ctx, `UPDATE console_totp SET last_step = $3, failed_count = 0, locked_until = NULL
		WHERE org_id = $1 AND user_id = $2`, org, user, step); err != nil {
		return false, errTOTPVault
	}
	if err := tx.Commit(ctx); err != nil {
		return false, errTOTPVault
	}
	return true, nil
}

// Enrolled reports whether user has a confirmed factor.
func (t *TOTPVault) Enrolled(ctx context.Context, org, user uuid.UUID) (bool, error) {
	if org == uuid.Nil || user == uuid.Nil {
		return false, ErrTOTPInvalid
	}
	var confirmed bool
	err := t.local.pool.QueryRow(ctx, `SELECT confirmed_at IS NOT NULL FROM console_totp WHERE org_id = $1 AND user_id = $2`,
		org, user).Scan(&confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, errTOTPVault
	}
	return confirmed, nil
}

// Erase crypto-erases every version of the pending and the active seed of
// user and deletes the state row, in one transaction: afterwards the user has
// no factor, no lockout and nothing left that could be unsealed. Erasing a
// user without a factor is not an error.
func (t *TOTPVault) Erase(ctx context.Context, org, user uuid.UUID) error {
	if org == uuid.Nil || user == uuid.Nil {
		return ErrTOTPInvalid
	}
	tx, _, _, err := t.begin(ctx, org, user, false)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, slot := range []string{totpPending, totpActive} {
		if err := t.eraseSlot(ctx, tx, org, user, slot, ""); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM console_totp WHERE org_id = $1 AND user_id = $2`, org, user); err != nil {
		return errTOTPVault
	}
	if err := tx.Commit(ctx); err != nil {
		return errTOTPVault
	}
	return nil
}
