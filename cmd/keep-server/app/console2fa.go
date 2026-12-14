package app

// keep-server console-2fa and console-2fa-reset: the host administrator's
// two levers on the console's second factor (R5).
//
// console-2fa --org <uuid> --require on|off turns the organization's
// requirement on or off and journals the change. "on" is refused while no
// user who may approve has a confirmed TOTP: the requirement would lock
// every approver out of the console.
//
// console-2fa-reset --org <uuid> --user <uuid> crypto-erases the user's TOTP,
// deletes the user's recovery codes and opens a one-hour enrollment window,
// journaled. stdout carries ids and counts only; neither command reads or
// prints a seed or a code.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/entire-vc/evc-keep/internal/api"
	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/builtin"
	"github.com/entire-vc/evc-keep/internal/config"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	console2FAUsage      = "usage: keep-server console-2fa --org <uuid> --require on|off"
	console2FAResetUsage = "usage: keep-server console-2fa-reset --org <uuid> --user <uuid>"
	console2FAActor      = "keep-server-console-2fa"
	console2FAResetActor = "keep-server-console-2fa-reset"
	// consoleEnrollWindow is how long a reset user may enrol a new factor.
	consoleEnrollWindow = time.Hour
)

// consoleTOTP adapts the zone's vault to api.ConsoleTOTP: the vault's
// refusals become api.ErrSecondFactorRefused (403 in the console); any
// other error stays an outage.
type consoleTOTP struct{ v *builtin.TOTPVault }

var _ api.ConsoleTOTP = consoleTOTP{}

func totpErr(err error) error {
	switch {
	case errors.Is(err, builtin.ErrTOTPLocked), errors.Is(err, builtin.ErrTOTPNotEnrolled),
		errors.Is(err, builtin.ErrTOTPNoPending), errors.Is(err, builtin.ErrTOTPInvalid):
		return api.ErrSecondFactorRefused
	}
	return err
}

func (t consoleTOTP) Begin(ctx context.Context, org, user uuid.UUID, account, issuer string) (string, error) {
	uri, err := t.v.Begin(ctx, org, user, account, issuer)
	return uri, totpErr(err)
}

func (t consoleTOTP) Confirm(ctx context.Context, org, user uuid.UUID, code string, now time.Time) (bool, error) {
	ok, err := t.v.Confirm(ctx, org, user, code, now)
	return ok, totpErr(err)
}

func (t consoleTOTP) Verify(ctx context.Context, org, user uuid.UUID, code string, now time.Time) (bool, error) {
	ok, err := t.v.Verify(ctx, org, user, code, now)
	return ok, totpErr(err)
}

func (t consoleTOTP) Enrolled(ctx context.Context, org, user uuid.UUID) (bool, error) {
	return t.v.Enrolled(ctx, org, user)
}

// console2FAStore is what both commands need: the identity repository and
// the TOTP vault over the server's own database and root key.
type console2FAStore struct {
	ir    *identity.Repo
	vault *builtin.TOTPVault
}

func openConsole2FAStore(ctx context.Context, stderr io.Writer, name string) (console2FAStore, func(), int) {
	cfg, err := config.FromEnv()
	if err != nil {
		return console2FAStore{}, nil, console2FAFail(stderr, name, apperr.ClassInvalidArgument, err.Error())
	}
	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return console2FAStore{}, nil, console2FAFail(stderr, name, apperr.ClassNotReady, "cannot open the database")
	}
	st, err := newConsole2FAStore(pool, cfg.RootKeyFile, cfg.RootKeyID)
	if err != nil {
		pool.Close()
		return console2FAStore{}, nil, console2FAFail(stderr, name, apperr.ClassNotReady, "cannot open the root key")
	}
	return st, pool.Close, 0
}

func newConsole2FAStore(pool *pgxpool.Pool, rootKeyFile, rootKeyID string) (console2FAStore, error) {
	local, err := builtin.OpenLocalFile(pool, rootKeyFile, rootKeyID, slog.New(slog.NewJSONHandler(io.Discard, nil)), func(builtin.KeyEvent) {})
	if err != nil {
		return console2FAStore{}, err
	}
	return console2FAStore{ir: identity.NewRepo(pool), vault: local.TOTPVault()}, nil
}

// console2FAFail prints a refusal as class + template; never a foreign
// err.Error(), which could carry a DSN fragment or a path.
func console2FAFail(stderr io.Writer, name string, class apperr.Class, message string) int {
	_, _ = fmt.Fprintf(stderr, "%s failed: error_class=%s: %s\n", name, class, message)
	return 1
}

func runConsole2FA(ctx context.Context, args []string) int {
	if code := console2FAArgsOK(args, os.Stderr); code != 0 {
		return code
	}
	st, closeFn, code := openConsole2FAStore(ctx, os.Stderr, "console-2fa")
	if code != 0 {
		return code
	}
	defer closeFn()
	return console2FA(ctx, st, args, os.Stdout, os.Stderr)
}

func runConsole2FAReset(ctx context.Context, args []string) int {
	if _, _, code := console2FAResetArgs(args, os.Stderr); code != 0 {
		return code
	}
	st, closeFn, code := openConsole2FAStore(ctx, os.Stderr, "console-2fa-reset")
	if code != 0 {
		return code
	}
	defer closeFn()
	return console2FAReset(ctx, st, args, os.Stdout, os.Stderr)
}

func parseConsole2FA(args []string) (org uuid.UUID, on bool, ok bool) {
	fs := flag.NewFlagSet("console-2fa", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	orgArg := fs.String("org", "", "")
	require := fs.String("require", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*require != "on" && *require != "off") {
		return uuid.Nil, false, false
	}
	id, err := uuid.Parse(*orgArg)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, false, false
	}
	return id, *require == "on", true
}

func console2FAArgsOK(args []string, stderr io.Writer) int {
	if _, _, ok := parseConsole2FA(args); !ok {
		_, _ = fmt.Fprintln(stderr, console2FAUsage)
		return 2
	}
	return 0
}

func console2FA(ctx context.Context, st console2FAStore, args []string, stdout, stderr io.Writer) int {
	const name = "console-2fa"
	org, on, ok := parseConsole2FA(args)
	if !ok {
		_, _ = fmt.Fprintln(stderr, console2FAUsage)
		return 2
	}
	if on {
		approvers, err := st.ir.Approvers(ctx, org)
		if err != nil {
			return console2FAFail(stderr, name, apperr.ClassNotReady, "cannot read the organization's approvers")
		}
		ready := 0
		for _, u := range approvers {
			enrolled, err := st.vault.Enrolled(ctx, org, u)
			if err != nil {
				return console2FAFail(stderr, name, apperr.ClassNotReady, "cannot read the second factor state")
			}
			if enrolled {
				ready++
			}
		}
		if ready == 0 {
			return console2FAFail(stderr, name, apperr.ClassNotReady,
				"no user who may approve has a confirmed TOTP; requiring a second factor now would lock every approver out. Nothing changed")
		}
	}
	err := st.ir.SetRequire2FA(ctx, org, on, console2FAActor)
	switch {
	case errors.Is(err, identity.ErrOrgNotFound):
		return console2FAFail(stderr, name, apperr.ClassNotFound, "organization not found")
	case err != nil:
		return console2FAFail(stderr, name, apperr.ClassInternal, "cannot store the setting")
	}
	state := "off"
	if on {
		state = "on"
	}
	_, _ = fmt.Fprintf(stdout, "org_id=%s console_require_2fa=%s\n", org, state)
	return 0
}

func console2FAResetArgs(args []string, stderr io.Writer) (org, user uuid.UUID, code int) {
	fs := flag.NewFlagSet("console-2fa-reset", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	orgArg := fs.String("org", "", "")
	userArg := fs.String("user", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, console2FAResetUsage)
		return uuid.Nil, uuid.Nil, 2
	}
	o, err1 := uuid.Parse(*orgArg)
	u, err2 := uuid.Parse(*userArg)
	if err1 != nil || err2 != nil || o == uuid.Nil || u == uuid.Nil {
		_, _ = fmt.Fprintln(stderr, console2FAResetUsage)
		return uuid.Nil, uuid.Nil, 2
	}
	return o, u, 0
}

func console2FAReset(ctx context.Context, st console2FAStore, args []string, stdout, stderr io.Writer) int {
	const name = "console-2fa-reset"
	org, user, code := console2FAResetArgs(args, stderr)
	if code != 0 {
		return code
	}
	// The factor first: should a later step fail, the person has no TOTP
	// and the command is simply run again.
	if err := st.vault.Erase(ctx, org, user); err != nil {
		if errors.Is(err, builtin.ErrTOTPInvalid) {
			return console2FAFail(stderr, name, apperr.ClassNotFound, "user not found in the organization")
		}
		return console2FAFail(stderr, name, apperr.ClassInternal, "cannot erase the second factor")
	}
	revoked, err := st.ir.ResetSecondFactor(ctx, org, user, consoleEnrollWindow, console2FAResetActor)
	switch {
	case errors.Is(err, identity.ErrPrincipalNotFound):
		return console2FAFail(stderr, name, apperr.ClassNotFound, "user not found in the organization")
	case err != nil:
		return console2FAFail(stderr, name, apperr.ClassInternal, "the second factor was erased but the recovery codes and the window were not stored; run the command again")
	}
	_, _ = fmt.Fprintf(stdout, "org_id=%s user_id=%s totp=erased recovery_codes_revoked=%d enroll_window_minutes=%d\n",
		org, user, revoked, int(consoleEnrollWindow/time.Minute))
	return 0
}
