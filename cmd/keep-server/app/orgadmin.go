package app

// keep-server org-admin --org <uuid> --user <uuid> --set on|off grants or
// removes a user's admin role at the organization scope, journaled in the
// same transaction (action org.membership.changed, actor
// keep-server-org-admin via cli). It is the supported path for giving the
// organization's owner the role that the console-2fa guard counts, instead
// of SQL that bypasses the journal.
//
// Only a user of that organization qualifies. "off" is refused for the last
// org-scope admin, and, while the console requires a second factor, when no
// remaining approver would have a confirmed TOTP: the same state
// console-2fa --require on refuses. stdout carries ids and role names only.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

const (
	orgAdminUsage = "usage: keep-server org-admin --org <uuid> --user <uuid> --set on|off"
	orgAdminActor = "keep-server-org-admin"
)

func runOrgAdmin(ctx context.Context, args []string) int {
	if _, _, _, code := orgAdminArgs(args, os.Stderr); code != 0 {
		return code
	}
	st, closeFn, code := openConsole2FAStore(ctx, os.Stderr, "org-admin")
	if code != 0 {
		return code
	}
	defer closeFn()
	return orgAdmin(ctx, st, args, os.Stdout, os.Stderr)
}

func orgAdminArgs(args []string, stderr io.Writer) (org, user uuid.UUID, on bool, code int) {
	fs := flag.NewFlagSet("org-admin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	orgArg := fs.String("org", "", "")
	userArg := fs.String("user", "", "")
	set := fs.String("set", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*set != "on" && *set != "off") {
		_, _ = fmt.Fprintln(stderr, orgAdminUsage)
		return uuid.Nil, uuid.Nil, false, 2
	}
	o, err1 := uuid.Parse(*orgArg)
	u, err2 := uuid.Parse(*userArg)
	if err1 != nil || err2 != nil || o == uuid.Nil || u == uuid.Nil {
		_, _ = fmt.Fprintln(stderr, orgAdminUsage)
		return uuid.Nil, uuid.Nil, false, 2
	}
	return o, u, *set == "on", 0
}

func orgAdmin(ctx context.Context, st console2FAStore, args []string, stdout, stderr io.Writer) int {
	const name = "org-admin"
	org, user, on, code := orgAdminArgs(args, stderr)
	if code != 0 {
		return code
	}
	enrolled := func(ctx context.Context, u uuid.UUID) (bool, error) { return st.vault.Enrolled(ctx, org, u) }
	change, err := st.ir.SetOrgAdmin(ctx, org, user, on, orgAdminActor, enrolled)
	switch {
	case errors.Is(err, identity.ErrOrgNotFound):
		return console2FAFail(stderr, name, apperr.ClassNotFound, "organization not found")
	case errors.Is(err, identity.ErrPrincipalNotFound):
		return console2FAFail(stderr, name, apperr.ClassNotFound,
			"no user with this id in the organization; agents, services and users of other organizations cannot be admins. Nothing changed")
	case errors.Is(err, identity.ErrLastOrgAdmin):
		return console2FAFail(stderr, name, apperr.ClassNotReady,
			"this is the organization's last admin; grant the role to another user first. Nothing changed")
	case errors.Is(err, identity.ErrNoEnrolledApprover):
		return console2FAFail(stderr, name, apperr.ClassNotReady,
			"the console requires a second factor and no remaining user who may approve has a confirmed TOTP. Nothing changed")
	case err != nil:
		return console2FAFail(stderr, name, apperr.ClassInternal, "cannot store the role. Nothing changed")
	}
	_, _ = fmt.Fprintf(stdout, "org_id=%s user_id=%s org_role=%s previous=%s\n",
		org, user, identity.RoleOrNone(change.Current), identity.RoleOrNone(change.Previous))
	return 0
}
