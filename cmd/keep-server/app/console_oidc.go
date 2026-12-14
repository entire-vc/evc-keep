package app

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/config"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/google/uuid"
)

const consoleOIDCUsage = "usage: keep-server console-oidc --org <uuid> --issuer <https-url> --client-id <id> [--subject-scheme oidc|mesh] [--enabled on|off] [--token-login on|off]"

func consoleOIDCArgs(args []string, stderr io.Writer) (uuid.UUID, identity.ConsoleOIDC, int) {
	fs := flag.NewFlagSet("console-oidc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	orgFlag := fs.String("org", "", "organization UUID")
	issuer := fs.String("issuer", "", "OIDC issuer")
	client := fs.String("client-id", "", "public client id")
	scheme := fs.String("subject-scheme", identity.SubjectSchemeOIDC, "subject reference scheme")
	enabled := fs.String("enabled", "on", "enable OIDC")
	token := fs.String("token-login", "on", "allow console token login")
	fail := func() (uuid.UUID, identity.ConsoleOIDC, int) {
		_, _ = fmt.Fprintln(stderr, consoleOIDCUsage)
		return uuid.Nil, identity.ConsoleOIDC{}, 2
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return fail()
	}
	org, err := uuid.Parse(*orgFlag)
	if err != nil || org == uuid.Nil || (*enabled != "on" && *enabled != "off") || (*token != "on" && *token != "off") {
		return fail()
	}
	c := identity.ConsoleOIDC{Issuer: *issuer, ClientID: *client, SubjectScheme: *scheme, Enabled: *enabled == "on", TokenLogin: *token == "on"}
	if err := c.Validate(); err != nil {
		return fail()
	}
	return org, c, 0
}

func consoleOIDC(ctx context.Context, ir *identity.Repo, args []string, stdout, stderr io.Writer) int {
	org, c, code := consoleOIDCArgs(args, stderr)
	if code != 0 {
		return code
	}
	if err := ir.SetConsoleOIDC(ctx, org, c, "keep-server-console-oidc"); err != nil {
		return console2FAFail(stderr, "console-oidc", apperr.ClassInvalidArgument, "configuration refused or unavailable")
	}
	_, _ = fmt.Fprintf(stdout, "org=%s oidc=%t token_login=%t subject_scheme=%s\n", org, c.Enabled, c.TokenLogin, c.SubjectScheme)
	return 0
}

func runConsoleOIDC(ctx context.Context, args []string) int {
	if _, _, code := consoleOIDCArgs(args, os.Stderr); code != 0 {
		return code
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return console2FAFail(os.Stderr, "console-oidc", apperr.ClassInvalidArgument, "server configuration unavailable")
	}
	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return console2FAFail(os.Stderr, "console-oidc", apperr.ClassNotReady, "cannot open the database")
	}
	defer pool.Close()
	return consoleOIDC(ctx, identity.NewRepo(pool), args, os.Stdout, os.Stderr)
}
