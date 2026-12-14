package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/config"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/metatext"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const provisionAgentUsage = "usage: keep-server provision-agent --org <uuid> --sponsor <user uuid> --name <name> --grant <perm>[,<perm>] --token-file <absolute path> --ttl <duration, at most 720h>"
const agentGrantsUsage = "usage: keep-server agent-grants --org <uuid> --agent <uuid> (--add|--remove) <perm>"

func agentCommandFail(stderr io.Writer, command string, class apperr.Class, message string) int {
	_, _ = fmt.Fprintf(stderr, "%s failed: error_class=%s: %s\n", command, class, message)
	return 1
}

func runAgentCommand(ctx context.Context, command string, args []string) int {
	return agentCommandFromEnv(ctx, command, args, os.Stdout, os.Stderr)
}

func agentCommandFromEnv(ctx context.Context, command string, args []string, stdout, stderr io.Writer) int {
	cfg, err := config.FromEnv()
	if err != nil {
		return agentCommandFail(stderr, command, apperr.ClassInvalidArgument, "invalid server configuration; KEEP_DATABASE_URL is required")
	}
	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return agentCommandFail(stderr, command, apperr.ClassNotReady, "cannot open the database")
	}
	defer pool.Close()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	if command == "provision-agent" {
		return provisionAgent(ctx, pool, logger, args, stdout, stderr)
	}
	return agentGrants(ctx, pool, logger, args, stdout, stderr)
}

// This allowlist is deliberately independent of the permission vocabulary:
// operator provisioning must never turn a newly introduced permission into
// a grantable one implicitly. In particular, approve is human-only.
func validAgentGrant(permission string) bool {
	switch permission {
	case "rotate", "create_ref", "adopt_carrier":
		return true
	default:
		return false
	}
}

func provisionAgentReceipt(out io.Writer, org, agent uuid.UUID, issued identity.IssueResult, dest string, grants []string) {
	_, _ = fmt.Fprintf(out, "org_id=%s\nagent_id=%s\ntoken_id=%s\nexpires_at=%s\ntoken_file=%s\ngrants=%s\n", org, agent, issued.TokenID, issued.ExpiresAt.UTC().Format(time.RFC3339), dest, strings.Join(grants, ","))
}

func agentRecord(org uuid.UUID, scope, command string, action audit.Action, reason string) audit.Record {
	return audit.Record{
		OrgID: org.String(), Scope: scope,
		Actor:  audit.Actor{Type: audit.ActorSystem, ID: "keep-server-" + command, Via: audit.ViaCLI},
		Intent: audit.Intent{Reason: audit.NewReason(reason)}, Action: action,
		Result: audit.Result{Status: audit.StatusOK},
	}
}

func provisionAgent(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, args []string, stdout, stderr io.Writer) int {
	fail := func(class apperr.Class, message string) int {
		return agentCommandFail(stderr, "provision-agent", class, message)
	}
	fs := flag.NewFlagSet("provision-agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	orgArg := fs.String("org", "", "")
	sponsorArg := fs.String("sponsor", "", "")
	name := fs.String("name", "", "")
	grantArg := fs.String("grant", "", "")
	tokenFile := fs.String("token-file", "", "")
	ttlArg := fs.String("ttl", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *orgArg == "" || *sponsorArg == "" || *name == "" || *grantArg == "" || *tokenFile == "" {
		_, _ = fmt.Fprintln(stderr, provisionAgentUsage)
		return 2
	}
	org, err := uuid.Parse(*orgArg)
	if err != nil || org == uuid.Nil {
		return fail(apperr.ClassInvalidArgument, "--org must be a nonzero uuid")
	}
	sponsor, err := uuid.Parse(*sponsorArg)
	if err != nil || sponsor == uuid.Nil {
		return fail(apperr.ClassInvalidArgument, "--sponsor must be a nonzero uuid")
	}
	ttl, err := time.ParseDuration(*ttlArg)
	if err != nil || ttl <= 0 || ttl > bootstrapMaxTTL {
		return fail(apperr.ClassInvalidArgument, "--ttl is required, positive and at most 720h")
	}
	if strings.TrimSpace(*name) == "" || metatext.Validate("name", *name, metatext.NameLimit) != nil {
		return fail(apperr.ClassInvalidArgument, "--name must be valid single-line metadata of at most 128 runes")
	}
	grants := strings.Split(*grantArg, ",")
	seen := make(map[string]bool)
	unique := make([]string, 0, len(grants))
	for _, permission := range grants {
		if !validAgentGrant(permission) {
			return fail(apperr.ClassInvalidArgument, "grant must be rotate, create_ref or adopt_carrier")
		}
		if !seen[permission] {
			unique = append(unique, permission)
			seen[permission] = true
		}
	}
	grants = unique
	sort.Strings(grants)
	if !filepath.IsAbs(*tokenFile) {
		return fail(apperr.ClassInvalidArgument, "--token-file must be an absolute path")
	}
	dest := filepath.Clean(*tokenFile)
	if _, err := os.Lstat(dest); err == nil {
		return fail(apperr.ClassAlreadyExists, "token file already exists; it is never overwritten")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail(apperr.ClassInvalidArgument, "cannot inspect the token file destination")
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fail(apperr.ClassInternal, "cannot begin the transaction")
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	scope := tenancy.Org(org).String()
	// Hold both rows until commit: concurrent suspension or role removal must
	// serialize with provisioning rather than invalidate its sponsor check.
	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM users WHERE org_id=$1 AND id=$2 FOR SHARE`, org, sponsor).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(apperr.ClassNotFound, "sponsor not found in this organization")
	}
	if err != nil {
		return fail(apperr.ClassInternal, "cannot read the sponsor")
	}
	var role string
	err = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE org_id=$1 AND user_id=$2 AND scope=$3 FOR SHARE`, org, sponsor, scope).Scan(&role)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail(apperr.ClassInternal, "cannot read the sponsor role")
	}
	if status != "active" || role != "admin" {
		return fail(apperr.ClassPermissionDenied, "sponsor is not an active admin of the organization")
	}
	agent, err := tenancy.New(pool).CreateAgentTx(ctx, tx, org, sponsor, *name)
	if err != nil {
		return fail(apperr.ClassInternal, "cannot create the agent")
	}
	for _, permission := range grants {
		if _, err = tx.Exec(ctx, `INSERT INTO agent_grants (id, org_id, agent_id, permission) VALUES ($1,$2,$3,$4)`, uuid.New(), org, agent.ID, permission); err != nil {
			return fail(apperr.ClassInternal, "cannot write the agent grants")
		}
	}
	tokenID := uuid.New()
	expires := time.Now().UTC().Add(ttl)
	journal := audit.NewJournal(pool).WithLogger(logger)
	record, err := journal.AppendTx(ctx, tx, agentRecord(org, scope, "provision-agent", audit.ActionAgentProvision,
		fmt.Sprintf("agent_id=%s sponsor_id=%s token_id=%s grants=%s", agent.ID, sponsor, tokenID, strings.Join(grants, ","))))
	if err != nil {
		return fail(apperr.ClassInternal, "cannot write the audit record")
	}
	// No token exists until the audit append has succeeded in this transaction.
	issued, err := identity.NewRepo(pool).IssueTx(ctx, tx, identity.IssueParams{OrgID: org, Kind: identity.KindAgent, PrincipalID: agent.ID, Scope: scope, ExpiresAt: &expires, TokenID: tokenID})
	if err != nil {
		return fail(apperr.ClassInternal, "cannot issue the agent token")
	}
	// Exclusive publication is inside the transaction: a file failure rolls
	// back agent, grants, token and journal, including a raced existing file.
	if err = writeTokenFile(dest, issued.Token); err != nil {
		return fail(apperr.ClassInternal, "cannot write the token file")
	}
	if err = tx.Commit(ctx); err != nil {
		if os.Remove(dest) != nil {
			return fail(apperr.ClassInternal, "cannot commit the transaction or remove the token file")
		}
		return fail(apperr.ClassInternal, "cannot commit the transaction")
	}
	journal.LogCommitted(ctx, record)
	provisionAgentReceipt(stdout, org, agent.ID, issued, dest, grants)
	return 0
}

func agentGrants(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, args []string, stdout, stderr io.Writer) int {
	fail := func(class apperr.Class, message string) int {
		return agentCommandFail(stderr, "agent-grants", class, message)
	}
	fs := flag.NewFlagSet("agent-grants", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	orgArg := fs.String("org", "", "")
	agentArg := fs.String("agent", "", "")
	add := fs.String("add", "", "")
	remove := fs.String("remove", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *orgArg == "" || *agentArg == "" || (*add == "") == (*remove == "") {
		_, _ = fmt.Fprintln(stderr, agentGrantsUsage)
		return 2
	}
	org, err := uuid.Parse(*orgArg)
	if err != nil || org == uuid.Nil {
		return fail(apperr.ClassInvalidArgument, "--org must be a nonzero uuid")
	}
	agent, err := uuid.Parse(*agentArg)
	if err != nil || agent == uuid.Nil {
		return fail(apperr.ClassInvalidArgument, "--agent must be a nonzero uuid")
	}
	permission, action := *add, audit.ActionAgentGrant
	if *remove != "" {
		permission, action = *remove, audit.ActionAgentRevoke
	}
	if !validAgentGrant(permission) {
		return fail(apperr.ClassInvalidArgument, "grant must be rotate, create_ref or adopt_carrier")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fail(apperr.ClassInternal, "cannot begin the transaction")
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM agents WHERE org_id=$1 AND id=$2 FOR UPDATE`, org, agent).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(apperr.ClassNotFound, "agent not found in this organization")
	}
	if err != nil {
		return fail(apperr.ClassInternal, "cannot read the agent")
	}
	if action == audit.ActionAgentGrant {
		_, err = tx.Exec(ctx, `INSERT INTO agent_grants (id, org_id, agent_id, permission) VALUES ($1,$2,$3,$4) ON CONFLICT (agent_id,permission) DO NOTHING`, uuid.New(), org, agent, permission)
	} else {
		_, err = tx.Exec(ctx, `DELETE FROM agent_grants WHERE org_id=$1 AND agent_id=$2 AND permission=$3`, org, agent, permission)
	}
	if err != nil {
		return fail(apperr.ClassInternal, "cannot update the agent grant")
	}
	journal := audit.NewJournal(pool).WithLogger(logger)
	record, err := journal.AppendTx(ctx, tx, agentRecord(org, tenancy.Org(org).String(), "agent-grants", action, fmt.Sprintf("agent_id=%s permission=%s", agent, permission)))
	if err != nil {
		return fail(apperr.ClassInternal, "cannot write the audit record")
	}
	if err = tx.Commit(ctx); err != nil {
		return fail(apperr.ClassInternal, "cannot commit the transaction")
	}
	journal.LogCommitted(ctx, record)
	_, _ = fmt.Fprintf(stdout, "org_id=%s\nagent_id=%s\naction=%s\ngrant=%s\n", org, agent, action, permission)
	return 0
}
