package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestProvisionAgent_ReceiptCanary(t *testing.T) {
	c := canary.New()
	if !c.In(c.Value(1)) || !c.In(hex.EncodeToString([]byte(c.Value(1)))) {
		t.Fatal("canary detector is blind")
	}
	var out bytes.Buffer
	expires := time.Now().UTC().Add(time.Hour)
	issued := identity.IssueResult{TokenID: uuid.New(), Token: identity.NewToken(c.Value(1)), ExpiresAt: &expires}
	provisionAgentReceipt(&out, uuid.New(), uuid.New(), issued, "/tmp/operator.token", []string{"adopt_carrier"})
	if out.Len() == 0 {
		t.Fatal("stdout interception is empty")
	}
	if c.In(out.String()) {
		t.Fatal("token canary leaked into stdout")
	}
}

func runProvision(t *testing.T, pool *pgxpool.Pool, args ...string) bootstrapRun {
	t.Helper()
	var out, errb, logb bytes.Buffer
	code := provisionAgent(context.Background(), pool, obs.New(&logb), args, &out, &errb)
	return bootstrapRun{code: code, stdout: out.String(), stderr: errb.String(), log: logb.String()}
}

func runGrants(t *testing.T, pool *pgxpool.Pool, args ...string) bootstrapRun {
	t.Helper()
	var out, errb, logb bytes.Buffer
	code := agentGrants(context.Background(), pool, obs.New(&logb), args, &out, &errb)
	return bootstrapRun{code: code, stdout: out.String(), stderr: errb.String(), log: logb.String()}
}

func provisionArgs(f issueFixture, path string, extra ...string) []string {
	return append([]string{"--org", f.org.String(), "--sponsor", f.admin.String(), "--name", "operator-agent", "--grant", "adopt_carrier", "--token-file", path, "--ttl", "24h"}, extra...)
}

// Compare entire rows, not just counts; never print their contents on failure.
func agentDBSnapshot(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var result string
	for _, table := range []string{"organizations", "users", "memberships", "agents", "agent_grants", "tokens", "audit_records", "audit_chain_heads"} {
		var rows string
		if err := pool.QueryRow(context.Background(), `SELECT coalesce(string_agg(row::text, E'\n' ORDER BY row::text), '') FROM (SELECT to_jsonb(t) AS row FROM `+table+` t) s`).Scan(&rows); err != nil {
			t.Fatal("cannot snapshot database")
		}
		result += table + ":" + rows + "\n"
	}
	return result
}

func TestProvisionAgent_TokenOnlyInFile(t *testing.T) {
	pool := testPool(t)
	f := newIssueFixture(t, pool, "provision")
	// Enforce ordering at the database boundary, independently of the command:
	// the token insert must already see its provision record in this transaction.
	_, err := pool.Exec(context.Background(), `CREATE FUNCTION require_provision_audit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
	  IF NOT EXISTS (SELECT 1 FROM audit_records WHERE org_id=NEW.org_id::text
	    AND action='agent.provision' AND intent_reason LIKE '%' || NEW.id::text || '%') THEN
	    RAISE EXCEPTION 'provision audit must precede token';
	  END IF;
	  RETURN NEW;
	END $$;
	CREATE TRIGGER require_provision_audit BEFORE INSERT ON tokens FOR EACH ROW EXECUTE FUNCTION require_provision_audit()`)
	must(t, err)
	path := filepath.Join(t.TempDir(), "agent.token")
	res := runProvision(t, pool, provisionArgs(f, path, "--grant", "rotate,adopt_carrier,create_ref,rotate")...)
	if res.code != 0 {
		t.Fatalf("provision refused: %s", res.stderr)
	}
	token := readToken(t, path)
	if !strings.HasPrefix(token, "keep_a_") || !tokenIn(token, token) {
		t.Fatal("file does not contain an agent token, or detector is blind")
	}
	var journal string
	must(t, pool.QueryRow(context.Background(), `SELECT string_agg(to_jsonb(a)::text, E'\n') FROM audit_records a`).Scan(&journal))
	if res.stdout == "" || res.log == "" || journal == "" {
		t.Fatal("empty interception")
	}
	for name, surface := range map[string]string{"stdout": res.stdout, "stderr": res.stderr, "log": res.log, "journal": journal} {
		if tokenIn(token, surface) {
			t.Errorf("token leaked into %s", name)
		}
	}
	st, err := os.Stat(path)
	must(t, err)
	if st.Mode().Perm() != 0o600 {
		t.Fatal("token file is not 0600")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	must(t, err)
	if len(entries) != 1 {
		t.Fatal("token directory contains extra files")
	}
	ids := identity.NewRepo(pool)
	p, err := ids.Authenticate(context.Background(), identity.NewToken(token))
	must(t, err)
	if p.Kind != identity.KindAgent || p.OrgID != f.org || p.Scope != tenancy.Org(f.org).String() {
		t.Fatal("wrong agent principal")
	}
	a, err := tenancy.New(pool).GetAgent(context.Background(), f.org, p.ID)
	must(t, err)
	if a.SponsorUserID != f.admin || a.Status != "active" {
		t.Fatal("wrong sponsor or inactive agent")
	}
	explicit, err := ids.AgentExplicitGrants(context.Background(), f.org, p.ID)
	must(t, err)
	if len(explicit) != 3 || !explicit[identity.PermAdoptCarrier] || !explicit[identity.PermRotate] || !explicit[identity.PermCreateRef] || explicit[identity.PermApprove] {
		t.Fatal("wrong explicit grants")
	}
	var tokenID uuid.UUID
	var expires time.Time
	must(t, pool.QueryRow(context.Background(), `SELECT id,expires_at FROM tokens WHERE principal_id=$1`, p.ID).Scan(&tokenID, &expires))
	if d := time.Until(expires); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatal("TTL not applied")
	}
	want := fmt.Sprintf("org_id=%s\nagent_id=%s\ntoken_id=%s\nexpires_at=%s\ntoken_file=%s\ngrants=adopt_carrier,create_ref,rotate\n", f.org, p.ID, tokenID, expires.UTC().Format(time.RFC3339), path)
	if res.stdout != want {
		t.Fatal("receipt does not contain exactly the promised metadata")
	}
	var n int
	must(t, pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_records WHERE org_id=$1 AND action='agent.provision' AND actor_via='cli' AND result_status='ok'`, f.org.String()).Scan(&n))
	if n != 1 {
		t.Fatal("missing provision journal record")
	}
	var reason string
	must(t, pool.QueryRow(context.Background(), `SELECT intent_reason FROM audit_records WHERE org_id=$1 AND action='agent.provision'`, f.org.String()).Scan(&reason))
	for _, field := range []string{p.ID.String(), f.admin.String(), tokenID.String(), "grants=adopt_carrier,create_ref,rotate"} {
		if !strings.Contains(reason, field) {
			t.Fatal("journal omits provision metadata")
		}
	}
	verified, err := audit.Verify(context.Background(), pool, f.org.String())
	if err != nil || !verified.OK {
		t.Fatal("journal verification failed")
	}
}

func TestProvisionAgent_Refusals(t *testing.T) {
	for _, tc := range []struct {
		name, flag, value, class string
		setup                    string
	}{
		{"approve", "--grant", "approve", "invalid_argument", ""},
		{"unknown", "--grant", "unknown", "invalid_argument", ""},
		{"mixed", "--grant", "rotate,approve", "invalid_argument", ""},
		{"empty-entry", "--grant", "rotate,", "invalid_argument", ""},
		{"member", "", "", "permission_denied", "member"},
		{"missing-role", "", "", "permission_denied", "missing-role"},
		{"inactive", "", "", "permission_denied", "inactive"},
		{"foreign", "", "", "not_found", "foreign"},
		{"existing-file", "", "", "already_exists", "file"},
		{"existing-symlink", "", "", "already_exists", "symlink"},
		{"missing-directory", "", "", "internal", "missing-directory"},
		{"long-ttl", "--ttl", "721h", "invalid_argument", ""},
		{"zero-ttl", "--ttl", "0h", "invalid_argument", ""},
		{"bad-name", "--name", "bad\nname", "invalid_argument", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := testPool(t)
			f := newIssueFixture(t, pool, "refusal")
			path := filepath.Join(t.TempDir(), "agent.token")
			switch tc.setup {
			case "member":
				_, err := pool.Exec(context.Background(), `UPDATE memberships SET role='member' WHERE user_id=$1`, f.admin)
				must(t, err)
			case "missing-role":
				_, err := pool.Exec(context.Background(), `DELETE FROM memberships WHERE user_id=$1`, f.admin)
				must(t, err)
			case "inactive":
				_, err := pool.Exec(context.Background(), `UPDATE users SET status='removed',removed_at=now() WHERE id=$1`, f.admin)
				must(t, err)
			case "foreign":
				other := newIssueFixture(t, pool, "foreign")
				f.admin = other.admin
			case "file":
				must(t, os.WriteFile(path, []byte("existing\n"), 0o600))
			case "symlink":
				must(t, os.Symlink(filepath.Join(t.TempDir(), "absent"), path))
			case "missing-directory":
				path = filepath.Join(path, "agent.token")
			}
			args := provisionArgs(f, path)
			if tc.flag != "" {
				args = append(args, tc.flag, tc.value)
			}
			before := agentDBSnapshot(t, pool)
			res := runProvision(t, pool, args...)
			if res.code == 0 || res.stdout != "" || !strings.Contains(res.stderr, "error_class="+tc.class+":") {
				t.Fatalf("wrong refusal: exit=%d stderr=%s", res.code, res.stderr)
			}
			if agentDBSnapshot(t, pool) != before {
				t.Fatal("refusal changed database rows")
			}
			if tc.setup == "file" {
				b, err := os.ReadFile(path) //nolint:gosec // G304: the existing file was created in this test's temp directory
				must(t, err)
				if string(b) != "existing\n" {
					t.Fatal("existing token file was overwritten")
				}
			} else if tc.setup != "symlink" {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refusal published a token file")
				}
			}
		})
	}
}

func TestProvisionAgent_RollbackAndErrorCanary(t *testing.T) {
	for _, stage := range []string{"audit", "token", "file", "commit"} {
		t.Run(stage, func(t *testing.T) {
			pool := testPool(t)
			f := newIssueFixture(t, pool, "rollback")
			c := canary.New()
			if !c.In(c.Value(1)) {
				t.Fatal("canary detector is blind")
			}
			path := filepath.Join(t.TempDir(), "agent.token")
			var captured identity.Token
			if stage == "file" {
				orig := writeTokenFile
				writeTokenFile = func(_ string, tok identity.Token) error { captured = tok; return errors.New(c.Value(1)) }
				t.Cleanup(func() { writeTokenFile = orig })
			} else {
				table, event := "audit_records", "BEFORE INSERT"
				switch stage {
				case "token":
					table = "tokens"
				case "commit":
					table = "tokens"
					event = "AFTER INSERT"
				}
				// Database-injected errors are untrusted external text, deliberately
				// containing a fresh fake canary. The trigger never prints its value.
				_, err := pool.Exec(context.Background(), `CREATE FUNCTION refuse_provision() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '%', TG_ARGV[0]; END $$`)
				must(t, err)
				prefix, suffix := "CREATE TRIGGER", ""
				if stage == "commit" {
					prefix = "CREATE CONSTRAINT TRIGGER"
					suffix = " DEFERRABLE INITIALLY DEFERRED"
				}
				_, err = pool.Exec(context.Background(), prefix+` refuse_provision `+event+` ON `+table+suffix+` FOR EACH ROW EXECUTE FUNCTION refuse_provision(`+"'"+strings.ReplaceAll(c.Value(1), "'", "''")+"')")
				must(t, err)
			}
			before := agentDBSnapshot(t, pool)
			res := runProvision(t, pool, provisionArgs(f, path)...)
			want := map[string]string{
				"audit":  "cannot write the audit record",
				"token":  "cannot issue the agent token",
				"file":   "cannot write the token file",
				"commit": "cannot commit the transaction",
			}[stage]
			if res.code == 0 || res.stdout != "" || res.stderr != "provision-agent failed: error_class=internal: "+want+"\n" {
				t.Fatal("failure did not refuse with a closed error")
			}
			if stage == "file" && captured.IsZero() {
				t.Fatal("token write boundary was not reached")
			}
			if c.In(res.stdout + res.stderr + res.log) {
				t.Fatal("error canary leaked")
			}
			if agentDBSnapshot(t, pool) != before {
				t.Fatal("failed transaction changed rows")
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failure left a token file")
			}
		})
	}
}

func TestAgentGrants_AddRemoveAndRefusals(t *testing.T) {
	pool := testPool(t)
	f := newIssueFixture(t, pool, "grants")
	path := filepath.Join(t.TempDir(), "agent.token")
	if r := runProvision(t, pool, provisionArgs(f, path, "--grant", "rotate")...); r.code != 0 {
		t.Fatal(r.stderr)
	}
	p, err := identity.NewRepo(pool).Authenticate(context.Background(), identity.NewToken(readToken(t, path)))
	must(t, err)
	args := []string{"--org", f.org.String(), "--agent", p.ID.String()}
	for _, op := range []string{"--add", "--remove"} {
		res := runGrants(t, pool, append(args, op, "adopt_carrier")...)
		if res.code != 0 || res.stdout == "" || res.log == "" {
			t.Fatal("grant command failed or interception empty")
		}
		explicit, err := identity.NewRepo(pool).AgentExplicitGrants(context.Background(), f.org, p.ID)
		must(t, err)
		if explicit[identity.PermAdoptCarrier] != (op == "--add") {
			t.Fatal("grant command did not change explicit rights")
		}
		var n int
		action := "agent.grant"
		if op == "--remove" {
			action = "agent.revoke"
		}
		must(t, pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_records WHERE org_id=$1 AND action=$2`, f.org.String(), action).Scan(&n))
		if n != 1 {
			t.Fatal("missing grant journal record")
		}
	}
	foreign := newIssueFixture(t, pool, "foreign-grants")
	for _, bad := range [][]string{
		append(append([]string{}, args...), "--add", "approve"),
		append(append([]string{}, args...), "--remove", "unknown"),
		{"--org", foreign.org.String(), "--agent", p.ID.String(), "--add", "rotate"},
		append(append([]string{}, args...), "--add", "rotate", "--remove", "rotate"),
	} {
		before := agentDBSnapshot(t, pool)
		res := runGrants(t, pool, bad...)
		if res.code == 0 || res.stdout != "" || agentDBSnapshot(t, pool) != before {
			t.Fatal("grant refusal changed state")
		}
	}
	// Adding and removing must both roll back when the audit write fails.
	_, err = pool.Exec(context.Background(), `CREATE FUNCTION refuse_grant_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit unavailable'; END $$; CREATE TRIGGER refuse_grant_audit BEFORE INSERT ON audit_records FOR EACH ROW EXECUTE FUNCTION refuse_grant_audit()`)
	must(t, err)
	for _, pair := range [][]string{{"--add", "adopt_carrier"}, {"--remove", "rotate"}} {
		before := agentDBSnapshot(t, pool)
		if res := runGrants(t, pool, append(args, pair...)...); res.code == 0 || agentDBSnapshot(t, pool) != before {
			t.Fatal("grant mutation survived audit failure")
		}
	}
}

func TestAgentCommands_ArgumentAndConfigCanary(t *testing.T) {
	c := canary.New()
	for _, command := range []string{"provision-agent", "agent-grants"} {
		var out, errb bytes.Buffer
		var code int
		if command == "provision-agent" {
			code = provisionAgent(context.Background(), nil, obs.New(io.Discard), []string{"--" + c.Value(1)}, &out, &errb)
		} else {
			code = agentGrants(context.Background(), nil, obs.New(io.Discard), []string{"--" + c.Value(1)}, &out, &errb)
		}
		if code != 2 || errb.Len() == 0 || c.In(out.String()+errb.String()) {
			t.Fatal("argument error leaked canary or lacked usage")
		}
		t.Setenv("KEEP_DATABASE_URL", "postgres://keep:"+c.Value(1)+"@127.0.0.1:1/keep?sslmode=disable&connect_timeout=1")
		out.Reset()
		errb.Reset()
		if agentCommandFromEnv(context.Background(), command, nil, &out, &errb) == 0 || errb.Len() == 0 || c.In(out.String()+errb.String()) {
			t.Fatal("connection error leaked canary or lacked refusal")
		}
	}
}
