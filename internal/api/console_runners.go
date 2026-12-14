package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/enrolltoken"
	"github.com/entire-vc/evc-keep/internal/metatext"
	"github.com/jackc/pgx/v5"
)

const consoleRunnersPath = "/console/runners"

type consoleRunnerEnroll struct {
	Host         string `json:"host"`
	UIDShared    *bool  `json:"uid_shared"`
	Environment  string `json:"environment"`
	Platform     string `json:"platform"`
	PolicySHA256 string `json:"policy_sha256"`
	Server       string `json:"server"`
	PolicyPath   string `json:"policy_path"`
}

func (c *consoleRoutes) runnersPage(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	if orgJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{
			"environments": []string{"development", "staging", "production"},
			"platforms":    []string{"linux", "darwin"},
		})
		return
	}
	c.render(w, http.StatusOK, "runners-enroll", map[string]string{"CSRF": v.CSRF})
}

func (c *consoleRoutes) issueRunnerEnroll(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	var input consoleRunnerEnroll
	form, ok := c.orgInput(w, r, v.Session, &input, "host", "uid_shared", "environment", "platform", "policy_sha256", "server", "policy_path")
	if !ok {
		return
	}
	if form != nil {
		input = consoleRunnerEnroll{
			Host: form.Get("host"), UIDShared: consoleBool(form.Get("uid_shared")),
			Environment: form.Get("environment"), Platform: form.Get("platform"),
			PolicySHA256: form.Get("policy_sha256"), Server: form.Get("server"), PolicyPath: form.Get("policy_path"),
		}
	}
	input.Host = strings.TrimSpace(input.Host)
	if input.Host == "" || metatext.Validate("host", input.Host, 255) != nil ||
		input.Environment == "" || input.Platform == "" || !validRunnerCommandOptions(input) {
		c.orgFail(w, r, http.StatusBadRequest, "Check the host, labels, runner listener URL and policy file path.")
		return
	}
	if c.credentials.tokens == nil {
		c.credentialFailure(w, r, nil)
		return
	}
	command := runnerEnrollCommand(input)
	var issued enrolltoken.IssueResult
	ok = c.credentialMutation(w, r, v, func(ctx context.Context, tx pgx.Tx) (audit.Record, *audit.Record, error) {
		var err error
		issued, err = c.credentials.tokens.IssueTx(ctx, tx, enrolltoken.IssueParams{
			OrgID: v.Principal.OrgID, CreatedBy: v.Principal.ID, Host: input.Host, PolicySHA256: input.PolicySHA256,
			HostAttrs: &enrolltoken.HostAttrs{UIDShared: input.UIDShared, Labels: map[string]string{
				"environment": input.Environment, "platform": input.Platform,
			}},
		})
		return audit.Record{Action: audit.ActionRunnerEnrollTokenIssue,
			Intent: audit.Intent{Reason: "token_id=" + issued.TokenID.String()}}, nil, err
	})
	if ok {
		res := issued.Response()
		c.credentialResponse(w, r, consoleCredentialView{
			Title: "Runner enrollment token", CSRF: v.CSRF, Back: consoleRunnersPath,
			Command: command, Expires: issued.ExpiresAt.Format(time.RFC1123),
		}, res, func() ([]byte, error) { return res.WireJSONWithCommand(command) })
	}
}

func validRunnerCommandOptions(input consoleRunnerEnroll) bool {
	if metatext.Validate("policy path", input.PolicyPath, metatext.DescriptionLimit) != nil {
		return false
	}
	if input.Server == "" {
		return true
	}
	u, err := url.Parse(input.Server)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		(u.EscapedPath() == "" || u.EscapedPath() == "/") && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		metatext.Validate("runner URL", input.Server, metatext.DescriptionLimit) == nil
}

func runnerEnrollCommand(input consoleRunnerEnroll) string {
	shellQuote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	if input.PolicyPath == "" {
		input.PolicyPath = "./policy.json"
	}
	cmd := "keep-runner enroll -host " + shellQuote(input.Host) + " -policy " + shellQuote(input.PolicyPath)
	if input.Server != "" {
		cmd += " -server " + shellQuote(strings.TrimSuffix(input.Server, "/"))
	}
	return cmd + " < ./keep-enroll.token"
}
