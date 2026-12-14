package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/entire-vc/evc-keep/internal/reqid"
)

func runExecTemplate(args []string, stderr io.Writer, getenv func(string) string) int {
	if len(args) < 2 || args[0] != "put" {
		_, _ = fmt.Fprintln(stderr, "keep exec-template put requires a template id")
		return 2
	}
	id, rest, err := splitPositional(args[1:])
	if err != nil {
		return 2
	}
	fs := flag.NewFlagSet("exec-template put", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	g := bindGlobalFlags(fs, getenv)
	binary := fs.String("binary", "", "fixed executable path on the runner")
	secretEnv := fs.String("secret-env", "", "fixed name of the child environment variable")
	if fs.Parse(rest) != nil || fs.NArg() != 0 || *binary == "" || *secretEnv == "" {
		_, _ = fmt.Fprintln(stderr, "keep exec-template put requires --binary and --secret-env")
		return 2
	}
	c, err := g.newClient(getenv, stderr)
	if err != nil {
		return reportErr(stderr, err)
	}
	status, _, err := c.doEndpoint(http.MethodPut, c.baseURL+"/v1/exec-templates/"+url.PathEscape(id),
		map[string]string{"binary": *binary, "secret_env": *secretEnv})
	if err != nil {
		return reportErr(stderr, err)
	}
	if status != http.StatusNoContent {
		return reportErr(stderr, errors.New("invalid exec registration response"))
	}
	return 0
}

func runExecWithSecret(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) < 2 || (args[0] != "submit" && args[0] != "status") {
		_, _ = fmt.Fprintln(stderr, "keep exec-with-secret requires submit <secret> or status <request-id>")
		return 2
	}
	arg, rest, err := splitPositional(args[1:])
	if err != nil {
		return 2
	}
	fs := flag.NewFlagSet("exec-with-secret "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	g := bindGlobalFlags(fs, getenv)
	method, path := http.MethodGet, "/v1/deployments/"+url.PathEscape(arg)
	wantID := arg
	var body map[string]string
	if args[0] == "submit" {
		runner := fs.String("runner", "", "runner id")
		tpl := fs.String("template", "", "registered template id")
		expected := fs.String("expected-version", "", "expected catalog version id")
		replacement := fs.String("replacement-version", "", "replacement catalog version id")
		ws := fs.String("workspace", "", "workspace context")
		project := fs.String("project", "", "project context")
		requestID := fs.String("request-id", "", "idempotency key")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *runner == "" || *tpl == "" || *expected == "" || *replacement == "" || (*requestID != "" && !reqid.Valid(*requestID)) {
			_, _ = fmt.Fprintln(stderr, "keep exec-with-secret submit requires --runner, --template, --expected-version and --replacement-version")
			return 2
		}
		method, path, wantID = http.MethodPost, "/v1/exec-with-secret", *requestID
		body = map[string]string{"secret": arg, "runner_id": *runner, "template_id": *tpl, "expected_version_id": *expected,
			"replacement_version_id": *replacement, "request_id": *requestID, "workspace_id": *ws, "project_id": *project}
	} else if fs.Parse(rest) != nil || fs.NArg() != 0 || !reqid.Valid(arg) {
		_, _ = fmt.Fprintln(stderr, "keep exec-with-secret status requires a valid request id")
		return 2
	}
	c, err := g.newClient(getenv, stderr)
	if err != nil {
		return reportErr(stderr, err)
	}
	var payload any
	if body != nil {
		payload = body
	}
	status, raw, err := c.doEndpoint(method, c.baseURL+path, payload)
	if err != nil {
		return reportErr(stderr, err)
	}
	res, err := decodeDeployResult(raw)
	if err != nil || !validDeployMetadata(res, c.baseURL) || !reqid.Valid(res.RequestID) ||
		(wantID != "" && res.RequestID != wantID) || (status != http.StatusAccepted && status != http.StatusOK) {
		return reportErr(stderr, errors.New("invalid exec response"))
	}
	res, _ = normalizeDeployResult(res)
	if err := writeDeployResult(stdout, res, g.jsonOut); err != nil {
		return reportErr(stderr, errors.New("cannot write exec result"))
	}
	switch {
	case status == http.StatusAccepted && res.Approval != nil && res.Approval.Status == "requested":
		return exitDeployApproval
	case status == http.StatusAccepted:
		return exitDeployPending
	case !res.OK:
		return exitDeployFailed
	}
	return 0
}
