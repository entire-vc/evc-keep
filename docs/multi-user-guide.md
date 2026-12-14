# Keep for teams using MCP

`keep mcp` runs in the MCP client and uses the caller's own Keep credential.
The runner receives the value over its separate mutual TLS connection and
writes it to a destination allowed by its local policy. The MCP client works
with secret names, versions, fingerprints, and deployment status.

## Set up the MCP client

1. Ask your Keep administrator for the HTTPS API and console address, your
   organization ID, and a scoped token for the MCP client. The token must have
   deploy permission for the chosen secret scope. Use a short-lived credential
   and store it in a private file with mode `0600`.
2. Configure a standard-input/output MCP server named `keep` using this command
   and set the variables to your organization ID and private token file.
   Use your instance's HTTPS address in place of the example. Leave
   `KEEP_TOKEN` unset in the MCP environment to use the file.

   ```sh
   keep mcp --server https://keep.example.org --org "$KEEP_ORG" --token-file "$MCP_TOKEN_FILE"
   ```

3. Call `list_secrets` with `scope_level: "org"` and your organization ID as
   `scope_id`, or use the workspace or project scope provided by your
   administrator. Use `get_secret_meta` with the returned secret ID to check
   the current version. When the client has permission to request a value,
   `request_secret_input` returns a one-time link. A human enters the value in
   the browser.

## Deliver server secrets through a remote runner

1. On the destination host, the operator prepares a runner policy owned by
   the runner account with mode `0600`. Allow only the intended target kind,
   directory, and any service restart or health check the application needs.
   Give the application a dedicated consumer UID and GID, separate from the
   accounts that run agents. See the [host policy example](quickstart.md#12-the-host-policy-and-the-runner)
   and [runner delivery](runner-delivery.md#runner-side-keep-runner-run).
2. The organization administrator issues a one-time enrollment token for
   that host and exact policy file. Run the command with the enrollment
   administrator's credential in `KEEP_ADMIN_TOKEN`. Use the runner listener
   URL and its CA, which can differ from the MCP API endpoint.

   ```sh
   (
     umask 077
     keep runner enroll-token --host "$RUNNER_HOST" --policy "$HOST_POLICY" \
       --server "$RUNNER_URL" --server-ca "$RUNNER_CA" \
       --uid-shared=false --environment production --platform linux \
       > "$PRIVATE_ENROLLMENT_TOKEN_FILE"
   )
   ```

   Transfer the token file to the operator through a private channel.
   On the runner host, use the same host name and policy bytes, and feed the
   token through standard input. Run the commands as the runner account, with
   a private credential directory.

   ```sh
   keep-runner enroll --host "$RUNNER_HOST" --policy "$HOST_POLICY" \
     --server "$RUNNER_URL" --server-ca "$RUNNER_CA" --cred-dir "$RUNNER_CRED_DIR" \
     < "$PRIVATE_ENROLLMENT_TOKEN_FILE"
   keep-runner check --policy "$HOST_POLICY" --cred-dir "$RUNNER_CRED_DIR"
   keep-runner run --policy "$HOST_POLICY" --cred-dir "$RUNNER_CRED_DIR" \
     --server "$RUNNER_URL" --server-ca "$RUNNER_CA"
   ```

3. Give the MCP user the runner ID printed by enrollment. The Keep server
   operator configures a [deployment policy rule](deploy-policy.md#what-a-rule-admits)
   for the secret ID, that runner, the target kind, and the allowed path
   prefix. A new production target also requires approval by an authorized
   human at AAL2, even with a matching rule.
4. Call the MCP `deploy` tool with the secret name, runner ID, and destination
   agreed with the operator. Example tool arguments for a file target follow.
   Substitute your destination and consumer's numeric IDs.

   ```json
   {
     "secret": "app-config",
     "runner_id": "<runner-id>",
     "target": {
       "kind": "file",
       "path": "/srv/example-app/config/app.key",
       "uid": 1001,
       "gid": 1001
     }
   }
   ```

   When the request requires approval, give the returned console link to an
   authorized approver. Once they decide, repeat the same arguments with the
   returned `request_id`. When the response has `ok: true`, check its version
   and fingerprint. If configured, check the consumer health result too.

## Deliver development secrets through a laptop runner

1. Use a `dev` or `staging` secret and a laptop-specific rule. A process using
   your UID can read files owned by that UID, so only place values suitable
   for that trust boundary. Keep refuses production delivery to a
   `uid_shared=true` runner regardless of deployment policy.
2. On the laptop, create a private destination directory for the development
   application and a runner policy that limits writes to that directory. Set
   `"uid_shared": true` in the local policy and use mode `0600` for the policy
   file. Use a real absolute path for the directory, since the runner refuses
   symlink components. A target owned by a UID listed in `agent_uids` is still
   refused. Use a separate consumer account on laptops that run agents which
   should be kept away from the destination.

   Have the administrator repeat the enrollment token command above
   with the laptop host name, `--uid-shared=true`, `--environment development`
   or `--environment staging`, and `--platform darwin` on macOS or
   `--platform linux` on Linux.
3. Enroll, check, and run on the laptop using the commands above. Keep the
   credential directory and policy under the laptop runner's account. Ask the
   Keep operator to scope the organization rule to this runner ID and the
   laptop destination, with a separate rule for each intended secret.
4. Use the same MCP client setup. For `deploy`, use the laptop's runner ID
   and an absolute path under the laptop policy's directory. Use the local
   consumer's numeric UID and GID from `id -u` and `id -g` if it runs as you.
   Check the returned version and fingerprint, then let the development
   application read its file directly.

## Resolve a deployment refusal

| `error_class` | `reason` | Action |
| --- | --- | --- |
| `not_ready` | `runner_unavailable` | Ask the administrator to confirm the runner ID and enrollment in your organization. Use an eligible runner or enroll one. |
| `not_ready` | `policy_denied` | Ask the administrator to check the secret class, enrolled host attributes, and target policy. Use an eligible runner and destination. |
| `not_ready` | `policy_rule_missing` | Ask the server operator for a matching rule for future deployments. The current request is already waiting for AAL2 approval, so use its approval link. |
| `not_ready` | `aal2_approval_pending` | Send the approval link to an authorized human. Resume the same request with its `request_id` after the decision. |

For a fresh request without a matching rule, Keep reports `policy_rule_missing`
and returns the approval link. When you replay the request while that decision
is still pending, Keep reports `aal2_approval_pending` with the same approval.
A pending response without an error class or approval means the runner has yet
to report. Retry with the same request ID to check its progress. A deployment
uses the version selected when the request was first submitted.
