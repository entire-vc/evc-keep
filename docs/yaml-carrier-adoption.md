# Read-only YAML carrier adoption

Status: implementation contract; rollout requires the reviewed server and runner
artifacts. An older runner rejects the new action or kind. Adopt reads a file
that already exists. It does not write the scalar, create a backup, restart the
consumer, run a healthcheck, or create a completed deployment.

## API and evidence

`POST /orgs/{org_id}/secrets/{secret_id}/carriers/adopt` accepts exactly:

```json
{
  "request_id": "yaml-adoption-probe-1",
  "runner_id": "<enrolled runner UUID>",
  "target": {
    "kind": "yaml-scalar",
    "path": "/srv/keep-yaml-probe/config.yaml",
    "field": "service.token"
  }
}
```

`request_id` is optional; the default is the response `X-Request-ID`. Reusing it
with the same actor, organization, secret, runner and exact destination returns
the original request. Changing that binding returns 409. A retry after the
catalog changes still names the original version; it cannot register a stale
attestation. There is no caller-supplied host, version, fingerprint, value,
consumer, healthcheck, mode, UID or GID. Unknown fields, including nested fields,
are 400. Only builtin-backed current enabled versions are supported.

`GET /orgs/{org_id}/secrets/{secret_id}/carriers/adopt/{request_id}` reads the
same request. Both routes require `adopt_carrier` in the secret's exact scope.
Admins have this right. Agents need an explicit grant and an admin sponsor;
default deploy permission grants no adoption. Missing/foreign/unauthorized
objects use the same 404. Responses are `Cache-Control: no-store`.

The closed response fields are `ok`, `request_id`, `status`, `version_id`,
optional `job_id`, `error_class`, and `approval: {id,status,url}`. Pending and
approval_required return 202; registered and failed return 200, with `ok` true
only for registered. Refusals use the existing closed Error schema: 400 invalid
input/provider, 403 denied policy/approval, 404 unavailable object, 409 changed
idempotency binding, 429 admission limit, 503 unavailable service. Approval
rejection/expiry is 403. No response contains an observed scalar or fingerprint.

Successful attestation atomically commits the runner result, an immutable
`carrier_adoption_receipts` row and the carrier. The receipt binds org, secret,
catalog version UUID and provider version, runner, enrolled host, path, field,
expected fingerprint and job ID. The canonical stored job binds the nonce,
request ID, signature and 15-minute expiry. Material issuance is one-use and
contains only the tenant fingerprint key, HPKE-sealed under the adopt domain
and the complete job. The enrolled runner verifies the organization signature,
identity, time window and durable replay journal before reading the scalar.

At acceptance the server rechecks live enrollment, certificate serial through
the dispatch principal, delivery key, host attributes, current version UUID,
fingerprint, frozen target, material issuance, expiry and bound approval.
Revoked trust, a new current version (even with the same fingerprint), foreign
runner/org, changed job and forged health cannot register a carrier. The exact
terminal Result may be acknowledged again while trust remains valid; it cannot
create a second receipt or rerun the job. A different replay is refused.
The host is the enrollment's stored host, reached through the same org/runner
identity as the signed job; the registry exposes no host rename operation.

`GET /orgs/{org_id}/secrets/{secret_id}/carriers` returns `org_id`, `secret_id`,
provider `version`, `host`, `runner_id`, `target: {kind,path,field}`,
`provenance: "adoption"`, `attestation_job_id`, registered status,
last_verified_at and fingerprint_match. Consumer/healthcheck are optional existing
metadata. The receipt describes registration evidence; later verify updates the
observed carrier version without rewriting that evidence. Adoption requests do
not appear on `/v1/deployments/{request_id}`. The existing POST carriers guard
still requires approved metadata and a confirmed deployment.

The optional target `field` is emitted only for `yaml-scalar`; existing kinds retain their previous target shape.

## Explicit policy and approval

The server deployment policy has a separate `adoption_rules` list (maximum
128); a deploy `rules` entry never authorizes adoption. A non-production request
may run without human approval only with this exact tuple:

```json
{"secret_id":"<secret UUID>","runner_id":"<runner UUID>","kind":"yaml-scalar","path":"/srv/keep-yaml-probe/config.yaml","field":"service.token"}
```

An unlisted tuple requires approval of that frozen request by another human
admin, using the existing approval flow. Production requires approval for every
request, even with an exact rule, and refuses unknown host attributes or shared
UIDs. Approval binds the version and exact destination; version/trust changes
are checked again when approving and accepting the result. Admission shares the
organization's deployment rate budget. Use `set-deploy-policy` with the current
complete policy and `--expect-revision`; preserve all other rules.

The trusted local runner policy independently needs BOTH a normal target read
rule and an exact `adoption_targets` entry. Add these to the existing policy:

```json
{
  "targets": [{"kind":"yaml-scalar","path_prefixes":["/srv/keep-yaml-probe"],"fields":["service.token"]}],
  "adoption_targets": [{"path":"/srv/keep-yaml-probe/config.yaml","field":"service.token"}]
}
```

This fragment is not a complete policy: retain version, agent identities and
other required fields. Agent-owned or agent-writable paths are refused. Adopt
also refuses consumer/unit fields. By default `yaml-scalar` is read-only
(adopt, verify and discovery); deploy and rotation refuse it fail-closed until
explicitly opted in and promoted (see below).

## Opt-in write and rotation (promotion from adoption)

A bare `adopt` (`provenance: "adoption"`) never authorizes writing or rotating
a `yaml-scalar` carrier. Rotation (`rotwire`) refuses any carrier whose
`provenance` is `"adoption"`, and `adoption_rules` / `adoption_targets` never
authorize `ActionDeploy`. Writing to a `yaml-scalar` file requires both
explicit opt-in on the host and promotion through an approved deployment:

1. **Host opt-in (`allow_write: true`):** add `"allow_write": true` to the
   matching `yaml-scalar` rule in the runner's `HostPolicy.targets`:

```json
{
  "targets": [
    {
      "kind": "yaml-scalar",
      "path_prefixes": ["/srv/keep-yaml-probe"],
      "fields": ["service.token"],
      "allow_write": true
    }
  ]
}
```

   `allow_write: true` is valid only on `kind: "yaml-scalar"`;
   `HostPolicy.Validate()` rejects it on any other target kind. Without
   `allow_write: true`, the runner refuses `ActionDeploy` fail-closed with
   `policy_denied` and leaves the file untouched.
2. **Server deploy policy:** add a `deployment_policies` rule in `rules`
   permitting `kind: "yaml-scalar"` under that path prefix for the secret and
   runner (`adoption_rules` alone is insufficient).
3. **Promotion (`provenance: adoption -> deployment`):** run an approved
   `POST /v1/deployments` for the current version and register the confirmed
   destination with `POST /orgs/{org_id}/secrets/{secret_id}/carriers`. The
   carrier's `provenance` transitions from `"adoption"` to `"deployment"`,
   enabling two-phase rotation (`POST /orgs/{org_id}/secrets/{secret_id}/rotate`).

### Writer guarantees and constraints

- **Existing file and existing string scalar only:** writing is permitted only
  into an already-existing regular file and an already-existing string scalar
  leaf. A missing file, missing key, missing or ambiguous (`>1` matches)
  `[name=value]` selector, non-mapping sequence element, non-string leaf,
  ambiguous YAML 1.1 boolean (`yes`/`no`/`on`/`off`), duplicate keys,
  YAML anchors, aliases or merge keys, complex keys, limit violation
  (`>1 MiB`, depth `>32`, nodes `>16,384`), symlink/hardlink/agent-writable
  path, or invalid UTF-8 / NUL byte in the new value all fail closed before
  any write occurs.
- **JSON format preservation:** when the existing file is valid JSON
  (`json.Valid`), the writer updates only the selected string leaf in place
  using `json.RawMessage` and JSON string quoting (supporting both dotted paths
  and `[name=value]` list selectors such as `agents[name=alpha].mesh_agent_key`).
  The output remains valid JSON (`json.Valid == true`) and all sibling keys and
  other list elements are preserved.
- **YAML format preservation:** for YAML files, comments, key order and
  neighboring fields are preserved; the new value bytes never pass through the
  YAML AST encoder and intermediate buffers are wiped after writing.

## One-person organization: the agent requests, the sponsor approves

An organization with one human admin can use a separate agent as requester.
The operator provisions it with the existing admin as sponsor and only the
explicit `adopt_carrier` grant:

```sh
keep-server provision-agent --org <org-uuid> --sponsor <admin-user-uuid> \
  --name adoption-requester --grant adopt_carrier \
  --token-file /absolute/private/path/requester.token --ttl 24h
```

Use that agent's token for the adoption request. For a production secret it
returns `202 approval_required`, with requester type `agent`. The sponsor uses
their separate user credential to approve the frozen request through the
existing approval flow. A request made with the sponsor's user credential
cannot be approved by that same user (`ErrSelfApproval`). Agents cannot approve,
and `provision-agent --grant approve` is refused.

The sponsor must remain an active organization admin. An agent without
`adopt_carrier`, or whose sponsor no longer has that role, receives `404`.
To withdraw the explicit permission from an already issued token:

```sh
keep-server agent-grants --org <org-uuid> --agent <agent-uuid> --remove adopt_carrier
```

See [operator-managed agents](provision-agent.md) for token-file protections,
the complete command reference and rollback behavior. Separate requester and
approver identities do not prove human presence if an automated process also
holds the user's credential; protect that credential and retain the required
human approval gate.

## YAML semantics and limits

`field` has 1–16 segments joined by dots, with at most 256 bytes. A segment is
a mapping key `[A-Za-z0-9_-]+`, optionally followed by one list selector
`[name=value]`: `name` is `[A-Za-z0-9_-]+` and `value` is 1–64 bytes of
`[A-Za-z0-9_.-]`. Selection is exact and case-sensitive. No numeric indexes,
`*`, nested brackets, globs, escaped/literal-dot key selection or recursive
search. The document must be one mapping-root YAML document and the selected
leaf a string scalar. Block
and quoted string decoding follows YAML semantics, including newline chomping;
the fingerprint covers decoded bytes. Plain YAML 1.1 boolean spellings
yes/no/y/n/on/off are refused; quote them when strings are intended.

### List selector

`agents[name=alpha].mesh_agent_key` reads `mesh_agent_key` of the one element of
the `agents` sequence whose string member `name` is exactly `alpha`:

```json
{"agents":[{"name":"alpha","mesh_agent_key":"…"},{"name":"beta","mesh_agent_key":"…"}]}
```

The key before the selector must name a sequence, and every element of that
sequence must be a mapping. An element without the `name` member is not a
match. Exactly one match is read. No match is a missing field, like an absent
key. More than one match, a sequence element that is not a mapping, a `name`
member that is not a string scalar (a number, boolean, null, list, mapping or
an unquoted yes/no/on/off), or a selector on anything but a sequence fails the
whole read closed; there is no first-match or partial result. Unlike the
manifest JSON locator used for Mesh agent key carriers, which skips non-object
elements, this reader refuses such lists: a consumer may index them differently.

Policy `targets.fields`, `adoption_targets.field`, adoption rules and discovery
`names` compare the entire field, selector included, by exact string equality:
a grant for `agents[name=alpha].mesh_agent_key` does not cover
`agents[name=beta].mesh_agent_key`. The selector value is a name from the
policy, not a secret; API, log and error output still carry only the policy
field, never file contents such as other elements' names or values.

### JSON carriers

A JSON file is read by the same YAML reader: JSON is a subset of YAML 1.2, and
every limit above applies. Two JSON forms are not accepted by the YAML decoder
and fail closed: the escaped slash `\/` and a character outside the Basic
Multilingual Plane written as a `\uXXXX\uXXXX` surrogate pair. Write `/` and
such characters unescaped. Duplicate object keys, valid in some JSON readers,
are refused.

The same reader serves adopt, verify and discovery. It bounds the file to 1 MiB,
the accepted tree to depth 32 and 16,384 nodes, and fields to 256 per read.
Duplicate mapping keys anywhere, complex keys, anchors, aliases, merge keys,
explicit/custom tags, multiple documents, malformed trailing content, and a
selected non-string or non-mapping intermediate fail closed. Unsupported input
returns fixed errors without parser diagnostics or partial findings. Missing
selected fields cannot produce a matching attestation.

Unix reads pin directory descriptors and refuse symlinks, hardlinks, nonregular
files and unsafe writable ancestors/files. Discovery additionally enforces its
trusted owner list and its own byte/file limits. Other platforms fail closed.
No file or .bak is written. Concurrent changes by an authorized owner remain a
snapshot limitation: an attestation proves the bytes read, not future contents.
The YAML decoder allocates immutable strings inside the value zone; Go cannot
guarantee their erasure before collection. Owned byte buffers and secret.Value
are wiped. Values, parser text and file-supplied names never enter API/log output.

Discovery needs an explicit local discovery rule, for example this rule under
the protected root `/srv/keep-yaml-probe` with trusted owner UIDs and byte/file
limits:

```json
{"glob":"config.yaml","kind":"yaml-scalar","names":["service.token"]}
```

The finding name and registered carrier field both remain `service.token`.
Another branch ending in `token` cannot collide with it. A matching read is
`match`; a changed value is `stale`, not a missing `unknown_find`.

## Disposable contract fixture

An existing workstation is not a supported adoption destination when its
enrolled reader has no ordinary access to the consumer-owned 0700 directory
and 0600 file, and the owner runs both the consumer and an agent. In that case,
privileged reading alone would not satisfy the agent-writable and shared-UID
guards. Preserve the current files, ownership, permissions, policy and consumer.
Changing the reader or isolating the consumer requires a separately agreed
product and threat-model contract, independent review and an authorized rollout.
The synthetic stand below does not establish applicability to such a destination.

With `KEEP_DATABASE_URL` pointing only to a disposable PostgreSQL database,
the following command creates a fresh migrated test database, builtin secret
and current version, enrolled runner with a generated delivery key, policy and
administrator. It exercises POST adoption, signed one-use key delivery, GET
carrier, verify match/mismatch/match, discovery match, retry, stale current
version and revoked trust, then drops the fixture database:

```sh
KEEP_DATABASE_URL="postgres://keep:keep@localhost:5432/keep_test?sslmode=disable" \
  go test -p 1 ./cmd/keep-server/app \
  -run '^TestAdoptDispatchRealCryptoAndCarrierAPI$' -count=1 -v
```

This test starts at the authenticated dispatch-principal boundary and reads
generated YAML bytes with the shared parser. It does not claim to exercise
the TLS handshake, an installed runner process or protected host files.
File permissions, symlinks and unchanged YAML/.bak metadata are covered by
the targeted `YAML` tests in `internal/targets`, `internal/runner/loop` and
`internal/runner/discover`. The installed-path probe below remains required.

The `intake-browser` CI job also runs `TestMeshUIBrowserYAMLAdoption`: real
console sessions and bound approve/reject forms, with screenshots at 1440 and
393 pixels. The approved request creates one adopt job; rejection creates none.

## Operator probe after installation

Use a disposable current builtin secret and enrolled runner on the stand. The
same generated test value must already be in the named YAML scalar. Record
server `/version`, runner build SHA, prior artifacts for rollback and external
consumer health before running. Keep the authenticated curl configuration in a
protected file; do not print its contents or put credentials in command text.
The following variables contain identifiers/paths only: `KEEP_API`, `ORG_ID`,
`SECRET_ID`, `STORE_ID`, `RUNNER_ID`, `CARRIER_HOST`, `YAML_PATH`,
`KEEP_CURL_CONFIG`, expected catalog `VERSION_ID` and provider `VERSION`,
and fresh `ADOPT_REQUEST_ID`, `VERIFY_REQUEST_ID`,
`DISCOVER_REQUEST_ID`.

```sh
jq -n --arg request_id "$ADOPT_REQUEST_ID" --arg runner_id "$RUNNER_ID" \
  --arg path "$YAML_PATH" \
  '{request_id:$request_id,runner_id:$runner_id,target:{kind:"yaml-scalar",path:$path,field:"service.token"}}' > adopt-request.json
curl --config "$KEEP_CURL_CONFIG" --fail-with-body --silent --show-error \
  -H 'Content-Type: application/json' --data-binary @adopt-request.json \
  "$KEEP_API/orgs/$ORG_ID/secrets/$SECRET_ID/carriers/adopt" > adopt.json
jq -e '.status == "pending" or .status == "approval_required"' adopt.json
```

Resolve the returned approval when required. After the installed runner reports
the job, read the result; do not infer success from the initial 202:

```sh
curl --config "$KEEP_CURL_CONFIG" --fail-with-body --silent --show-error \
  "$KEEP_API/orgs/$ORG_ID/secrets/$SECRET_ID/carriers/adopt/$ADOPT_REQUEST_ID" > adopt-result.json
jq -e --arg version_id "$VERSION_ID" \
  '.ok and .status == "registered" and .version_id == $version_id and (.job_id | length > 0)' adopt-result.json
curl --config "$KEEP_CURL_CONFIG" --fail-with-body --silent --show-error \
  "$KEEP_API/orgs/$ORG_ID/secrets/$SECRET_ID/carriers" > carriers.json
jq -e --arg org "$ORG_ID" --arg secret "$SECRET_ID" --arg runner "$RUNNER_ID" \
  --arg host "$CARRIER_HOST" --arg path "$YAML_PATH" --arg version "$VERSION" --slurpfile result adopt-result.json \
  'length == 1 and all(.[]; .org_id == $org and .secret_id == $secret and
   .runner_id == $runner and .host == $host and .version == $version and .provenance == "adoption" and
   .target == {kind:"yaml-scalar",path:$path,field:"service.token"} and
   .status == "registered" and .fingerprint_match and
   .attestation_job_id == $result[0].job_id)' carriers.json
jq -n --arg request_id "$VERIFY_REQUEST_ID" '{request_id:$request_id}' > verify-request.json
curl --config "$KEEP_CURL_CONFIG" --fail-with-body --silent --show-error \
  -H 'Content-Type: application/json' --data-binary @verify-request.json \
  "$KEEP_API/orgs/$ORG_ID/secrets/$SECRET_ID/carriers/verify" > verify-submit.json
```

After the runner answers verify, read its bound status and submit discovery:

```sh
curl --config "$KEEP_CURL_CONFIG" --fail-with-body --silent --show-error \
  "$KEEP_API/orgs/$ORG_ID/secrets/$SECRET_ID/carriers/verify/$VERIFY_REQUEST_ID" > verify.json
jq -e '.ok and (.carriers | length == 1) and all(.carriers[]; .status == "match" and .fingerprint_match and .target.field == "service.token")' verify.json
jq -n --arg request_id "$DISCOVER_REQUEST_ID" --arg runner_id "$RUNNER_ID" --arg store_id "$STORE_ID" \
  '{request_id:$request_id,runner_id:$runner_id,store_id:$store_id}' > discovery-request.json
curl --config "$KEEP_CURL_CONFIG" --fail-with-body --silent --show-error \
  -H 'Content-Type: application/json' --data-binary @discovery-request.json \
  "$KEEP_API/orgs/$ORG_ID/carriers/discover" > discovery-submit.json
```

After the runner answers discovery, read the complete one-file probe report:

```sh
curl --config "$KEEP_CURL_CONFIG" --fail-with-body --silent --show-error \
  "$KEEP_API/orgs/$ORG_ID/carriers/discover/$DISCOVER_REQUEST_ID" > discovery.json
jq -e '.state == "completed" and any(.findings[]; .name == "service.token" and .verdict == "match") and
  (.total == (.findings | length)) and all(.findings[]; .verdict != "unknown_find")' discovery.json
```

Repeat the identical POST and assert the same job ID and one carrier. Compare
the carrier provider version with the enabled current entry from GET secret
versions. Verify `/v1/deployments/{request_id}` remains 404 and the database has
no action=deploy row for this request. Capture YAML/.bak SHA-256 and stat
(mode/UID/GID/size/mtime) before/after and compare; assert the existing external
consumer health, independently of adoption. Negative probes use fresh request
IDs and disposable files/runners only; verify no carrier was inserted. Change
the disposable scalar to test nonmatch, then restore it for discovery.

## Rollback

Capture the server and runner artifacts and a database backup before upgrading.
Reinstall captured artifacts only after checking that they support the database's
current carrier and approval states. Do not down-migrate away accepted receipts
or authorization metadata. Migration 00059 refuses such a destructive down
migration. Before adoption state exists, downgrade only to version 54 so the
existing Mesh approvals setting remains installed. Existing carrier files need
no restoration after adoption because adoption never changes them.

To stop managing an adopted carrier without losing its receipt, retire it
(`keep carriers retire`, see carrier-discovery.md) instead of deleting the row:
the adoption receipt, verify items and discovery history stay. Migration 00075
(carrier retire) refuses to downgrade while any carrier is retired or a retire
approval exists, including a decided approval. Without either state its
downgrade keeps every carrier row; `TestRetireMigrationDowngradeKeepsCarriers`
checks both refusals and the up→down→up round trip.

A server built before migration 00075 is unsafe on schema 75: its carrier list
does not filter retired rows, so verify and rotation can manage them again.
Do not rely on a schema-version startup refusal: `SchemaStatus.Behind` in
`internal/store/migrate.go` and the startup check in
`cmd/keep-server/app/main.go` reject an older schema, not a newer one. The SQL
downgrade guard cannot protect against starting an older binary directly.

For a rollback across migration 00075:

1. Stop the server, runners and any processes that submit or execute verify,
   rotation or deployment work. Keep them stopped while checking compatibility.
2. With the migration-75-capable binary, run `keep-server migrate status`.
   The CLI exposes only `up` and `status`, not a downgrade command. If a schema
   downgrade is needed, operator migration tooling must apply the embedded
   migration 00075's Down transaction through `goose.Provider.Down`, as in
   `TestRetireMigrationDowngradeKeepsCarriers`. Do this only when 75 is the
   current version and the destination release supports the schema version
   that remains after this Down step and all remaining adoption and approval
   state. Migration numbers have gaps: that version is the last migration
   before 00075 (00070 in the release just before it), not 74. Read it from the
   highest-numbered file in the destination release's `internal/store/migrations/`;
   do not take it from `migrate status` on schema 75, which reports the
   database's version, not the binary's target. After the Down step, the
   destination binary's `keep-server migrate status` must print
   `schema up to date at version <that number>`.
3. If downgrade reports `retired carriers and retire approvals must be retained`,
   keep schema 75 and a server that supports retire. Leave processing stopped
   until that server is available, then restart it or deploy a compatible fix.
   Do not delete history, clear `retired_at`, reactivate carriers, disable the
   guard or edit migration-version records to make downgrade succeed. A
   pre-75 server is not a rollback option for this database.
4. Before resuming work, use `GET .../carriers?include_retired=true` to check
   retained retired rows, compare with the default list that hides them, and
   verify that pending retire approvals and adoption receipts remain readable.
   Only restart runners whose protocol is supported by that server.

Re-adopting a retired place is a separate management decision, not a rollback
step. It revives the carrier only with evidence created after `retired_at`;
prod also needs a new approval decided after that time by another human admin.
