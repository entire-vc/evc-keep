# `exec_with_secret` version pairs

A version pair passes two distinct active UTF-8 versions of one builtin secret
to a fixed executable in the order `[expected, replacement]`. The server
requires an explicit opt-in and enrollment-attested runner attributes.

| `keep-server` opt-in | Secret class | Runner environment |
| --- | --- | --- |
| `KEEP_EXEC_VERSION_PAIRS=1` | `prod` | `production` |
| `KEEP_EXEC_VERSION_PAIRS=1` or `KEEP_NONPROD_EXEC_VERSION_PAIRS=1` | `dev` | `development` or `staging` |

Both lanes require known attributes, `platform=linux` and `uid_shared=false`.
With only the nonproduction flag, production runners and `prod` secrets are
rejected. With both flags unset or set to any value other than `1`, both REST
routes are disabled and existing pair requests cannot be approved or issued.
Set the flags at process startup. A production rollout requires a build of
both `keep-server` and `keep-runner` containing this production contract.
Earlier pair-capable runners support the nonproduction wire contract.

## Register and submit

For Billing, install the dedicated CLI at one fixed absolute path in a
protected directory listed in `exec_bin_dirs`. The host and server templates
must have the same digest and satisfy `runnerproto.IsVersionPairTemplate`.
Use one `argv` entry for the executable, zero parameters, one fixed
`secret_env` entry and `network: none`. Set `allow_exec: true` in the
runner's host policy. Provision a dedicated child account and private working
directory with `-exec-uid`, `-exec-gid`, and `-exec-home`. Enroll the
production runner with `-uid-shared=false`, `-platform linux`, and
`-environment production`. Kernel network namespaces are mandatory. The
host must use a plain-file core dump pattern. The runner sets the child's
core limit to zero.

For an isolated stand, install the synthetic witness and use the same
template shape.

```json
{
  "id": "pair-check",
  "argv": ["/opt/keep-exec/bin/pair-check"],
  "secret_env": ["KEEP_SYNTHETIC_PAIR"],
  "network": {"mode": "none"}
}
```

With the ordinary Keep CLI configured for the stand, an organization admin
registers the template. An actor with metadata access and deploy permission
submits a request. `EXPECTED_ID` and `REPLACEMENT_ID` are catalog version UUIDs.
Choose a unique `REQUEST_ID` for each scenario.

```sh
keep exec-template put pair-check --binary /opt/keep-exec/bin/pair-check \
  --secret-env KEEP_SYNTHETIC_PAIR
keep exec-with-secret submit "$SECRET_NAME" --runner "$RUNNER_ID" \
  --template pair-check --expected-version "$EXPECTED_ID" \
  --replacement-version "$REPLACEMENT_ID" --request-id "$REQUEST_ID" --json
keep exec-with-secret status "$REQUEST_ID" --json
```

The CLI sends `PUT /v1/exec-templates/pair-check` with `binary` and `secret_env`.
Submission uses `POST /v1/exec-with-secret` with `secret`, `runner_id`,
`template_id`, `expected_version_id`, `replacement_version_id`, `request_id`
and optional `workspace_id` and `project_id`. Status uses
`GET /v1/deployments/{request_id}`. These routes accept references through the
ordinary authenticated `/v1` API. A template registration returns 204. A
pending submission returns 202 and its console approval link. The CLI exits
with 3 for requested approval, 4 for queued execution, and 0 for success.

Open the approval link in the Keep console and sign in with a second factor.
Review the two version IDs, runner and target key before approving. The form
binds the decision to both the stored `target_key` and `binding_hash`. For the
negative checks, leave one request pending, try its form at AAL1, and send an
AAL2 form with either hash taken from a second request. Each request must
remain without a runner job after a refused decision. Approve an exact AAL2
form as the positive control and verify that the runner completes that job.

For acceptance on the test stand, build the witness with
`CGO_ENABLED=0 go build -o pair-check ./scripts/testbed/paircheck`. Install a
root-owned copy at `/opt/keep-exec/bin/pair-check`. Set up the writable
`/var/lib/keep-exec-pair/launches` file under the dedicated child account, with
the directory owned by root. The root-owned `/etc/keep-exec-pair/digests` file
contains two lowercase SHA-256 digests, in order, of the high-entropy
synthetic values supplied through the stand's input flow. The witness reads
the fixed environment entry and records one launch marker before checking the
order and digest of both members. Use `wc -l </var/lib/keep-exec-pair/launches`
before and after each request to verify zero launches for refused decisions
and exactly one for the positive case. Correlate the successful job with the
request ID and target key and scan collected output with the stand's leak
scanner using protected inputs.

## Threat model for the version pair

The pair extends the existing exec plaintext boundary to two versions of one
secret. Upon delivery to the authenticated runner, the builtin backend checks
both catalog rows under locks and verifies each value against its keyed
fingerprint. The backend builds an ordered JSON array `[expected, replacement]`
and encrypts it to the runner's pinned HPKE key. Both provider versions and
fingerprints are signed and bound into the delivery context. The runner
verifies both fingerprints on receipt before setting one fixed environment
variable for a fixed executable. Template bytes, caller parameters and
network destinations are constrained by the runner's local policy. Version
pairs require a kernel network namespace even on hosts that permit relaxed
network isolation for older templates.

The plaintext surfaces are the backend's pair assembly, the runner's
verification, and the isolated child environment. The runner drops all
child stdout and stderr for a pair. It reports the exit result and records
request and job metadata. API responses use the existing closed deployment
result. The executable receives no secret arguments. The runner clears its
environment reference after process start and reaps processes under the child
account after execution. Keep wipes mutable pair buffers, value carriers and
fingerprint key carriers. Go strings and the operating system may retain
copies involved in JSON parsing or process startup. The host kernel, privileged
host operator, server and builtin backend, and the installed executable
remain trusted with access to the data they handle. The enrollment authority
attests the host attributes. The runner's network namespace and dedicated UID
enforce isolation locally. The executable must avoid writing either
member to local files, system logging facilities or sockets.

The server stores references, digests and fingerprints with the request. An
organization-wide allow rule cannot bypass console AAL2 for a pair. The
approval is scoped to the current request, runner, template, catalog versions
and requester context. The repository checks the exact hashes and reloads the
template, runner attributes and active catalog versions before creating a job.
Submission, approval, and one-time material issuance each enforce the server
opt-in and the separation between production and nonproduction runner and
secret classes. The builtin backend rechecks the signed class against the
catalog at issuance. Legacy single-version jobs retain their signing encoding
and existing approval and output behavior.
