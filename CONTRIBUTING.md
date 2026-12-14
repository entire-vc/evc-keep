# Contributing to Keep

Keep exists to keep a secret's *value* out of places it shouldn't be.
Every rule below exists in service of that one property. They apply
equally to a human contributor and to an AI coding agent working on
this codebase — nothing here is softer for one than the other.

## The rule that isn't negotiable

**A secret's value must never appear in:** application logs, test
output, API responses, MCP tool output, error messages, panic traces,
CI job output, or a code comment / commit message / issue / PR
description.

What *is* safe to log, return, or print: the secret's **name**,
**version**, and a keyed **fingerprint** (HMAC over the value, never the
value or a plain hash of it) — never the value, never its length in a
form that materially narrows the search space, never a prefix/suffix.

If you're not sure whether something you're about to print counts as
"the value" — assume it does, and find another way to say what you were
trying to say.

## Write the leak test before the feature

Any change that touches a secret's value in memory — a new provider, a
new API endpoint, a new log statement near secret-handling code — ships
with a test that asserts the value does **not** appear in the surface
you're touching (log output, response body, error string), and that
test must fail on the old code and pass on the new one.

This is written first, not added after the feature works. A feature
that "should" not leak a value and a feature that's been shown not to
is a different level of confidence, and this project only ships the
second kind.

The same standard applies to any check you add for another reason:
before trusting a green run, show that the same check goes red on a
deliberately bad input. A check that has never been observed to fail
is indistinguishable from a check that can't.

## Before you open a merge request

- `make lint` — gofmt, `go vet`, `golangci-lint`.
- `make race` — `go test -race ./...`.
- Mutation checks (`scripts/check-*-mutations.sh`): run locally only
  the ones your diff touches, listed by `scripts/mutations-for-diff.sh`.
  Follow [the local PostgreSQL procedure](#local-mutation-checks-with-postgresql)
  to reset the database before each script. Shared files (`go.mod`, the
  linter config, the mutation helpers) select all of them.
  In CI a merge request pipeline runs no mutation suite and starts no
  mutation child pipeline, so the local run above is your own check. The full set runs once a night, in the nightly
  schedule, and nowhere else: not on a push to `main`, not on a release tag,
  not in a pipeline started by hand on a branch. It covers what each merge
  brought to `main`. A release tag does not run the set again: its `release`
  job publishes only when the newest nightly on the tag's commit or an
  ancestor of it succeeded with every mutation job green
  (`scripts/release-nightly-gate.py`). The batch pipeline
  (`KEEP_MUTATION_BATCH=true`) runs only when someone starts it by hand. A
  red nightly is fixed like a red `main`.
- A manually started **branch** batch may explicitly set
  `KEEP_MUTATION_PURPOSE` (a short lowercase purpose such as
  `rotation-runtime-v1`) to allow completed-result reuse. Requests with the
  same full ref, commit, purpose and generated job plan share the successful
  mutation result for at most 24 hours. Use a distinct purpose when a consumer
  requires a fresh runtime result. Without a purpose reuse is unavailable.
  All manual batches share one trigger resource group until both child levels
  finish. Before generating heavy suite jobs, optional batches check every
  active or queued nightly FULL on the default branch and fail if one exists.
  They check again immediately before publishing the child, after reuse API
  work; a newly queued nightly or unavailable policy API still denies admission.
  This includes manual batches without a purpose. Retrying admission rechecks
  the policy and removes any stale generated child first. A batch admitted
  before a nightly starts is not canceled or preempted; subsequent optional
  admissions yield. Nightly FULL keeps its complete manifest and existing
  suite resource groups. Missing policy data or API access fails admission;
  it never restores the original FULL child or reports a successful skip.
  Admission
  checks the canonical producer, both successful child pipelines and every
  expanded job, including shards. After policy admission, missing reuse proof
  or a reuse API error keeps the original child and its per-job receipts. A reuse child preserves every
  expanded job name. Each job checks its own producer again and publishes
  `mutation-reuse.json` with the exact producer pipeline and job IDs, so
  consumers can retrieve the original logs and artifacts.
  It fails if that proof becomes unavailable. Nightly and release gates are
  independent and never consume branch admission receipts.
  Jobs with unchanged inputs can also reuse an executed shard from a different
  commit of the same branch and purpose, within 24 hours. The successful job
  publishes `.mutation-receipt/<job>-<shard>.json` as an artifact; its canonical
  project, commit, root/child/job IDs, purpose, input digest and shard must all
  match the GitLab producer and the root range plan. Pipeline success or a log
  message alone is insufficient. Verified shards keep their exact expanded
  job names as mandatory checks on `ci-fast`, without the suite resource group
  or services. Each publishes its original producer refs in
  `.mutation-receipt/consumer-<job>-<shard>.json`. Other shards keep their suite and resource group.
  They check again before the suite body, to catch producers that finished
  while they queued, and publish a consumer artifact on reuse. Consumer receipts
  never become producers, including through exact-batch admission: that path
  also revalidates every original job artifact against its publisher inputs.
  Reuse requires the same active publisher throughout both pipeline chains,
  with server-confirmed Maintainer or Owner membership and separated caches.
  Receipts record the membership level and branch protection metadata; those
  values must still match when consumed. Unavailable metadata, changed roles
  or protection, and other publishers retain ordinary execution.
  Missing, expired or unreadable proof runs the suite;
  losing proof after generation makes the mandatory consumer check fail.
  Admission covers concurrent requests selected before the first result
  completed. The existing selector already avoids a completed unchanged
  branch batch; its single `no-mutations` job stays unwrapped.
  Start new requests through the canonical operator entry point:
  `python3 scripts/start-mutation-batch.py --ref <full-branch-name> --head <full-commit-sha> --purpose <stable-consumer-purpose>`.
  It checks the canonical project and current branch commit before creating
  the pipeline with batch, purpose and expected-commit variables. Before
  selection or child generation, CI requires that expected commit to match
  `CI_COMMIT_SHA` for an explicit branch purpose. A moved ref or missing
  expected commit fails that request without admitting mutation jobs.
  Keep the same purpose for retries
  of one consumer (for example, `rotation-history-runtime`); use a different
  purpose for a consumer that needs fresh runtime evidence. It uses the
  operator's existing `glab` account, starts one real batch, and never polls,
  retries or cancels other jobs. A branch moving during creation is also
  reported by the command; inspect that pipeline before consuming its result.
  An agreed mandatory run can proceed during nightly FULL by adding
  `--required --owner-card <full-card-uuid> --reason <public-nonblank-reason>`
  to the same command. This is the operator's statement that this exact
  ref, full commit and purpose were agreed on that owner card. A UUID alone
  is not agreement; the command does not machine-verify approval or membership.
  Keep the reason printable, at most 256 characters, and free of secrets.
  These options supply `KEEP_MUTATION_REQUIRED=true`, `KEEP_MUTATION_OWNER_CARD`,
  `KEEP_MUTATION_REASON` and `KEEP_MUTATION_EXPECTED_REF` alongside the existing
  purpose and expected SHA. The successful root `mutation-range` artifact
  binds the full tuple, project, pipeline and job IDs. Admission retrieves
  that artifact from the verified root job and checks equality, actual ref/SHA,
  root/bridge/wrapper identity and the active publisher throughout the chain.
  Missing, foreign or mismatched evidence fails before creating suite jobs,
  including on retry. The artifact and admission receipt retain the statement
  for audit. Existing reuse trust checks, release gates and protected job
  rules still apply; mandatory admission does not override them.
- Before waiting on CI, look at the pipeline of `main`. If `main` is red,
  your merge request will not go green for reasons that are not yours:
  depend on the fix for `main` instead of re-running CI.
- A re-review after changes requested covers the fix diff only, not the
  whole merge request again.
- CI also runs a secret scanner over your diff (gitleaks). It fails
  closed: if you need a fixture that looks like a real credential (e.g.
  a provider conformance test), add it to the allowlist in
  `.gitleaks.toml` with a comment explaining why it's fake, rather than
  disabling the scan.
- Tool-specific instruction files are not part of this repository (see
  `.gitignore`) — this project's contributor norms live entirely in
  this file and in `SECURITY.md`, so that they're the same for every
  contributor regardless of what tooling they use.

### Local mutation checks with PostgreSQL

Database-backed mutation checks need a fresh database before **each
script**, not just before the loop. Mutants and tests can change schema
constraints, grants and rows; copying the source tree does not restore
PostgreSQL state. A successful migration command against an existing
database also does not undo changes to an already-applied migration.

Use a dedicated, disposable PostgreSQL instance. The example below uses
fake test credentials and runs two database-backed suites. Choose an
unused localhost port and container name; never point this reset loop at
a database containing data you want to keep.

```sh
(
    set -eu
    mutation_container=keep-mutation-tests
    mutation_port=55432
    docker run -d --name "$mutation_container" \
        -e POSTGRES_USER=keep -e POSTGRES_PASSWORD=keep -e POSTGRES_DB=keep \
        -p "127.0.0.1:$mutation_port:5432" postgres:17
    trap 'docker rm -f "$mutation_container" >/dev/null' EXIT
    export KEEP_DATABASE_URL="postgres://keep:keep@127.0.0.1:$mutation_port/keep?sslmode=disable"

    attempts=0
    until docker exec "$mutation_container" pg_isready -U keep -d postgres -q; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 30 ] || exit 1
        sleep 1
    done

    for script in scripts/check-audit-mutations.sh scripts/check-builtin-mutations.sh; do
        docker exec "$mutation_container" dropdb --if-exists --force -U keep keep
        docker exec "$mutation_container" createdb -U keep keep
        go run ./cmd/keep-server migrate up
        "$script"
    done
)
```

For your change, replace the two example paths with
`$(scripts/mutations-for-diff.sh)` and keep the reset and migration inside
the loop. Each script must exit successfully and report a green baseline;
a timeout, skipped database test or red baseline is not a passing run.
The subshell stops on the first failure and removes its test container.
CI already provisions a separate PostgreSQL service for each job; this
local procedure does not change CI behavior.

## Public repository

This repository is public. Code, comments, test names, error messages,
scripts, CI config and commit messages are written in English and carry
no internal planning labels (milestone or wave numbers).
`scripts/check-public-hygiene.sh` enforces it in CI; run it before you
push. `docs/` is not scanned for Cyrillic or wave labels (the deny-list
below does cover it). When a test genuinely needs a non-Latin
character (a homoglyph host, say), write it as an escape
(`"\u0430pi.example.com"`); only if that is impossible, put
`public-hygiene:allow` on that line with the reason next to it. The
marker excuses that one line, never the rest of the file or a file name.

What the check rejects:

- Cyrillic in file contents and in tracked file names, across the
  Cyrillic blocks (U+0400-U+052F, U+1C80-U+1C8F, U+2DE0-U+2DFF,
  U+A640-U+A69F).
- Internal wave labels: the letter `W`, digits, a `.` or `_`, digits
  (`W<n>.<n>`, `W<n>_<n>`, any number of digits). A label is not shielded
  by a preceding underscore or a `Test`/`Benchmark`/`Fuzz`/`Example`
  prefix, so `Test_W<n>_<n>` is caught; a label glued to a preceding
  capital letter or digit is not a label.
- The same two rules in commit messages (subject and body) and, in a
  merge-request pipeline, in the merge request title: the title becomes
  the commit subject on `main` (in the merge commit, or as the whole
  squash commit message) and reaches the public mirror. The merge request
  description is not checked: no commit template of this project copies
  it into a commit, so it never reaches `main` or the mirror. In a
  merge-request pipeline a missing or empty commit range fails the job
  instead of passing silently.
- Words from a private deny-list (internal names that must not reach the
  public tree). CI passes the list as the file variable
  `PUBLIC_HYGIENE_DENYLIST`, one word per line; the list itself is not in
  this repository. A word is matched case-insensitively as a whole word,
  across the whole tree including `docs/`, in tracked file names, in
  commit messages and in the merge request title. A hit
  is reported as `path:line` without the word (a file name as its
  position in `git ls-files`), and any report line of the other rules
  that would show a listed word is withheld. In a merge-request
  pipeline a missing or empty list fails the job; a local run without the
  variable prints `deny-list: not configured, skipped`.

Binary files are not scanned: a tracked binary is not text a reader sees
in a diff, and arbitrary bytes would trip the Cyrillic check by chance.

A merge request that conflicts with `main` is resolved with
`git fetch origin && git merge origin/main`, never a rebase and a
force-push. Keep git's default subject: in a merge-request pipeline a
commit with two or more parents whose subject is exactly
`Merge remote-tracking branch 'origin/main' into <branch>` (or
`Merge branch 'main' into <branch>`, with or without quotes around the
branch) is checked with the source branch name left out, since that name
already reaches `main` in the merge commit GitLab writes. The rest of the
subject and the body are checked as usual; a subject you write yourself, a
`git pull` subject (`... of <url> into ...`) and any other branch name are
checked in full.

One exception for stacked merge requests: when the branch was started from
another merge request's branch and that parent was squash-merged, the
parent's own merges of `main` stay in your range, under the same default
subjects naming the parent branch. That branch name is left out too, but
only when the GitLab API and git prove it: exactly one merge request has it
as its source branch, it is merged into your target branch, its merge or
squash commit is in your diff base, and the commit is in its head. The job
names each such commit and the parent's `!<iid>`. Any API or git error
leaves the name checked.

## CI coverage for documentation changes

The security scanner, its finding selftests and public hygiene remain in the
parent pipeline. The full Go test matrix and browser checks run in a
dependent child pipeline, so a failed child fails the parent; the mutation
suites of the browser checks run after review, with the other mutation jobs
(see above).

An MR can omit those heavy jobs only when its complete diff modifies
existing regular files in the explicit documentation list in
`scripts/generate-test-pipeline.py`. New, deleted, renamed, executable or
symlink paths, mixed changes and an unavailable diff run full coverage.
The default branch, scheduled and manually started pipelines always run
full coverage. Set `KEEP_FULL_CI=1` to force it in an MR as well.
Full mutation set: the nightly schedule on main, and only there.

A push to any other branch creates no branch pipeline. Full coverage for
that commit comes from its MR pipeline; the nightly branch secret scan
covers commits outside the default branch. Draft MRs skip pipelines unless
`RUN_DRAFT_CI=1`. Any of the labels `hold`, `no-automerge`, `no-merge`,
`do-not-merge`, `dont-merge`, `wip`, `blocked`, `needs-review` or
`needs-independent-review` skips MR pipelines even with the draft override.
To test a branch before it is ready for review, use that override on a draft
without a hold label, or start a branch pipeline manually. After clearing
the draft or hold gate, push again or run an MR pipeline explicitly if the
state change did not create one.

New pushes to the default branch cancel interruptible jobs from older
push pipelines, including their full-test children. Publishing and release
jobs remain non-interruptible. Scheduled pipelines, mutation batches and
release tags retain `on_new_commit: none`; manually started default-branch
pipelines keep that policy too.

Run `python3 scripts/test_ci_config.py` (with PyYAML installed) when
changing the CI configuration or selector. The checks include negative
controls for every security stage and the docs-only classification.
With an authenticated `glab`, run
`python3 scripts/check-ci-dry-run.py <unprotected-ref>` (a branch with no open MR) to validate the
expanded job sets against GitLab without creating pipelines. Identical
generated configurations reuse one lint response.

## Review and merge

`main` is protected: every change lands through a merge request, and no
one pushes to it directly — including a maintainer authoring their own
code. No one merges their own security- or provider-affecting change
without an independent review having looked at it first.

A change that touches the secret value path (`pkg/secret`, providers,
the plaintext zone, anything that answers outward) gets a leak review,
and a change to cryptography (sealer, fingerprint, job signing and
delivery) gets a crypto review, **before** it is sent to the maintainer.
Paste each reviewer's verdict into the merge request. Findings from the
maintainer's review are fixed on the same branch and in the same merge
request; only a finding outside the change's scope becomes a separate
issue.

Keep merge requests small and focused, and describe what changed and
how you tested it — the acceptance criterion for a change is the
command you ran and the output you got, not "should work now".

## Reporting a vulnerability

Do not open a public issue for a security vulnerability — see
[SECURITY.md](SECURITY.md).
