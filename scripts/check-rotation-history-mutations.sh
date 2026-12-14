#!/bin/sh
# Prove rotation history guards with behavioral failures, never compiler errors.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
. "$root/scripts/mutation-helpers.sh"
temp_workspace
mutation_apply_only || : "${KEEP_DATABASE_URL:?KEEP_DATABASE_URL must name disposable PostgreSQL}"
mutation_snapshot "$work/tree"
python3 - "$root" "$work" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys

root, work = map(Path, sys.argv[1:])
sys.path.insert(0, str(root / 'scripts/lib'))
from mutation_edit import named_edit

api = 'internal/api/rotation_history.go'
runs = 'internal/rotation/runs.go'
test = 'TestBBRotationHistoryReadMetadata'
mutations = [
    ('auth-noop', 'internal/api/router.go', test, 'Method: "GET", Pattern: "/orgs/{org_id}/secrets/{secret_id}/rotations", Auth: true', 'Method: "GET", Pattern: "/orgs/{org_id}/secrets/{secret_id}/rotations", Auth: false'),
    ('authorization-noop', api, test, 'id, p, ok := ro.historySecret(w, r)\n\tif !ok {\n\t\treturn\n\t}', 'id, _ := uuid.Parse(r.PathValue("secret_id"))\n\tp, _ := identity.FromContext(r.Context())'),
    ('read-only-right', api, test, '!perms[identity.PermReadMetadata]', '!perms[identity.PermDeploy]'),
    ('permission-noop', api, test, 'perms, err := catalog.PermissionsAt(r.Context(), ro.sec.ir, tc, found.Scope)\n\tif err != nil {\n\t\twriteAppError(w, err, rid)\n\t\treturn uuid.Nil, p, false\n\t}\n\tif !perms[identity.PermReadMetadata] || !scoped {', 'if !scoped {'),
    ('scope-noop', api, test, 'if !perms[identity.PermReadMetadata] || !scoped {', 'if !perms[identity.PermReadMetadata] || false {'),
    ('org-filter-noop', runs, test, 'SELECT `+runColumns+` FROM rotation_runs\n\t\tWHERE org_id=$1 AND secret_id=$2 AND (NOT $3', 'SELECT `+runColumns+` FROM rotation_runs\n\t\tWHERE $1::uuid IS NOT NULL AND secret_id=$2 AND (NOT $3'),
    ('secret-filter-noop', runs, test, 'SELECT `+runColumns+` FROM rotation_runs\n\t\tWHERE org_id=$1 AND secret_id=$2 AND (NOT $3', 'SELECT `+runColumns+` FROM rotation_runs\n\t\tWHERE org_id=$1 AND $2::uuid IS NOT NULL AND (NOT $3'),
    ('limit-noop', api, test, 'p.OrgID, id, 20, 0)', 'p.OrgID, id, 200, 0)'),
    ('newest-first', runs, test, 'ORDER BY created_at DESC, id DESC LIMIT $4', 'ORDER BY created_at ASC, id DESC LIMIT $4'),
    ('tie-order', runs, test, 'ORDER BY created_at DESC, id DESC LIMIT $4', 'ORDER BY created_at DESC, id ASC LIMIT $4'),
    ('input-guard-noop', api, test, 'if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {', 'if false {'),
    ('query-guard-noop', api, test, 'r.URL.RawQuery != "" || ', ''),
    ('body-guard-noop', api, test, 'r.ContentLength != 0 || len(r.TransferEncoding) != 0', 'false'),
    ('unknown-body-length', api, test, 'r.ContentLength != 0', 'r.ContentLength > 0'),
    ('closed-fields', api, 'TestResponseFieldsAreClosed', 'type RotationMetadata struct {', 'type RotationMetadata struct {\n\tValue string `json:"value"`'),
    ('metadata-type-pin-noop', 'internal/api/closed_fields_test.go', 'TestVerifyResultExceptions_RedRun', '\t\t"RotationMetadata": reflect.TypeOf(RotationMetadata{}),\n', ''),
    ('query-leak', api, test, '"rotation history request invalid", rid)', '"rotation history request invalid: " + r.URL.RawQuery, rid)'),
    ('no-store-noop', api, test, 'deployHeaders(w)', ''),
]
apply_only = os.environ.get('MUTATION_APPLY_ONLY') == '1'

def events(output):
    result = []
    for line in output.splitlines():
        try:
            result.append(json.loads(line))
        except ValueError:
            pass
    return result

def baseline_diagnostics(status, output):
    # Never echo raw compiler/test output: it may contain a credential.
    reason = 'unclassified tool/test failure'
    if b'-race requires cgo' in output:
        reason = 'race requires cgo (CGO_ENABLED=1)'
    elif b'C compiler' in output and (b'not found' in output or b'unavailable' in output):
        reason = 'C compiler unavailable (install build-base)'
    print('baseline: ' + reason + '; exit=' + str(status), flush=True)

def run_tests(pattern, race=False):
    args = ['go', 'test', '-json', '-count=1', '-timeout=120s', '-run=' + pattern]
    if race:
        args += ['-race', '-p', '1']
    return subprocess.run(args + ['./internal/api'], cwd=work/'tree', stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=180)

for name, filename, designated, before, after in mutations:
    source = (root/filename).read_text()
    target = work/'tree'/filename
    target.write_text(named_edit(name, source, before, after, None, filename))
    try:
        if apply_only:
            print('ok   history-' + name + ': applies', flush=True)
            continue
        run = run_tests('^' + designated + '$')
        ev = events(run.stdout)
        rejected = any(e.get('Test') == designated and e.get('Action') == 'fail' for e in ev)
        invalid = any(e.get('Action') in ('skip', 'build-fail') or any(marker in str(e.get('Output', '')) for marker in (
            '[build failed]', '[setup failed]', 'panic:', 'database operation deadline exceeded',
            'create scratch database failed', 'open admin pool on scratch database failed',
            'connection failed (unclassified)')) for e in ev)
        if run.returncode != 1 or not rejected or invalid:
            raise SystemExit('FAIL history-' + name + ': designated behavioral assertion did not reject mutant')
        print('ok   history-' + name + ': ' + designated + ' red', flush=True)
    finally:
        target.write_text(source)
if apply_only:
    sys.exit(0)
run = run_tests('^(TestBBRotationHistory|TestResponseFieldsAreClosed|TestVerifyResultExceptions)', race=True)
if run.returncode or any(e.get('Action') == 'skip' for e in events(run.stdout)):
    baseline_diagnostics(run.returncode, run.stdout)
    for event in events(run.stdout):
        if event.get('Action') in ('fail', 'skip', 'build-fail'):
            # Test and Package may contain values in dynamic names; emit only the allowed action.
            print('baseline: ' + event['Action'], flush=True)
    raise SystemExit('FAIL baseline: rotation history tests failed or skipped')
print('ok   baseline: rotation history race tests green, no skips', flush=True)
PY
