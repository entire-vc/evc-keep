#!/bin/sh
# Each full guard removal must fail its behavioral witness on disposable PostgreSQL.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
. "$root/scripts/mutation-helpers.sh"
temp_workspace
mutation_apply_only || : "${KEEP_DATABASE_URL:?disposable PostgreSQL required}"
mutation_snapshot "$work/tree"
python3 - "$root" "$work/tree" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys

root, tree = map(Path, sys.argv[1:])
sys.path.insert(0, str(root / 'scripts/lib'))
from mutation_edit import named_edit

source = 'internal/api/runners_metadata.go'
scope_guard = '''	scoped, err := catalog.ScopeContains(r.Context(), s.ir, p.OrgID, p.Scope, tenancy.Org(p.OrgID))
	if err != nil {
		writeAppError(w, err, requestID)
		return
	}
	if !scoped {
		writeError(w, http.StatusNotFound, apperr.ClassNotFound, "not found", requestID)
		return
	}
'''
permission_guard = '''	perms, err := catalog.PermissionsAt(r.Context(), s.ir, contextFromRequest(r, p), tenancy.Org(p.OrgID))
	if err != nil {
		writeAppError(w, err, requestID)
		return
	}
	if !perms[identity.PermReadMetadata] {
		writeError(w, http.StatusNotFound, apperr.ClassNotFound, "not found", requestID)
		return
	}
'''
label_guard = '''		if len(labels) > 0 {
			if err := json.Unmarshal(labels, &item.Labels); err != nil {
				writeError(w, http.StatusServiceUnavailable, apperr.ClassNotReady, "runner metadata unavailable", requestID)
				return
			}
		}
'''
# Compound removals also delete every now-unused variable/import/SQL argument.
mutations = [
    ('scope-noop', 'TestBBRunnerMetadataVisibility', [(source, scope_guard, '')]),
    ('permission-noop', 'TestBBRunnerMetadataVisibility', [
        (source, permission_guard, '')]),
    ('tenant-query-noop', 'TestBBRunnerMetadataVisibility', [
        (source, 'FROM runners WHERE org_id=$1 ORDER BY id`, p.OrgID)', 'FROM runners ORDER BY id`)')]),
    ('authentication-noop', 'TestBBRunnerMetadataVisibility', [
        ('internal/api/router.go', 'Pattern: "/orgs/{org_id}/runners", Auth: true', 'Pattern: "/orgs/{org_id}/runners", Auth: false')]),
    ('labels-noop', 'TestBBRunnerMetadataCanary', [
        (source, 'Labels     runnerMetadataLabels', 'Labels     json.RawMessage     '),
        (source, '\t\tvar labels json.RawMessage\n', ''),
        (source, '&item.Host, &labels,', '&item.Host, &item.Labels,'),
        (source, label_guard, '')]),
    ('value-field', 'TestResponseFieldsAreClosed/RunnerMetadata', [
        (source, 'type runnerMetadata struct {', 'type runnerMetadata struct {\n\tValue string `json:"value"`')]),
    ('credential-field', 'TestResponseFieldsAreClosed/RunnerMetadataLabels', [
        (source, 'type runnerMetadataLabels struct {', 'type runnerMetadataLabels struct {\n\tCredential string `json:"credential"`')]),
    ('revocation-noop', 'TestBBRunnerMetadataClosedProjection', [
        (source, '\t\tvar revokedAt *time.Time\n', ''),
        (source, '&labels, &revokedAt', '&labels, new(*time.Time)'),
        (source, '\t\tif revokedAt != nil {\n\t\t\titem.Status = "revoked"\n\t\t}\n', '')]),
]

def events(output):
    parsed = []
    for line in output.splitlines():
        try:
            parsed.append(json.loads(line))
        except ValueError:
            pass
    return parsed

def run(test):
    result = subprocess.run(['go', 'test', '-json', '-count=1', '-timeout=90s',
                             '-run=^' + test + '$', './internal/api'], cwd=tree,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=150)
    return result.returncode, events(result.stdout)

apply_only = os.environ.get('MUTATION_APPLY_ONLY') == '1'
if not apply_only:
    code, ev = run('(TestBBRunnerMetadata.*|TestResponseFieldsAreClosed)')
    if code or any(e.get('Action') == 'skip' for e in ev):
        raise SystemExit('FAIL baseline: tests failed or skipped')
    print('ok   baseline: runner metadata and closed fields green, no skips', flush=True)

for name, witness, edits in mutations:
    originals = {filename: (root / filename).read_text() for filename, _, _ in edits}
    changed = dict(originals)
    for filename, before, after in edits:
        changed[filename] = named_edit(name, changed[filename], before, after, src=filename)
    try:
        for filename, content in changed.items():
            (tree / filename).write_text(content)
        if apply_only:
            print('ok   ' + name + ': applies', flush=True)
            continue
        code, ev = run(witness)
        failed = any(e.get('Action') == 'fail' and e.get('Test') == witness for e in ev)
        invalid = any(e.get('Action') in ('skip', 'build-fail') or
                      any(marker in str(e.get('Output', '')) for marker in (
                          '[build failed]', '[setup failed]', 'panic:',
                          'create scratch database failed', 'connection failed',
                          'database operation deadline exceeded')) for e in ev)
        if not code or not failed or invalid:
            raise SystemExit('FAIL ' + name + ': designated behavioral assertion did not reject mutant')
        # Do not print captured output: even a deliberate leak stays private.
        print('ok   ' + name + ': ' + witness + ' red', flush=True)
    finally:
        for filename, content in originals.items():
            (tree / filename).write_text(content)
PY
