#!/bin/sh
# Every disabled restriction must fail a named behavioral test on real Postgres.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
. "$root/scripts/mutation-helpers.sh"
temp_workspace
mutation_apply_only || : "${KEEP_DATABASE_URL:?disposable PostgreSQL is required}"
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
apply_only = os.environ.get('MUTATION_APPLY_ONLY') == '1'

def run(packages, test):
    result = subprocess.run(['go', 'test', '-json', '-count=1', '-timeout=180s',
                             '-run=^' + test + '$', *packages], cwd=tree,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
    events = []
    for line in result.stdout.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
    return result.returncode, events

if not apply_only:
    status, events = run(['./internal/api', './internal/identity', './internal/store'],
                         'TestBBPlugin(Profile|CarrierVerify|NewDeploymentTargets|DeploymentTargetKinds).*')
    passed = sum(e.get('Action') == 'pass' and str(e.get('Test', '')).startswith('TestBBPlugin') for e in events)
    if status or passed < 7 or any(e.get('Action') == 'skip' for e in events):
        raise SystemExit('FAIL profile baseline: tests must pass with zero SKIP')
    print('GREEN profile baseline: HTTP, scoped verify, claims, issuance and downgrade; zero SKIP', flush=True)

mutations = []
def edit(name, file, before, after, test, package='api'):
    mutations.append((name, [(file, before, after)], test, package))

def body(file, start, end):
    source = (root / file).read_text()
    return source.split(start, 1)[1].split(end, 1)[0]

integration = 'internal/identity/integration.go'
repo = 'internal/identity/repo.go'
api = 'internal/api/bb_profile.go'
catalog = 'internal/catalog/authz.go'
issuance = 'TestBBPluginProfileIssuance'
edit('issue-profile-validation', repo,
     '\tif err := r.checkIssueProfile(ctx, p); err != nil {\n\t\treturn IssueResult{}, err\n\t}\n', '', issuance, 'identity')
edit('authenticated-token-binding', repo,
     '\tif !profile.valid() || profile != p.IntegrationProfile || (profile != "" && kind != KindAgent) {\n\t\treturn Principal{}, ErrTokenUnknown\n\t}\n', '', issuance, 'identity')
start = 'func (r *Repo) ProfileForPrincipal(ctx context.Context, p Principal) (string, error) {'
old = body(integration, start, '\n}\n')
edit('shared-contract-binding', integration, start + old + '\n}',
     start + '\n\treturn string(p.IntegrationProfile), nil\n}', issuance, 'identity')
edit('shared-contract-revocation', integration,
     'AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now())', '', issuance, 'identity')
edit('transaction-entry', integration,
     '\tif tx == nil || p.Kind != KindAgent || (p.IntegrationProfile != "" && p.IntegrationProfile != ProfileBBPlugin) {\n\t\treturn IssueResult{}, ErrIntegrationProfile\n\t}\n', '', issuance, 'identity')
# Remove the guard and its dependent name variable/column together.
mutations.append(('integration-agent-name', [
    (integration, '\tvar name string\n', ''),
    (integration, 'SELECT sponsor_user_id, name, integration_profile FROM agents', 'SELECT sponsor_user_id, integration_profile FROM agents'),
    (integration, '.Scan(&sponsor, &name, &profile)', '.Scan(&sponsor, &profile)'),
    (integration, 'err != nil || !strings.HasPrefix(name, "bb-plugin:") || len(name) <= len("bb-plugin:")', 'err != nil')], issuance, 'identity'))
# A pre-profiled principal is not fresh even when it has no token yet.
mutations.append(('fresh-integration-principal', [
    (integration, '\tvar name string\n\tvar profile IntegrationProfile\n', '\tvar name string\n'),
    (integration, 'SELECT sponsor_user_id, name, integration_profile FROM agents', 'SELECT sponsor_user_id, name FROM agents'),
    (integration, '.Scan(&sponsor, &name, &profile)', '.Scan(&sponsor, &name)'),
    (integration, '\tif profile != "" {\n\t\treturn IssueResult{}, ErrIntegrationProfile\n\t}\n', '')], issuance, 'identity'))
edit('confirmed-scope', integration,
     '\tif !validIntegrationScope(p.Scope, p.OrgID, sponsor) {\n\t\treturn IssueResult{}, ErrIntegrationProfile\n\t}\n', '', issuance, 'identity')
start = '\tif p.Scope != "user:"+sponsor.String() {'
old = body(integration, start, '\n\tvar exists bool\n')
edit('sponsor-current-role', integration, start + old, '', issuance, 'identity')
start = '\tvar exists bool\n'
old = body(integration, start, '\n\tif _, err := tx.Exec')
edit('legacy-agent-token-preservation', integration, start + old, '', issuance, 'identity')
start = 'func restrictProfilePermissions(profile IntegrationProfile, perms map[Permission]bool) map[Permission]bool {'
old = body(integration, start, '\n}\n')
edit('permission-ceiling', integration, start + old + '\n}', start + '\n\treturn perms\n}', 'TestBBPluginProfileRoutes')
start = 'func integrationGate(ir *identity.Repo, mux *http.ServeMux, next http.Handler) http.Handler {'
old = body(api, start, '\n}\n')
mutations.append(('closed-route-gate', [
    (api, start + old + '\n}', start + '\n\treturn next\n}'),
    (api, '\t"github.com/entire-vc/evc-keep/internal/apperr"\n', ''),
    (api, '\t"github.com/entire-vc/evc-keep/internal/reqid"\n', '')], 'TestBBPluginProfileRoutes', 'api'))
edit('carrier-verification-denial', api,
     '\t\t"GET /v1/carriers/verify/{request_id}",',
     '\t\t"POST /v1/carriers/verify", "GET /v1/carriers/verify/{request_id}",', 'TestBBPluginProfileRoutes')
verify = 'internal/api/carriers_verify.go'
verify_repo = 'internal/deployment/verify.go'
verify_test = 'TestBBPluginCarrierVerify'
# Both the explicit token scope and the shared catalog ceiling must be gone
# for a sponsor with org access to exercise the full personal-scope bypass.
mutations.append(('verify-scope-bypass', [
    ('internal/api/carriers.go', 'if !perms[perm] || !scoped {', 'if !perms[perm] || (false && !scoped) {'),
    (catalog, '\tif !profileScopeAllowed(ctx, scope) {\n\t\treturn nil, nil\n\t}\n', '')], verify_test, 'api'))
edit('verify-sponsor-permission', 'internal/api/carriers.go',
     '\tperms, err := catalog.PermissionsAt(r.Context(), sec.ir, tc, found.Scope)\n\tif err != nil {\n\t\twriteAppError(w, err, rid)\n\t\treturn uuid.Nil, tenancy.Scope{}, p, false\n\t}\n\tif !perms[perm] || !scoped {',
     '\t_ = tc\n\tif !scoped {', verify_test)
edit('verify-carrier-kind-widening', integration,
     '(kind == "env-file" || kind == "mcp-config")', '(kind == "env-file" || kind == "mcp-config" || kind == "file")', verify_test)
mutations.append(('verify-carrier-filter-bypass', [
    (verify_repo, '\t"slices"\n', ''),
    (verify_repo, 'in.SecretID, in.Profile)', 'in.SecretID)'),
    (verify_repo, 'org, secretID uuid.UUID, profile identity.IntegrationProfile)', 'org, secretID uuid.UUID)'),
    (verify_repo, '\tout = slices.DeleteFunc(out, func(c verifyCarrier) bool {\n\t\treturn !profile.AllowsCarrierTarget(c.kind)\n\t})\n', '')], verify_test, 'api'))
mutations.append(('verify-report-carrier-filter-bypass', [
    (verify, '\tif profile != "" {\n\t\trep.Items = slices.DeleteFunc(slices.Clone(rep.Items), func(it deployment.VerifyItem) bool {\n\t\t\treturn !profile.AllowsCarrierTarget(string(it.TargetKind))\n\t\t})\n\t}\n',
     ''),
    (verify, '\t"slices"\n', '')], verify_test, 'api'))
edit('verify-idempotency-profile-binding', verify_repo,
     '\tif in.Profile != "" {\n\t\tnamespace += "/" + string(in.Profile)\n\t}\n', '', verify_test)
edit('verify-credential-leak', api,
     '\t\tif token, ok := identity.BearerToken(r); ok {',
     '\t\tif token, ok := identity.BearerToken(r); ok {\n\t\t\tw.Header().Set("X-Leak-Probe", identity.Reveal(token))', verify_test)
edit('closed-route-default', api, '\tdefault:\n\t\treturn false', '\tdefault:\n\t\treturn true', 'TestBBPluginProfileRoutes')
start = 'func integrationTargetAllowed(p identity.Principal, kind string) bool {'
old = body(api, start, '\n}\n')
edit('deploy-target-ceiling', api, start + old + '\n}', start + '\n\treturn true\n}', 'TestBBPluginProfileDeploy')
deploy_api = 'internal/api/deployments.go'
deploy_targets = 'TestBBPluginNewDeploymentTargets'
bb_fields_gate = ('\tif p.IntegrationProfile == identity.ProfileBBPlugin && !bbDeploymentFieldsAllowed(body.Target.Kind, body.Target.inputFields) {\n'
                  '\t\twriteError(w, http.StatusBadRequest, apperr.ClassInvalidArgument, "invalid deployment request", rid)\n'
                  '\t\treturn\n\t}\n')
edit('deploy-file-field-allowed', api, 'if kind != string(runnerproto.TargetFile) {', 'if true {', deploy_targets)
edit('deploy-field-allowlist-bypass', deploy_api, bb_fields_gate, '', deploy_targets)
edit('deploy-field-refusal-leaks-path', deploy_api, bb_fields_gate,
     bb_fields_gate.replace('"invalid deployment request"', '"invalid deployment request " + body.Target.Path'), deploy_targets)
edit('deploy-prod-shared-runner', 'internal/deployment/policy.go',
     'if class == "prod" && (!host.AttributesKnown || host.UIDShared) {',
     'if class == "prod" && !host.AttributesKnown {', deploy_targets)
edit('read-scope-binding', catalog,
     '\tif !profileScopeAllowed(ctx, scope) {\n\t\treturn nil, nil\n\t}\n', '', 'TestBBPluginProfileRoutes')
edit('resolve-scope-binding', catalog,
     '\tif !profileScopeAllowed(ctx, ref.Scope) {\n\t\treturn tenancy.SecretRef{}, tenancy.NotFoundError(name, tenancy.CheckedLevels(tc))\n\t}\n', '', 'TestBBPluginProfileDeploy')
edit('claim-derived-audit-via', integration, 'return audit.ViaBBPlugin', 'return audit.ViaAPI', 'TestBBPluginProfileDeploy')
edit('body-claim-spoof', 'internal/api/intake.go', '\td.DisallowUnknownFields()\n', '', 'TestBBPluginProfileDeploy')
edit('credential-leak', api,
     '\t\tif token, ok := identity.BearerToken(r); ok {',
     '\t\tif token, ok := identity.BearerToken(r); ok {\n\t\t\tw.Header().Set("X-Leak-Probe", identity.Reveal(token))', 'TestBBPluginProfileNoLeak')
migration = 'internal/store/migrations/00081_integration_profiles.sql'
start = 'UPDATE tokens SET revoked_at = COALESCE(revoked_at, now())'
old = body(migration, start, ';')
edit('downgrade-token-revocation', migration, start + old + ';', '', 'TestBBPluginProfileMigration', 'store')
edit('closed-profile-registry', migration, "CHECK (integration_profile IN ('', 'bb-plugin'))", 'CHECK (true)', 'TestBBPluginProfileMigration', 'store')

edit('profile-token-kind', migration, "CHECK (integration_profile = '' OR kind = 'a')", 'CHECK (true)', 'TestBBPluginProfileMigration', 'store')

mapping = 'internal/identity/integration_mapping.go'
edit('mapping-closed-response', mapping, '`json:"runner_status"`', '`json:"unexpected_runner_status"`',
     'TestIntegrationMappingClosedDTOAndAuthorization')
edit('mapping-confirmation-ttl', mapping, "interval '300 seconds'", "interval '240 seconds'",
     'TestIntegrationMappingChallengeInvalidation')
mapping_route = 'internal/api/integration_mappings.go'
mapping_entry = 'TestIntegrationMappingBBBrowserEntry'
edit('mapping-entry-navigation', mapping_route,
     'r.Header.Get("Sec-Fetch-Mode") == "navigate" && ', '', mapping_entry)
edit('mapping-entry-top-level', mapping_route,
     'if link.host != "" && !fromKeep &&\n\t\tr.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document" {',
     'if link.host != "" && !fromKeep && r.Header.Get("Sec-Fetch-Mode") == "navigate" {', mapping_entry)
edit('mapping-entry-host-only', mapping_route, ' || !exactFormFields(q, "host_id")', '', mapping_entry)
edit('mapping-entry-protected-origin', mapping_route,
     '\tif !fromKeep {\n\t\tc.failMapping(w, http.StatusForbidden)\n\t\treturn\n\t}\n', '', mapping_entry)
edit('mapping-entry-return-host-validation', mapping_route,
     'err != nil || !identity.ValidIntegrationHostID(string(host))', 'err != nil', 'TestConsoleMappingReturnPath')
edit('mapping-entry-secret-leak', 'internal/api/integration_mappings_test.go',
     'if probe.In(res.Body.String()) || probe.In(f.logbuf.String()) {',
     'res.Body.WriteString(probe.Value(1))\n\t\tif probe.In(res.Body.String()) || probe.In(f.logbuf.String()) {', mapping_entry)
edit('reconnect-sponsor-at-issuance', 'internal/identity/integration_connection.go',
     'if human != sponsor {', 'if human != sponsor || issuing {', 'TestIntegrationReconnectAuthority')

for name, edits, test, package in mutations:
    originals = {file: (tree / file).read_text() for file, _, _ in edits}
    try:
        for file, before, after in edits:
            target = tree / file
            source = target.read_text()
            # Both columns intentionally share the same closed registry.
            if name == 'closed-profile-registry':
                if source.count(before) != 2:
                    raise SystemExit('FAIL profile registry anchor count')
                target.write_text(source.replace(before, after))
            else:
                target.write_text(named_edit(name, source, before, after, src=file))
        if apply_only:
            print('ok   ' + name + ': applies', flush=True)
            continue
        status, events = run(['./internal/' + package], test)
        failed = any(e.get('Action') == 'fail' and e.get('Test') == test for e in events)
        invalid = any(e.get('Action') in ('skip', 'build-fail') or '[build failed]' in str(e.get('Output', '')) for e in events)
        if not status or not failed or invalid:
            raise SystemExit('FAIL ' + name + ': named behavioral test did not reject no-op mutant')
        # Never echo captured test output: it could contain a planted credential.
        print('RED ' + name + ' -> ' + test, flush=True)
    finally:
        for file, source in originals.items():
            (tree / file).write_text(source)
print('PASS bb-profile mutations', flush=True)
PY
