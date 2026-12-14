#!/bin/sh
# Every guard of the approval flow must fail its own behavioral test when it
# is switched off in a scratch copy of the tree. A build error, a skip or an
# unrelated failure is not evidence: the designated test must report FAIL.
# Tests use isolated PostgreSQL databases (KEEP_DATABASE_URL).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
. "$root/scripts/mutation-helpers.sh"
temp_workspace
mutation_apply_only || : "${KEEP_DATABASE_URL:?KEEP_DATABASE_URL must name disposable PostgreSQL}"
# The tests need the real schema; applying it here makes the script correct
# on any database, not only one the CI job happened to migrate first.
mutation_apply_only || (cd "$root" && go run ./cmd/keep-server migrate up)
mutation_snapshot "$work/tree"
python3 - "$root" "$work" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys

root, work = map(Path, sys.argv[1:])
import sys
sys.path.insert(0, str(root / 'scripts/lib'))
from mutation_edit import named_edit as mutation_edit
D, A, N, M = 'internal/deployment', 'internal/api', 'internal/notify', 'internal/store/migrations/00075_carrier_retire.sql'
M18 = 'internal/store/migrations/00018_approvals.sql'
# keep_approval_frozen() is replaced by every migration that adds approval
# columns; the mutants must hit the last definition the schema applies, or a
# later CREATE OR REPLACE heals them. That is 00075 now (Up and Down both carry
# it); the snippets below end in the Up-only column list so each target is
# unique. A newer migration that redefines the function must move M along.
UPTAIL = "NEW.retire_request_id) THEN\n        RAISE EXCEPTION 'approval request content is immutable';\n"

# (name, file, before, after, designated test, package)
I = 'internal/identity'
S = 'test/security'
console_test = 'TestConsole2FA_TokenFileSelfApproval'
mutations = [
    ('console-decision-aal', A + '/console.go', '{"POST", "/console/approvals/{id}/decision", accessAAL2, c.decide}', '{"POST", "/console/approvals/{id}/decision", accessAAL1, c.decide}', console_test + '/a_token_only_cannot_decide', S),
    ('ttl', D + '/approval.go', '\tif expired {\n', '\tif false {\n', 'TestDecideAfterTTLIsRefused', D),
    ('self-approval', D + '/approval.go', 'if rtype == string(audit.ActorUser) && rid == in.ApproverID.String() {', 'if false {', 'TestDecideRefusesAgentAndSelf', D),
    ('agent-approver', D + '/approval.go', '\tif !in.ApproverIsUser {\n', '\tif false {\n', 'TestDecideRefusesAgentAndSelf', D),
    ('already-decided', D + '/approval.go', '\tif status != "requested" {\n', '\tif false {\n', 'TestDecideApproveCreatesExactlyTheShownJob', D),
    ('shown-hash', D + '/approval.go', '!equalHash(stored, shown) || ', '', 'TestApprovalBoundToHashTargetSwapRunsNothing', D),
    ('recomputed-hash', D + '/approval.go', ' || !equalHash(stored, recomputed[:])', ' || false && !equalHash(stored, recomputed[:])', 'TestApprovalBoundToHashTargetSwapRunsNothing', D),
    ('exec-pair-aal', D + '/approval.go', 'if in.ApproverAAL != 2 {\n\t\t\treturn DecideResult{}, ErrDecisionAAL', 'if false {\n\t\t\treturn DecideResult{}, ErrDecisionAAL', 'TestExecWithSecretAAL2/AAL1', D),
    ('exec-pair-console', D + '/approval.go', 'if in.DecisionVia != audit.ViaConsole {\n\t\t\treturn DecideResult{}, ErrDecisionChannel', 'if false {\n\t\t\treturn DecideResult{}, ErrDecisionChannel', 'TestExecWithSecretAAL2/non-console', D),
    ('exec-pair-shown-target', D + '/approval.go', ' || !equalHash(expectedTarget[:], shownTarget)', ' || false && !equalHash(expectedTarget[:], shownTarget)', 'TestExecWithSecretAAL2/other_target', D),
    ('exec-pair-submit-host', D + '/exec.go', 'if !r.versionPairAllowed(host, secret, lt) {', 'if false {', 'TestProductionExecPairAdmissionAndRecheck', D),
    ('exec-pair-approval-host', D + '/approval.go', 'if !r.versionPairAllowed(host, secret, lt) {', 'if false {', 'TestProductionExecPairAdmissionAndRecheck', D),
    ('exec-pair-production-opt-in', 'internal/registry/repo.go', 'return p.Production && known', 'return p.Enabled() && known', 'TestExecVersionPairPolicy', 'internal/registry'),
    ('policy-recheck', D + '/approval.go', 'true); perr != nil || secret.provider', 'true); false && perr != nil || secret.provider', 'TestDecideApproveRechecksPolicyAndHost', D),
    ('frozen-approval-status', M, UPTAIL + "    END IF;\n    IF OLD.status <> 'requested' THEN", UPTAIL + "    END IF;\n    IF FALSE THEN", 'TestApprovalRowIsFrozenAfterDecision', D),
    ('frozen-approval-content', M, UPTAIL, "NEW.retire_request_id) THEN\n        NULL;\n", 'TestApprovalContentIsImmutable', D),
    ('frozen-deployment-request', M18, "RAISE EXCEPTION 'deployment request is immutable';", 'RETURN NEW;', 'TestApprovalBoundToHashTargetSwapRunsNothing', D),
    ('console-csrf', A + '/console.go', 'subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) == 1', 'subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) == 1 || true', 'TestConsoleDecisionNeedsCSRFAndSameOrigin', A),
    ('console-foreign-site', A + '/console.go', 'if site != "" && site != "same-origin" {', 'if false {', 'TestConsoleDecisionNeedsCSRFAndSameOrigin', A),
    ('console-foreign-origin', A + '/console.go', 'return err == nil && u.Host != "" && u.Host == r.Host', 'return err == nil && u.Host != "" && u.Host == r.Host || true', 'TestConsoleDecisionNeedsCSRFAndSameOrigin', A),
    ('console-null-origin-needs-site', A + '/console.go', 'if origin == "" || origin == "null" {\n\t\treturn site == "same-origin"', 'if origin == "" || origin == "null" {\n\t\treturn true', 'TestConsoleDecisionNeedsCSRFAndSameOrigin', A),
    ('console-null-origin-refused', A + '/console.go', 'if origin == "" || origin == "null" {', 'if origin == "" {', 'TestConsoleDecisionNeedsCSRFAndSameOrigin', A),
    ('console-agent', A + '/console.go', '\tif s.Principal.Kind != identity.KindUser {\n', '\tif false {\n', 'TestConsoleAgentAndSelfApprovalAre403', A),
    ('console-self', A + '/console.go', '\tif isRequester(a, s.Principal) {\n\t\tc.fail(', '\tif false {\n\t\tc.fail(', 'TestConsoleAgentAndSelfApprovalAre403', A),
    ('console-scope', A + '/console.go', 'return perms[identity.PermApprove], nil', 'return perms[identity.PermApprove] || true, nil', 'TestConsoleListShowsOnlyApprovableScopes', A),
    ('console-exec-card', A + '/console.go', 'if e := a.Exec; e != nil {', 'if e := a.Exec; e != nil && false {', 'TestConsoleExecCardShowsTemplateModeAndParameterNames', A),
    ('console-csp', A + '/console.go', 'h.Set("Content-Security-Policy", consoleCSP)', '_ = consoleCSP', 'TestConsoleCardShowsRequestWithStrictHeadersAndNoScripts', A),
    ('console-httponly', A + '/console.go', 'Path: consolePath, HttpOnly: true, Secure: c.secure,\n\t\tSameSite: http.SameSiteStrictMode, MaxAge: int(', 'Path: consolePath, Secure: c.secure,\n\t\tSameSite: http.SameSiteStrictMode, MaxAge: int(', 'TestConsoleLoginCookieFlagsAndBadToken', A),
    ('console-reject-reason', A + '/console.go', '(decision == "reject" && reason == "")', 'false', 'TestConsoleDecisionPassesWhatWasShown', A),
    ('console-network-warning', A + '/console.go', 'v.NetWarning = networkWarning', 'v.NetWarning = ""', 'TestConsoleNetworkTemplateShowsDestinationsAndPinningWarning', A),
    ('console-no-session-check', A + '/console.go', '\tif !ok {\n\t\tlogin := "/console/login"', '\tif !ok && false {\n\t\tlogin := "/console/login"', 'TestConsoleNeedsSession', A),
    # An approval link goes through sign-in to its own card: the organization
    # from the server's lookup, the return path from a canonical approval id
    # only, the return cookie kept for the second step and spent at the end.
    ('console-link-org-dropped', A + '/console.go', 'login += "?org=" + org.String()', '_ = org', 'TestConsoleApprovalLinkOpensSignInOfItsOrg', A),
    ('console-link-org-from-request', A + '/console_return.go', 'org, err := c.orgs.ApprovalOrg(r.Context(), id)\n', 'org, err := c.orgs.ApprovalOrg(r.Context(), id)\n\tif q, qerr := uuid.Parse(r.URL.Query().Get("org")); qerr == nil {\n\t\torg = q\n\t}\n', 'TestConsoleApprovalLinkOpensSignInOfItsOrg', A),
    ('console-link-org-request-fallback', A + '/console_return.go', 'if err != nil || org == uuid.Nil {\n\t\treturn uuid.Nil, uuid.Nil, false', 'if err != nil || org == uuid.Nil {\n\t\tif q, qerr := uuid.Parse(r.URL.Query().Get("org")); qerr == nil {\n\t\t\treturn id, q, true\n\t\t}\n\t\treturn uuid.Nil, uuid.Nil, false', 'TestConsoleApprovalLinkOpensSignInOfItsOrg', A),
    ('console-link-any-route', A + '/console_return.go', 'if e.method+" "+e.pattern != consoleApprovalPage || c.orgs == nil {', 'if c.orgs == nil {', 'TestConsoleApprovalLinkUnknownIDAnswersAsBefore', A),
    ('console-link-nil-org', A + '/console_return.go', 'if err != nil || org == uuid.Nil {', 'if err != nil {', 'TestConsoleApprovalOrgThroughWrappedService', A),
    ('console-link-no-service', A + '/console_return.go', '|| c.orgs == nil {', '{', 'TestConsoleApprovalOrgThroughWrappedService', A),
    ('console-link-forwarded', A + '/approvals_rotate.go', 'if lookup, ok := m.dep.(approvalOrgs); ok {', 'if lookup, ok := m.dep.(approvalOrgs); ok && false {', 'TestConsoleApprovalOrgThroughWrappedService', A),
    ('console-return-canonical', A + '/console_return.go', 'if err != nil || id == uuid.Nil || id.String() != s {', 'if err != nil || id == uuid.Nil {', 'TestConsoleReturnCookieOnlyNamesAnApproval', A),
    ('console-return-uuid-check', A + '/console_return.go', 'id, ok := canonicalID(value)\n\tif !ok {', 'id, ok := canonicalID(value)\n\t_ = ok\n\tif false {', 'TestConsoleReturnCookieOnlyNamesAnApproval', A),
    ('console-return-guard-removed', A + '/console_return.go', 'return returnPath(ck.Value)', 'return ck.Value', 'TestConsoleReturnCookieOnlyNamesAnApproval', A),
    ('console-return-not-spent', A + '/console_return.go', '\tc.returnCookie(w, "", -1)\n\treturn returnPath(', '\treturn returnPath(', 'TestConsoleApprovalLinkReturnsAfterSignIn', A),
    ('console-return-spent-before-2fa', A + '/console.go', '\t\t\treturn consoleSecondStep\n', '\t\t\treturn consoleSecondStep + c.landing(w, r)[:0]\n', 'TestConsoleApprovalLinkReturnsAfterSignIn', A),
    ('console-return-after-2fa', A + '/console_2fa.go', 'c.setSession(w, handle)\n\thttp.Redirect(w, r, c.landing(w, r), http.StatusSeeOther)', 'c.setSession(w, handle)\n\thttp.Redirect(w, r, "/console/approvals", http.StatusSeeOther)', 'TestConsoleApprovalLinkReturnsAfterSignIn', A),
    ('console-return-gate-remembers', A + '/console_2fa.go', 'linked && org == s.Principal.OrgID {\n\t\t\tc.rememberReturn(w, id)', 'linked && org == s.Principal.OrgID {\n\t\t\t_ = id', 'TestConsoleApprovalLinkReturnsAfterSignIn', A),
    ('console-return-gate-own-org', A + '/console_2fa.go', 'linked && org == s.Principal.OrgID {', 'linked && (org == s.Principal.OrgID || true) {', 'TestConsoleApprovalLinkUnknownIDAnswersAsBefore', A),
    ('console-return-page-aal2', A + '/console_2fa.go', 'http.Redirect(w, r, c.landing(w, r), http.StatusSeeOther)\n\t\treturn\n\t}\n\tenrolled, _, err := c.factorState', 'http.Redirect(w, r, "/console/approvals", http.StatusSeeOther)\n\t\treturn\n\t}\n\tenrolled, _, err := c.factorState', 'TestConsoleReturnCookieAtFullAssurance', A),
    ('console-return-form-aal2', A + '/console_2fa.go', 'http.Redirect(w, r, c.landing(w, r), http.StatusSeeOther)\n\t\treturn\n\t}\n\tcode := strings.TrimSpace', 'http.Redirect(w, r, "/console/approvals", http.StatusSeeOther)\n\t\treturn\n\t}\n\tcode := strings.TrimSpace', 'TestConsoleReturnCookieAtFullAssurance', A),
    ('console-return-spent-unasked', A + '/console_return.go', 'ck, err := r.Cookie(consoleReturnCookie)\n\tif err != nil {', 'ck, err := r.Cookie(consoleReturnCookie)\n\tc.returnCookie(w, "", -1)\n\tif err != nil {', 'TestConsoleReturnCookieAtFullAssurance', A),
    ('console-return-cookie-lax', A + '/console_return.go', 'SameSite: http.SameSiteLaxMode, MaxAge: maxAge})', 'SameSite: http.SameSiteStrictMode, MaxAge: maxAge})', 'TestConsoleApprovalLinkOpensSignInOfItsOrg', A),
    ('console-return-logout', A + '/console.go', '\tc.returnCookie(w, "", -1)\n\thttp.Redirect(w, r, "/console/login", http.StatusSeeOther)', '\thttp.Redirect(w, r, "/console/login", http.StatusSeeOther)', 'TestConsoleLogoutSpendsTheReturnCookie', A),
    ('approval-org-unknown', D + '/approval.go', 'if errors.Is(err, pgx.ErrNoRows) {\n\t\treturn uuid.Nil, ErrNotFound', 'if false {\n\t\treturn uuid.Nil, ErrNotFound', 'TestApprovalOrgResolvesItsOrganization', D),
    ('approval-org-no-pool', D + '/approval.go', 'if r == nil || r.pool == nil {\n\t\treturn uuid.Nil, ErrUnavailable', 'if r == nil {\n\t\treturn uuid.Nil, ErrUnavailable', 'TestApprovalOrgResolvesItsOrganization', D),
    ('approval-org-unavailable', D + '/approval.go', '\tif err != nil {\n\t\treturn uuid.Nil, ErrUnavailable\n\t}\n\treturn org, nil', '\tif err != nil {\n\t\treturn uuid.Nil, ErrNotFound\n\t}\n\treturn org, nil', 'TestApprovalOrgResolvesItsOrganization', D),
    ('notify-once', A + '/deployments.go', 'out.ApprovalID == uuid.Nil || !out.Created', 'out.ApprovalID == uuid.Nil', 'TestDeployments_ReplayAndNotifierFailureDoNotChangeTheAnswer', A),
    ('notify-control-chars', N + '/telegram.go', 'unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) && r != \' \'', 'false && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) && r != \' \')', 'TestHostileNameCannotBreakTheMessage', N),
    ('notify-link-chars', N + '/telegram.go', "if r == '.' || r == '/' || r == ':' || r == '@' {", 'if false {', 'TestHostileNameCannotBreakTheMessage', N),
    ('notify-error-detail', N + '/telegram.go', 'resp, err := t.client.Do(req)\n\tif err != nil {\n\t\treturn ErrSend', 'resp, err := t.client.Do(req)\n\tif err != nil {\n\t\treturn err', 'TestFailureNeverReturnsTheTokenOrURL', N),
    ('notify-extra-field', N + '/telegram.go', 'TargetKind    string\n}', 'TargetKind    string\n\tReason        string\n}', 'TestNoticeFieldsAreAClosedList', N),
    ('session-expiry', I + '/session.go', '!sessionExpires.After(now) || ', 'false && !sessionExpires.After(now) || ', 'TestSessionExpires', I),
    ('session-token-revoked', I + '/session.go', '|| tokenRevoked != nil ||', '|| false && tokenRevoked != nil ||', 'TestSessionRefusesInvalidTokenAndEndsWithToken', I),
    ('session-token-expiry', I + '/session.go', '(tokenExpireAt != nil && !tokenExpireAt.After(now))', '(false && tokenExpireAt != nil && !tokenExpireAt.After(now))', 'TestSessionDiesWithItsExpiredToken', I),
    ('console-canary-view', A + '/console.go', 'RequestID: a.RequestID, Secret:', 'RequestID: a.RequestID + string(a.Requester.Via), Secret:', 'TestConsoleNeverRendersACanary', A),
    ('decide-rate-limit', D + '/approval.go', '\t\tif limited {\n', '\t\tif limited && false {\n', 'TestDecideApproveKeepsTheRateLimit', D),
    ('decide-provider', D + '/approval.go', 'true); perr != nil || secret.provider != runnerproto.ProviderBuiltin {', 'true); perr != nil || secret.provider != runnerproto.ProviderBuiltin && false {', 'TestDecideApproveRefusesProviderTheRunnerCannotUse', D),
    ('decide-audit-actor', D + '/approval.go', 'Actor:  audit.Actor{Type: audit.ActorUser, ID: in.ApproverID.String(), Via: audit.ViaConsole}', 'Actor:  audit.Actor{Type: audit.ActorUser, ID: in.OrgID.String(), Via: audit.ViaConsole}', 'TestDecideApproveCreatesExactlyTheShownJob', D),
    ('console-token-scope', A + '/console.go', 'if p.Scope != "" && p.Scope != scope.String()', 'if false && p.Scope != scope.String()', 'TestConsoleNarrowTokenDoesNotReachOtherScope', A),
    ('session-principal', I + '/session.go', 'p, err := r.livePrincipal(ctx, Kind(kind), org, principal, scope)', 'p, err := Principal{Kind: Kind(kind), ID: principal, OrgID: org, Scope: scope}, error(nil)', 'TestSessionDiesWithItsPrincipal', I),
    ('requested-journal-hash', D + '/repo.go', 'base.Policy.RuleID = "approval-binding:" + hex.EncodeToString(requestHash[:])', 'base.Policy.RuleID = hex.EncodeToString(requestHash[:])[:0]', 'TestApprovalShowsWhatWillRun', D),
]
env = os.environ.copy()
bad = 0
apply_only = os.environ.get('MUTATION_APPLY_ONLY') == '1'
# Baseline first: with the schema missing every mutant is "red" for the wrong
# reason, so mutants run only after the real code is green.
# One go test per package, each with its own budget. The focused console
# criterion runs only after its seven named subtests are present and green.
if not apply_only:
    failed = False
    ev = []
    baselines = [(pkg, []) for pkg in (D, A, N, I)]
    baselines.append((S, ['-run=^' + console_test + '$']))
    for package, selection in baselines:
        pkg = './' + package
        try:
            base = subprocess.run(['go', 'test', '-json', '-count=1', '-p', '1', '-timeout=300s', *selection, pkg],
                                  cwd=work / 'tree', env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=420)
            out, code = base.stdout, base.returncode
        except subprocess.TimeoutExpired as exc:
            out, code = exc.stdout or b'', None
            ev.append({'Action': 'timeout', 'Package': 'github.com/entire-vc/evc-keep/' + pkg[2:], 'Elapsed': 420})
        failed = failed or code != 0
        for line in out.splitlines():
            try:
                ev.append(json.loads(line))
            except ValueError:
                pass
    expected_console = {console_test + '/' + name for name in (
        'a_token_only_cannot_decide', 'b_required_factor_closed_enrollment',
        'c_aal1_cannot_replace_enrolled_factor', 'd_totp_step_cannot_be_replayed',
        'e_recovery_code_is_single_use', 'f_raise_replaces_handle',
        'g_enrollment_seed_stays_out_of_host_and_plain_db')}
    passed_console = {e.get('Test') for e in ev if e.get('Action') == 'pass'}
    if failed or any(e.get('Action') == 'skip' for e in ev) or not expected_console <= passed_console:
        print('FAIL baseline: red or skipped on the real code')
        sys.path.insert(0, str(root / 'scripts'))
        from approvals_baseline_diagnostics import report
        report(ev, root)
        print('FAIL: baseline is not green; mutant results would prove nothing, stopping before them')
        sys.exit(1)
    print('ok   baseline: green, nothing skipped')
    for e in ev:
        if e.get('Action') == 'pass' and str(e.get('Test', '')).startswith(console_test + '/'):
            print('ok   baseline: ' + e['Test'])
for name, rel, before, after, test, pkg in mutations:
    src = (root / rel).read_text()
    target = work / 'tree' / rel
    target.write_text(mutation_edit(name, src, before, after, src=rel))
    try:
        if apply_only:
            print('ok   ' + name + ': applies', flush=True)
            continue
        run = subprocess.run(['go', 'test', '-json', '-count=1', '-p', '1', '-timeout=180s', '-run=^' + test + '$', './' + pkg],
                             cwd=work / 'tree', env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
    finally:
        target.write_text(src)
    events = []
    for line in run.stdout.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
    designated = any(e.get('Test') == test and e.get('Action') == 'fail' for e in events)
    if name == 'console-decision-aal':
        witness = 'decision HTTP=303 status=approved; want HTTP=403 status=requested'
        designated = designated and any(e.get('Test') == test and witness in e.get('Output', '') for e in events)
    skipped = any(e.get('Action') == 'skip' for e in events)
    built = any(e.get('Action') == 'build-fail' or '[build failed]' in str(e.get('Output', '')) or '[setup failed]' in str(e.get('Output', '')) for e in events)
    if run.returncode == 0 or not designated or skipped or built:
        print('FAIL ' + name + ': ' + test + ' did not reject the mutant', flush=True)
        bad += 1
    else:
        print('ok   ' + name + ': ' + test + ' red', flush=True)
        if name == 'console-decision-aal':
            print('ok   witness: ' + witness, flush=True)
sys.exit(1 if bad else 0)
PY
