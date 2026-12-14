#!/bin/sh
# Proves the keep-server operator command tests can fail: in a scratch copy of the
# tree, switch off one property of cmd/keep-server/app/bootstrap.go (or of
# tenancy.CreateOrganizationUniqueName, identity.WriteTokenFile or
# catalog.EnsureDefaultBuiltinStore, which it uses, of bind-default-store, or
# of set-deploy-policy and deployment.SetPolicy behind it, or of org-admin and
# identity.SetOrgAdmin behind it)
# at a time and require the designated test to go red. Needs a PostgreSQL
# (KEEP_DATABASE_URL): without one the tests would skip, which is not red.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/mutation-helpers.sh"
. "$root/scripts/lib/gocache.sh"
test -f "$root/go.mod" || { echo "refuse: \$root does not look like the repo root ($root)" >&2; exit 2; }
. "$root/scripts/temp-workspace.sh"
temp_workspace
pkg=cmd/keep-server/app
src=$pkg/bootstrap.go

if ! mutation_apply_only && [ -z "${KEEP_DATABASE_URL:-}" ]; then
	echo "FAIL check-bootstrap-org-mutations: KEEP_DATABASE_URL is not set — the tests would skip, not fail"
	exit 1
fi

fail=0

# mutate NAME FROM TO WITNESS [FROM2 TO2]: replace the only or explicitly named literal occurrence
# of FROM (and of FROM2) in $src with TO (TO2); WITNESS in $pkg must fail.
mutate() {
	mutation_take_occurrences
	name=$1 from=$2 to=$3 witness=$4
	mutation_snapshot "$work/tree"
	# No pipe: its status would be the last edit's only, hiding a first
	# FROM that no longer matches.
	if ! mutation_edit "$root/$src" "$from" "$to" "${mutation_occurrence:-}" >"$work/edit1" ||
		! if [ -n "${5:-}" ]; then mutation_edit "$work/edit1" "$5" "$6" "${mutation_occurrence2:-}"; else cat "$work/edit1"; fi >"$work/tree/$src"; then
		echo "FAIL $name: mutation did not apply — the source changed, update this script"
		fail=1
		return
	fi
	mutation_applied "$name" && return
	if (cd "$work/tree" && go test -timeout 180s -count=1 -run "^${witness}\$" ./$pkg/ >"$work/out" 2>&1); then
		echo "FAIL $name: tests stayed green with the property switched off"
		fail=1
	elif mutation_infrastructure_failed "$work/out"; then
		exit 1
	elif ! grep -Fq -- "--- FAIL: $witness (" "$work/out"; then
		echo "FAIL $name: designated witness $witness did not fail (build error?)"
		fail=1
	else
		echo "ok   $name: $witness went red"
	fi
}

leak=TestBootstrapOrg_TokenOnlyInFile
full=TestBootstrapOrg_CreatesOrgCAAdminAndJournal

# the token in stdout / the journal record gone / wrong action / failed status
# (a token pushed into the log is blanked by obs's own scrubber, so that
# surface has no mutant here: it is guarded by internal/obs's mutations)
mutate token-in-stdout ', org.ID, dest)' ', org.ID, dest+identity.Reveal(issued.Token))' $leak
mutate audit-wrong-action 'Action: audit.ActionOrgBootstrap,' 'Action: audit.ActionTokenIssue,' $full
mutate audit-failed-status 'Result: audit.Result{Status: audit.StatusOK},' 'Result: audit.Result{Status: audit.StatusFailed},' $full
mutate audit-dropped 'journal.Append(ctx, audit.Record{' 'bootstrapNoop(ctx, journal, audit.Record{' $full 'func bootstrapFail(' 'func bootstrapNoop(_ context.Context, _ *audit.Journal, r audit.Record) (audit.Record, error) { return r, nil }

func bootstrapFail('

mutate existing-file-precheck 'if _, err := os.Lstat(dest); err == nil {' 'if false {' TestBootstrapOrg_ExistingTokenFileKeptAndNoOrg
mutate relative-path 'if !filepath.IsAbs(*tokenFile) {' 'if false {' TestBootstrapOrg_RelativeTokenFileRefused
mutate no-admin-role 'string(identity.RoleAdmin)' 'string(identity.RoleViewer)' $full
mutate admin-email-ignored 'tn.CreateUser(ctx, org.ID, *email)' 'tn.CreateUser(ctx, org.ID, "x@y.test")' $full
mutate audit-scope-empty 'Scope:  scope.String(),' 'Scope:  "",' $full
mutate ttl-missing-accepted 'ttl <= 0 || ' '' TestBootstrapOrg_TTLRequiredAndBounded
mutate ttl-over-limit-accepted 'ttl > bootstrapMaxTTL' 'ttl > 100*bootstrapMaxTTL' TestBootstrapOrg_TTLRequiredAndBounded
mutate ttl-malformed-accepted 'if err != nil || ttl <= 0' 'if ttl < 0' TestBootstrapOrg_TTLRequiredAndBounded
mutate ttl-not-applied 'ExpiresAt: &expiresAt,' '' $full 'expiresAt := time.Now().UTC().Add(ttl)' '_ = time.Now().UTC().Add(ttl)'
mutate undelivered-not-revoked 'if ids.Revoke(context.WithoutCancel(ctx), identity.Principal{OrgID: org.ID}, issued.TokenID) != nil {' 'if false {' TestBootstrapOrg_UndeliveredTokenRevoked

# tenancy.CreateOrganizationUniqueName: the name check and its table lock
src=internal/tenancy/repo.go
mutate repeat-name 'if taken {' 'if false {' TestBootstrapOrg_RepeatedNameRefused
mutate no-table-lock '`LOCK TABLE organizations IN SHARE ROW EXCLUSIVE MODE`' '`SELECT 1`' TestBootstrapOrg_ConcurrentSameNameRefused

# identity.WriteTokenFile: mode, no temp left behind (through the command) and
# never overwriting (its own test: the command's pre-check hides that one)
src=internal/identity/tokenfile.go
mutate file-mode 'tmp.Chmod(0o600)' 'tmp.Chmod(0o644)' TestBootstrapOrg_FileMode0600
mutate temp-left-behind 'defer func() { _ = os.Remove(tmp.Name()) }()' '_ = os.Remove' $leak
pkg=internal/identity
mutate overwrite 'os.Link(tmp.Name(), dest)' 'os.Rename(tmp.Name(), dest)' TestWriteTokenFile
pkg=cmd/keep-server/app

# issue-admin-token: the token only in the 0600 file, the journal record before
# the token with its id, the admin check (existing user of that org, admin role,
# active), the bounds shared with bootstrap-org
src=cmd/keep-server/app/issueadmintoken.go
issueleak=TestIssueAdminToken_TokenOnlyInFile
issuefull=TestIssueAdminToken_IssuesForTheAdminAndJournals
issuerefuse=TestIssueAdminToken_Refusals
mutate issue-token-in-stdout 'expiresAt.Format(time.RFC3339), dest)' 'expiresAt.Format(time.RFC3339), dest+identity.Reveal(issued.Token))' $issueleak
mutate issue-audit-dropped 'if err := issueAppend(ctx, pool, logger, audit.Record{' 'if err := issueNoop(ctx, pool, logger, audit.Record{' $issuefull 'func issueAdminTokenFail(' 'func issueNoop(_ context.Context, _ *pgxpool.Pool, _ *slog.Logger, _ audit.Record) error { return nil }

func issueAdminTokenFail('
mutate issue-audit-error-ignored 'if err := issueAppend(ctx, pool, logger, audit.Record{' 'if err := issueAppendIgnored(ctx, pool, logger, audit.Record{' TestIssueAdminToken_JournalFailureIssuesNothing 'func issueAdminTokenFail(' 'func issueAppendIgnored(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, r audit.Record) error { _ = issueAppend(ctx, pool, logger, r); return nil }

func issueAdminTokenFail('
mutate issue-token-scope-empty 'Scope: scope.String(), ExpiresAt' 'Scope: "", ExpiresAt' $issuefull
MUTATION_OCCURRENCE=1 mutate issue-actor-type 'Actor:  audit.Actor{Type: audit.ActorSystem, ID: "keep-server-issue-admin-token", Via: audit.ViaCLI},' 'Actor:  audit.Actor{Type: audit.ActorUser, ID: "keep-server-issue-admin-token", Via: audit.ViaCLI},' $issuefull
mutate issue-dir-probe 'probe, err := os.CreateTemp(filepath.Dir(dest), ".keep-issue-*")' 'probe, err := os.CreateTemp(os.TempDir(), ".keep-issue-*")' TestIssueAdminToken_UnwritableDirectoryRefused
mutate issue-audit-wrong-action 'Action: audit.ActionTokenIssue,' 'Action: audit.ActionTokenRevoke,' $issuefull
mutate issue-token-id-not-journaled 'TokenID: tokenID,' '' $issuefull
mutate issue-ttl-not-applied 'ExpiresAt: &expiresAt,' '' $issuefull
mutate issue-unknown-user-unclassified 'errors.Is(err, tenancy.ErrNotFound)' 'errors.Is(err, io.EOF)' $issuerefuse
mutate issue-role-unchecked 'role != identity.RoleAdmin' 'role == ""' $issuerefuse
mutate issue-removed-user-accepted 'user.Status != "active" ||' 'user.Status == "" ||' $issuerefuse
mutate issue-existing-file-precheck 'if _, err := os.Lstat(dest); err == nil {' 'if false {' TestIssueAdminToken_ExistingFileKeptAndNothingIssued
mutate issue-relative-path 'if !filepath.IsAbs(*tokenFile) {' 'if false {' TestIssueAdminToken_RelativeTokenFileRefused
mutate issue-ttl-missing-accepted 'ttl <= 0 || ' '' TestIssueAdminToken_TTLRequiredAndBounded
mutate issue-ttl-over-limit-accepted 'ttl > bootstrapMaxTTL' 'ttl > 100*bootstrapMaxTTL' TestIssueAdminToken_TTLRequiredAndBounded
mutate issue-ttl-malformed-accepted 'if err != nil || ttl <= 0' 'if ttl < 0' TestIssueAdminToken_TTLRequiredAndBounded
mutate issue-undelivered-not-revoked 'if ids.Revoke(context.WithoutCancel(ctx), identity.Principal{OrgID: orgID}, issued.TokenID) != nil {' 'if false {' TestIssueAdminToken_UndeliveredTokenRevoked
mutate issue-revoke-audit-error-ignored 'if err := issueAppend(context.WithoutCancel(ctx), pool, logger, audit.Record{' 'if err := issueAppendIgnored(context.WithoutCancel(ctx), pool, logger, audit.Record{' TestIssueAdminToken_UndeliveredRevocationJournalFailureReported 'func issueAdminTokenFail(' 'func issueAppendIgnored(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, r audit.Record) error { _ = issueAppend(ctx, pool, logger, r); return nil }

func issueAdminTokenFail('
# provision-agent / agent-grants: closed grants, org-admin sponsorship and
# file-only token delivery. No-op mutants remove the complete validation call.
src=cmd/keep-server/app/provisionagent.go
mutate provision-approve-accepted 'case "rotate", "create_ref", "adopt_carrier":' 'case "rotate", "create_ref", "adopt_carrier", "approve":' TestProvisionAgent_Refusals
mutate provision-sponsor-role-unchecked 'status != "active" || role != "admin"' 'status != "active" || role == ""' TestProvisionAgent_Refusals
mutate provision-sponsor-check-noop 'if status != "active" || role != "admin" {' 'if false {' TestProvisionAgent_Refusals
MUTATION_OCCURRENCE=1 mutate provision-grant-check-noop 'if !validAgentGrant(permission) {' 'if false {' TestProvisionAgent_Refusals
MUTATION_OCCURRENCE=2 mutate grants-check-noop 'if !validAgentGrant(permission) {' 'if false {' TestAgentGrants_AddRemoveAndRefusals
mutate provision-token-in-stdout 'dest, strings.Join(grants, ","))' 'dest+identity.Reveal(issued.Token), strings.Join(grants, ","))' TestProvisionAgent_ReceiptCanary
mutate grants-revoke-noop '`DELETE FROM agent_grants WHERE org_id=$1 AND agent_id=$2 AND permission=$3`' '`SELECT $1::uuid,$2::uuid,$3::text`' TestProvisionAgent_SponsorApprovesProdAdoption

# the default store: bootstrap-org binds one, bind-default-store does the same
# for an existing org, catalog.EnsureDefaultBuiltinStore does it atomically,
# once, under the org row's lock
src=cmd/keep-server/app/bootstrap.go
mutate no-default-store 'if _, _, err := catalog.New(d.pool).EnsureDefaultBuiltinStore(ctx, org.ID); err != nil {' 'if _ = catalog.New; false {' TestBootstrapOrg_FirstSecretCreatable
src=cmd/keep-server/app/binddefault.go
mutate bind-audit-dropped 'journal.Append(ctx, audit.Record{' 'bindNoop(ctx, journal, audit.Record{' TestBindDefaultStore_ExistingOrgThenRepeat 'func bindDefaultStoreFail(' 'func bindNoop(_ context.Context, _ *audit.Journal, r audit.Record) (audit.Record, error) { return r, nil }

func bindDefaultStoreFail('
mutate bind-reports-created 'binding := "exists"' 'binding := "created"' TestBindDefaultStore_ExistingOrgThenRepeat
src=internal/catalog/store.go
pkg=internal/catalog
mutate binding-dropped '`INSERT INTO store_bindings (id, org_id, scope_level, scope_id, store_id) VALUES ($1, $2, $3, $4, $5)`,' '`SELECT $1::uuid, $2::uuid, $3::text, $4::uuid, $5::uuid`,' TestEnsureDefaultBuiltinStore_BindsOnceAndIsIdempotent
mutate store-outside-tx 'insertStoreTx(ctx, tx, id, org,' 'insertStoreTx(ctx, c.pool, id, org,' TestEnsureDefaultBuiltinStore_StoreAndBindingAtomic
mutate no-org-lock 'FROM organizations WHERE id = $1 FOR NO KEY UPDATE`' 'FROM organizations WHERE id = $1`' TestEnsureDefaultBuiltinStore_ConcurrentCallsSerialized
mutate existing-binding-ignored 'return bound, false, nil' '_ = bound' TestEnsureDefaultBuiltinStore_KeepsExistingBinding
MUTATION_OCCURRENCE=1 mutate created-not-reported 'return storeID, true, nil' 'return storeID, false, nil' TestEnsureDefaultBuiltinStore_BindsOnceAndIsIdempotent
mutate disabled-store-bound 'requireUsableStore(ctx, tx, org, []tenancy.Scope{scope}, storeID); err != nil' 'error(nil); err != nil' TestEnsureDefaultBuiltinStore_BindsExistingDefault
mutate unknown-org-unclassified 'apperr.New(apperr.ClassNotFound, "organization not found")' 'fmt.Errorf("catalog: organization")' TestEnsureDefaultBuiltinStore_UnknownOrg
pkg=cmd/keep-server/app

# set-deploy-policy: the rules are stored and turn approval into a job, rules
# naming another organization's objects are refused, the revision check, the
# dry run, the journal record, the org lock, the strict decoder and the
# bounded journal reason
src=internal/deployment/policyset.go
policy=TestSetDeployPolicy_RuleTurnsApprovalIntoJob
refusals=TestSetDeployPolicy_Refusals
mutate policy-rules-not-stored 'VALUES($1,$2,$3,1)' "VALUES(\$1,'{\"rules\":[]}'::jsonb||(\$2::jsonb-'rules'),\$3,1)" $policy 'SET rules=EXCLUDED.rules,' 'SET '
mutate policy-foreign-secret 'return policyErr("%s.secret_id is not a secret of this organization", field)' '_ = field' $policy
mutate policy-foreign-runner 'return policyErr("%s.runner_id is not a runner of this organization", field)' '_ = field' $refusals
mutate policy-nil-secret 'if rule.SecretID == uuid.Nil {' 'if false && rule.SecretID == uuid.Nil {' $refusals
mutate policy-expect-ignored 'if c.ExpectRevision >= 0 && c.ExpectRevision != res.PrevRevision {' 'if false {' TestSetDeployPolicy_ExpectRevisionAndDryRun
mutate policy-dry-run-writes 'if c.DryRun {' 'if false {' TestSetDeployPolicy_ExpectRevisionAndDryRun
mutate policy-audit-dropped 'rec, err := r.journal.AppendTx(ctx, tx, audit.Record{' 'rec, err := policyNoop(ctx, tx, audit.Record{' $policy '// checkPolicyRefs requires every' 'func policyNoop(_ context.Context, _ pgx.Tx, r audit.Record) (audit.Record, error) { return r, nil }

// checkPolicyRefs requires every'
mutate policy-audit-wrong-action 'Action: audit.ActionDeployPolicySet,' 'Action: audit.ActionStoreBindDefault,' $policy
mutate policy-unknown-field 'dec.DisallowUnknownFields()' '_ = dec' $refusals
pkg=internal/deployment
mutate policy-no-org-lock '`SELECT id FROM organizations WHERE id=$1 FOR UPDATE`, c.OrgID' '`SELECT id FROM organizations WHERE id=$1`, c.OrgID' TestSetPolicyConcurrentFirstWriteOneWinner
mutate policy-null-accepted "len(trimmed) == 0 || trimmed[0] != '{' {" "len(trimmed) == 0 {" TestDecodePolicyIsStrict
mutate policy-trailing-data 'if err := dec.Decode(&rest); !errors.Is(err, io.EOF) {' 'if err := dec.Decode(&rest); false && !errors.Is(err, io.EOF) {' TestDecodePolicyIsStrict
mutate policy-reason-unbounded 'if utf8.RuneCountInString(out+item+more) > limit {' 'if false && utf8.RuneCountInString(out+item+more) > limit {' TestPolicyChangeReasonBoundedWithCount
pkg=cmd/keep-server/app
src=cmd/keep-server/app/setdeploypolicy.go
# This mutant prints the raw error of the deliberately unreachable database,
# whose text is the infrastructure classifier's connection signature. For it
# alone a connection failure counts as the mutant, once a database witness has
# shown the real database answers.
mutation_db_witness -run '^TestSetDeployPolicy_RuleTurnsApprovalIntoJob$' ./cmd/keep-server/app/
mutation_connect_faults_are_mutants=1
mutate policy-startup-raw 'return setDeployPolicyFail(stderr, apperr.ClassNotReady, "cannot open the database")' 'return setDeployPolicyFail(stderr, apperr.ClassNotReady, err.Error())' TestSetDeployPolicy_StartupFailuresFormatted
mutation_connect_faults_are_mutants=0
mutate policy-limit-unchecked 'if maxSet && (*maxPerHour < 1 || *maxPerHour > 1000) {' 'if false && maxSet {' $refusals

# org-admin: the admin role at org scope for a user of that org only, journaled
# in the same transaction; "off" refused for the last admin and, under the
# console 2FA requirement, when no remaining approver has a confirmed TOTP.
# Each guard has a weakened mutant and a no-op mutant (the call removed).
pkg=cmd/keep-server/app
src=internal/identity/orgadmin.go
mutate orgadmin-journal-dropped 'rec, err := r.journal.AppendTx(ctx, tx, audit.Record{' 'rec, err := orgAdminNoJournal(ctx, tx, audit.Record{' TestOrgAdmin_Grant '// RoleOrNone names' 'func orgAdminNoJournal(_ context.Context, _ pgx.Tx, r audit.Record) (audit.Record, error) { return r, nil }

// RoleOrNone names'
mutate orgadmin-journal-wrong-action 'Action: audit.ActionOrgMembershipChanged,' 'Action: audit.ActionConsoleRequire2FAChanged,' TestOrgAdmin_Grant
mutate orgadmin-last-admin-weakened 'if admins == 0 {' 'if admins < 0 {' TestOrgAdmin_LastAdminRefused
mutate orgadmin-last-admin-noop 'if err := r.orgAdminRemains(ctx, tx, org, scope); err != nil {' 'if false {' TestOrgAdmin_LastAdminRefused
mutate orgadmin-kind-unchecked-agent 'if err := r.principalExists(ctx, KindUser, org, user); err != nil {' 'if err := error(nil); err != nil {' TestOrgAdmin_AgentAndServiceRefused
mutate orgadmin-kind-unchecked-other-org 'if err := r.principalExists(ctx, KindUser, org, user); err != nil {' 'if err := error(nil); err != nil {' TestOrgAdmin_OtherOrgUserRefused
mutate orgadmin-totp-mirror-weakened 'if ok {' 'if ok || true {' TestOrgAdmin_Require2FAWithoutEnrolledApproverRefused
mutate orgadmin-totp-mirror-noop 'if err := enrolledApproverRemains(ctx, tx, org, enrolled); err != nil {' 'if false {' TestOrgAdmin_Require2FAWithoutEnrolledApproverRefused
mutate orgadmin-repeat-grant-journaled 'case on && change.Previous == RoleAdmin, !on && change.Previous != RoleAdmin:' 'case !on && change.Previous != RoleAdmin:' TestOrgAdmin_RepeatGrantIsNoop
mutate orgadmin-off-deletes-any-role 'case on && change.Previous == RoleAdmin, !on && change.Previous != RoleAdmin:' 'case on && change.Previous == RoleAdmin, !on && change.Previous == "":' TestOrgAdmin_Revoke
mutate orgadmin-member-not-replaced '`UPDATE memberships SET role='"'"'admin'"'"' WHERE' '`UPDATE memberships SET role=role WHERE' TestOrgAdmin_MemberBecomesAdmin

if mutation_apply_only; then
	:
elif (cd "$root" && go test -timeout 180s -count=1 -run 'TestBootstrapOrg|TestOrgAdmin|TestIssueAdminToken|TestProvisionAgent|TestAgentGrants|TestAgentCommands|TestBindDefaultStore|TestWriteTokenFile|TestEnsureDefaultBuiltinStore|TestSetDeployPolicy|TestSetPolicy|TestDecodePolicy|TestPolicyChangeReason' ./cmd/keep-server/app/ ./internal/identity/ ./internal/catalog/ ./internal/deployment/ >/dev/null 2>&1); then
	echo "ok   baseline: tests green on the real code"
else
	echo "FAIL baseline: tests are red on the real code"
	fail=1
fi
exit $fail
