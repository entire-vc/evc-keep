#!/bin/sh
# Each complete guard removal must fail its named test on real PostgreSQL.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/mutation-helpers.sh"
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
temp_workspace

if ! mutation_apply_only && [ -z "${KEEP_DATABASE_URL:-}" ]; then
	echo 'FAIL bb-device: KEEP_DATABASE_URL is required; skipped tests are not evidence'
	exit 1
fi

if ! mutation_apply_only; then
	if (cd "$root" && go test -v -count=1 -p 1 -run '^TestBBDeviceFlow' ./internal/api ./internal/identity ./internal/store >"$work/base" 2>&1) && ! grep -q -- SKIP "$work/base" && grep -q -- '^--- PASS: TestBBDeviceFlowSelfRevoke ' "$work/base"; then
		echo 'ok   baseline: device flow green, none skipped'
	else
		echo 'FAIL baseline: device flow is not green without skips'
		"$root/scripts/test-result-names.sh" "$root" <"$work/base"
		exit 1
	fi
fi

fail=0
mutate() {
	mutation_take_occurrences
	name=$1 test=$2 file=$3 from=$4 to=$5
	mutation_snapshot "$work/tree"
	if ! mutation_edit "$root/$file" "$from" "$to" "${mutation_occurrence:-}" >"$work/tree/$file"; then
		echo "FAIL $name: mutation did not apply"
		exit 1
	fi
	shift 5
	while [ "$#" -gt 0 ]; do
		cp "$work/tree/$file" "$work/second"
		if ! mutation_edit "$work/second" "$1" "$2" "${mutation_occurrence2:-}" >"$work/tree/$file"; then
			echo "FAIL $name: second mutation did not apply"
			exit 1
		fi
		shift 2
	done
	mutation_applied "$name" && return
	if (cd "$work/tree" && go test -v -count=1 -run "^$test\$" ./internal/api ./internal/identity >"$work/out" 2>&1); then
		echo "FAIL $name: $test stayed green"
		fail=1
	elif ! grep -q -- "^--- FAIL: $test " "$work/out" || grep -q -- SKIP "$work/out"; then
		echo "FAIL $name: expected named test failure, not a build error or skip"
		"$root/scripts/test-result-names.sh" "$root" <"$work/out"
		fail=1
	else
		echo "ok   $name: $test went red"
	fi
}

mutate replay-decision TestBBDeviceFlowPendingDeniedAndSlowDown internal/identity/device.go '	if d.state != "pending" {
		return ErrDeviceDecided
	}' ''

mutate aal2 TestBBDeviceFlowDecisionBinding internal/identity/device.go 'func deviceHuman(s Session) bool { return s.Principal.Kind == KindUser && s.AAL == AAL2 }' 'func deviceHuman(_ Session) bool { return true }'

mutate hash-binding TestBBDeviceFlowDecisionBinding internal/identity/device.go '	got, err := hex.DecodeString(choice.ConfirmationHash)
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrDeviceDenied
	}' ''

mutate rate-limit TestBBDeviceFlowAddressRateLimit internal/api/device.go 'Handler: deviceLimit(newLimiter(CatalogLimit{PerMinute: 6, Burst: 3}), start)' 'Handler: start' 'Handler: deviceLimit(newLimiter(CatalogLimit{PerMinute: 60, Burst: 20}), poll)' 'Handler: poll' '	return []routeEntry{' '	_ = deviceLimit
	return []routeEntry{'

mutate cache TestBBDeviceFlowCacheAndClosedInput internal/api/device.go '		if r.URL.Path == "/v1/auth/device/start" || r.URL.Path == "/v1/auth/device/poll" {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}' ''

mutate leak-header TestBBDeviceFlowRejectedInputDoesNotLeak internal/api/device.go '	start := func(w http.ResponseWriter, r *http.Request) {' '	start := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Leak-Control", r.Header.Get("Authorization"))'

mutate immutable-snapshot TestBBDeviceFlowSnapshotCannotBeRewritten internal/store/migrations/00085_device_flow.sql 'CREATE TRIGGER device_frozen BEFORE UPDATE ON device_requests FOR EACH ROW EXECUTE FUNCTION keep_device_frozen();' ''

mutate self-revoke TestBBDeviceFlowSelfRevoke internal/identity/device_self.go '	if _, err = tx.Exec(ctx, `UPDATE tokens SET revoked_at=clock_timestamp() WHERE id=$1`, id); err != nil {
		return ErrDeviceUnavailable
	}' ''

mutate consumed-replay TestBBDeviceFlowApprovedReplayAndSelfRevoke internal/identity/device.go 'if d.expired || d.state == "consumed" {' 'if d.expired {'

mutate consume-once TestBBDeviceFlowConcurrentPoll internal/identity/device.go '	_, err = tx.Exec(ctx, `UPDATE device_requests SET state='"'"'consumed'"'"' WHERE id=$1`, d.id)
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}' ''

mutate poll-hash-binding TestBBDeviceFlowPollHashBinding internal/identity/device.go ' || subtle.ConstantTimeCompare(d.confirmed, d.digest(d.org, d.sponsor, d.scope)) != 1' ''

mutate sponsor-downgrade TestBBDeviceFlowSponsorDowngradeAndRevocation internal/identity/device.go ' || roleRank(role) < roleRank(d.role)' '' '	role, err := deviceRole(ctx, tx, d.org, d.sponsor, d.scope)' '	_, err = deviceRole(ctx, tx, d.org, d.sponsor, d.scope)'

mutate expired-poll TestBBDeviceFlowExpired internal/identity/device.go 'if d.expired || d.state == "consumed" {' 'if d.state == "consumed" {'

mutate slow-down TestBBDeviceFlowPendingDeniedAndSlowDown internal/identity/device.go '	if d.early {
		_, err = tx.Exec(ctx, `UPDATE device_requests SET poll_interval=poll_interval+5,next_poll_at=clock_timestamp()+make_interval(secs=>poll_interval+5) WHERE id=$1`, d.id)
		if err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
		if err = tx.Commit(ctx); err != nil {
			return DevicePoll{}, ErrDeviceUnavailable
		}
		return DevicePoll{Status: "slow_down"}, nil
	}' ''

mutate self-provenance TestBBDeviceFlowApprovedReplayAndSelfRevoke internal/identity/device_self.go '	record.Actor.Via = p.ActorVia()' '	record.Actor.Via = audit.ViaAPI'

mutate token-header-leak TestBBDeviceFlowApprovedReplayAndSelfRevoke internal/api/device.go '		wire, err := result.WireJSON()' '		wire, err := result.WireJSON()
		w.Header().Set("X-Leak-Control", string(wire))'

mutate issued-contract TestBBDeviceFlowIssuedBounds internal/identity/device.go 'func deviceIssued(issued IssueResult, scope string) bool {
	if issued.ExpiresAt == nil {
		return false
	}
	// The issuer sets expiration before Issue records CreatedAt.
	ttl := issued.ExpiresAt.Sub(issued.CreatedAt)
	return issued.Kind == KindAgent && issued.Scope == scope && !issued.Token.IsZero() && ttl <= 90*24*time.Hour && ttl >= 90*24*time.Hour-time.Second
}' 'func deviceIssued(_ IssueResult, _ string) bool { return true }'

mutate issue-audit TestBBDeviceFlowAuditFailureRollsBackIssue internal/identity/device.go '	rec, err := s.r.journal.AppendTx(ctx, tx, audit.Record{RequestID: reqid.FromContext(ctx), OrgID: d.org.String(), Scope: d.scope,
		Actor: audit.Actor{Type: audit.ActorUser, ID: d.sponsor.String(), Via: audit.ViaConsole}, Action: audit.ActionTokenIssue, Result: audit.Result{Status: audit.StatusOK}})
	if err != nil {
		return DevicePoll{}, ErrDeviceUnavailable
	}' '' '	s.r.journal.LogCommitted(ctx, rec)' '' '	"github.com/entire-vc/evc-keep/internal/reqid"' ''

exit "$fail"
