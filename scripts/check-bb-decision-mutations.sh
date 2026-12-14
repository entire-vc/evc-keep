#!/bin/sh
# Full guard removals must reach a failing test, never just a build failure.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/mutation-helpers.sh"
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
temp_workspace
fail=0
run='TestBBPlugin|TestBBDecisionMigration'

mutate() {
	name=$1 src=$2 from=$3 to=$4
	mutation_snapshot "$work/tree"
	if ! mutation_edit "$root/$src" "$from" "$to" >"$work/tree/$src"; then
		echo "FAIL $name: mutation did not apply"
		fail=1
		return
	fi
	mutation_applied "$name" && return
	if [ -z "${KEEP_DATABASE_URL:-}" ]; then
		echo "FAIL $name: KEEP_DATABASE_URL is required; SKIP is not RED"
		fail=1
		return
	fi
	case "$src" in
		plugins/*) dir="$work/tree/plugins/mesh"; pkgs='.' ;;
		*) dir="$work/tree"; pkgs='./internal/api ./cmd/keep-server/app ./internal/store' ;;
	esac
	if (cd "$dir" && go test -v -p 1 -timeout 300s -count=1 -run "$run" $pkgs >"$work/out" 2>&1); then
		echo "FAIL $name: tests stayed green"
		fail=1
	elif mutation_infrastructure_failed "$work/out"; then
		exit 1
	elif grep -q -- '--- SKIP' "$work/out"; then
		echo "FAIL $name: skipped test is not RED"
		fail=1
	elif ! grep -q -- '--- FAIL' "$work/out"; then
		echo "FAIL $name: no failing test (build error is not RED)"
		fail=1
	else
		echo "ok   $name: tests went red"
		sed -n 's/^--- FAIL: \([^ ]*\).*/    \1/p' "$work/out"
	fi
}

P=internal/deployment/approval.go
# Removing the entire profile check also removes its dependent parameters.
mutate requester-profile-noop "$P" 'func checkDecisionProfile(requesterVia audit.ActorVia, in DecideInput) error {
	if requesterVia != "bb-plugin" {
		return nil
	}
	if in.DecisionVia != audit.ViaConsole {
		return ErrDecisionChannel
	}
	if in.ApproverAAL != 2 {
		return ErrDecisionAAL
	}
	return nil
}' 'func checkDecisionProfile(audit.ActorVia, DecideInput) error { return nil }'
mutate decision-channel-noop "$P" '	if in.DecisionVia != audit.ViaConsole {
		return ErrDecisionChannel
	}
' ''
mutate decision-aal-noop "$P" '	if in.ApproverAAL != 2 {
		return ErrDecisionAAL
	}
' ''
mutate always-human-noop internal/deployment/repo.go 'decision == Allow && in.Actor.Via != "bb-plugin"' 'decision == Allow'
mutate unsupported-operation-channel-noop internal/deployment/repo.go 'func knownActor(a audit.Actor) bool {
	switch a.Type {
	case audit.ActorAgent, audit.ActorUser, audit.ActorService:
	default:
		return false
	}
	switch a.Via {
	case audit.ViaAPI, audit.ViaCLI, audit.ViaMCP, audit.ViaMeshPlugin, audit.ViaConsole:
		return true
	default:
		return false
	}
}' 'func knownActor(audit.Actor) bool { return true }'
mutate console-channel-untrusted internal/api/console.go 'DecisionVia: audit.ViaConsole, ApproverAAL: s.AAL,' 'DecisionVia: audit.ViaAPI, ApproverAAL: s.AAL,'
mutate console-aal-forged internal/api/console.go 'DecisionVia: audit.ViaConsole, ApproverAAL: s.AAL,' 'DecisionVia: audit.ViaConsole, ApproverAAL: 2,'
mutate notification-profile-dropped internal/deployment/meshgate.go 'ConsoleOnly: c.RequesterVia == "bb-plugin"' 'ConsoleOnly: false'
mutate notification-gate-registered internal/meshgate/opentx.go '	if perr == nil && r.ConsoleOnly {
		return cancel, nil
	}
' ''
mutate notification-channel-setting internal/meshgate/opentx.go '!on && !r.ConsoleOnly' '!on'
mutate notification-title-noop internal/meshgate/opentx.go '		title = "Keep: review a request"
' ''
mutate notification-console-url-noop internal/meshgate/opentx.go '		if s.consoleURL == "" {
			return nil, ErrUnavailable
		}
' ''
mutate manual-gate-profile-noop internal/meshgate/meshgate.go '	if a.ConsoleOnly {
		return uuid.Nil, ErrNotExecutable
	}
' ''
mutate notification-human-gate-noop plugins/mesh/gate.go 'if !s.NotificationOnly {' '{'
mutate downgrade-requester-registry-noop internal/store/migrations/00086_bb_decisions.sql 'CHECK (requester_via IN ('\'''\'','\''api'\'','\''cli'\'','\''mcp'\'','\''mesh-plugin'\'','\''console'\''))' 'CHECK (true)'
mutate session-contract-context-noop api/openapi.yaml '                context:
                  type: object
                  additionalProperties: false
                  required: [session_ref]
                  description: Client-asserted correlation metadata; never identity or authority. Not returned or logged.
                  properties:
                    session_ref: {type: string, minLength: 1, maxLength: 128, pattern: '\''^[^\x00]+$'\''}
' '                context: {}
'
mutate session-metadata-dropped internal/api/deployments.go 'SessionRef: body.Context.SessionRef' 'SessionRef: ""'
mutate session-metadata-frozen-noop internal/store/migrations/00086_bb_decisions.sql '    IF OLD.requester_session_ref IS DISTINCT FROM NEW.requester_session_ref THEN
        RAISE EXCEPTION '\''approval requester metadata is immutable'\'';
    END IF;
' ''
mutate session-metadata-bound-noop internal/store/migrations/00086_bb_decisions.sql 'CHECK (char_length(requester_session_ref) <= 128)' 'CHECK (true)'
mutate session-metadata-downgrade-noop internal/store/migrations/00086_bb_decisions.sql 'ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_session_ref_downgrade_check
    CHECK (requester_session_ref = '\'''\'');
' ''
mutate session-context-guard-noop internal/api/deploy_context.go 'package api

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// deployContext is client-asserted correlation metadata, never authority.
// Its zero value means the optional context object was absent.
type deployContext struct{ SessionRef string }

func (c *deployContext) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	var ref string
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 1 ||
		json.Unmarshal(fields["session_ref"], &ref) != nil ||
		utf8.RuneCountInString(ref) < 1 || utf8.RuneCountInString(ref) > 128 || strings.ContainsRune(ref, 0) {
		return errors.New("invalid deployment context")
	}
	c.SessionRef = ref
	return nil
}' 'package api

import "encoding/json"

type deployContext struct{ SessionRef string }

func (c *deployContext) UnmarshalJSON(raw []byte) error {
	var body struct { SessionRef string `json:"session_ref"` }
	_ = json.Unmarshal(raw, &body)
	c.SessionRef = body.SessionRef
	return nil
}'

if mutation_apply_only; then
	:
elif [ -z "${KEEP_DATABASE_URL:-}" ]; then
	echo 'FAIL baseline: KEEP_DATABASE_URL is required'
	fail=1
elif (cd "$root" && go test -v -p 1 -timeout 300s -count=1 -run "$run" ./internal/api ./cmd/keep-server/app ./internal/store >"$work/base.out" 2>&1) &&
	(cd "$root/plugins/mesh" && go test -v -count=1 -run 'TestBBPlugin|TestGatesCreateBindsHashAndArmsGate' . >>"$work/base.out" 2>&1) &&
	! grep -q -- '--- SKIP' "$work/base.out"; then
	echo 'ok   baseline: tests green, none skipped'
else
	echo 'FAIL baseline: tests red or skipped'
	fail=1
fi
exit "$fail"
