#!/bin/sh
# Each complete guard removal must fail its named test on real PostgreSQL.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/mutation-helpers.sh"
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
temp_workspace

if ! mutation_apply_only && [ -z "${KEEP_DATABASE_URL:-}" ]; then
	echo 'FAIL bb-device-connect: KEEP_DATABASE_URL is required; skipped tests are not evidence'
	exit 1
fi

if ! mutation_apply_only; then
	if (cd "$root" && go test -v -count=1 -p 1 -run '^(TestBBDeviceConnect|TestBBConsoleConnectSessionAndLifecycle)' ./internal/api >"$work/base" 2>&1) && ! grep -q -- SKIP "$work/base" && grep -q -- '^--- PASS: TestBBConsoleConnectSessionAndLifecycle ' "$work/base"; then
		echo 'ok   baseline: console connect green, none skipped'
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
	if (cd "$work/tree" && go test -v -count=1 -run "^$test\$" ./internal/api >"$work/out" 2>&1); then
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

mutate human TestBBDeviceConnectHuman internal/api/console_connect.go 'if s.Principal.Kind != identity.KindUser || s.Principal.ID == uuid.Nil || s.Principal.OrgID == uuid.Nil {' 'if false {'

mutate aal2 TestBBDeviceConnectAAL2 internal/api/console_connect.go 'if s.AAL != identity.AAL2 {' 'if false {'

mutate origin TestBBDeviceConnectOrigin internal/api/console_connect.go 'if !c.connectSameOrigin(r) || !csrfOK(r, s) {' 'if !csrfOK(r, s) {'

# Retain form parsing: otherwise the closed-field guard masks a removed CSRF
# check and the probe never reaches an otherwise valid decision.
mutate csrf TestBBDeviceConnectCSRF internal/api/console_connect.go 'if !c.connectSameOrigin(r) || !csrfOK(r, s) {' '_ = r.ParseForm()
	if !c.connectSameOrigin(r) {'

mutate closed-form TestBBDeviceConnectForm internal/api/console_connect.go ' || !connectDecisionFields(r.PostForm)' ''

mutate post-query TestBBDeviceConnectForm internal/api/console_connect.go ' || r.URL.RawQuery != ""' ''

mutate request-binding TestBBDeviceConnectSnapshot internal/api/console_connect.go ' || v.RequestID != requestID' ''

mutate org-binding TestBBDeviceConnectSnapshot internal/api/console_connect.go 'server.OrgID == choice.OrgID && ' ''

mutate scope-binding TestBBDeviceConnectSnapshot internal/api/console_connect.go 'server.Scope == choice.Scope && ' ''

mutate hash-binding TestBBDeviceConnectSnapshot internal/api/console_connect.go 'subtle.ConstantTimeCompare([]byte(server.ConfirmationHash), []byte(choice.ConfirmationHash)) == 1' 'subtle.ConstantTimeCompare(nil, nil) == 1'

mutate hash-shape TestBBDeviceConnectSnapshot internal/api/console_connect.go 'len(server.ConfirmationHash) == 64 && ' ''

mutate server-choice TestBBDeviceConnectSnapshot internal/api/console_connect.go 'if !matched {' 'if false {
		_ = matched'

mutate repeat TestBBDeviceConnectSnapshot internal/api/console_connect.go ' || v.State != "pending"' ''

mutate expiry TestBBDeviceConnectSnapshot internal/api/console_connect.go 'v.ExpiresAt.After(c.now()) && ' ''

mutate closed-profile TestBBDeviceConnectSnapshot internal/api/console_connect.go 'v.Client == "bb-plugin" && v.Profile == "bb-plugin" && ' ''

mutate nil-service TestBBDeviceConnectErrors internal/api/console_connect.go 'if c.service == nil {' 'if false {'

mutate session-lookup TestBBConsoleConnectSessionAndLifecycle internal/api/console_connect.go 'c.handle(w, r, consoleVisit{Session: s})' '_ = s
	c.handle(w, r, consoleVisit{})'

mutate page-fields TestBBDeviceConnectViewFieldsClosed internal/api/console_connect_pages.go 'type deviceConnectPageView struct {' 'type deviceConnectPageView struct {
 Token string'

mutate choice-fields TestBBDeviceConnectViewFieldsClosed internal/api/console_connect_pages.go 'type deviceConnectChoiceView struct {' 'type deviceConnectChoiceView struct {
 Token string'

mutate label-escaping TestBBDeviceConnectPageSnapshot internal/api/console_connect_pages.go 'template.Must(consoleTemplates.Clone()).Parse(' 'template.Must(consoleTemplates.Clone()).Funcs(template.FuncMap{"unsafeLabel": func(s string) template.HTML { return template.HTML(s) }}).Parse(' '{{.Label}}' '{{unsafeLabel .Label}}'

mutate terminal-actions TestBBDeviceConnectPageSnapshot internal/api/console_connect_pages.go '{{if eq .State "pending"}}' '{{if true}}'

mutate return-validation TestBBDeviceConnectReturn internal/api/console_connect_return.go 'func validConnectUserCode(code string) bool {' 'func validConnectUserCode(code string) bool {
 return true'

mutate return-destination TestBBDeviceConnectReturn internal/api/console_connect_return.go 'return "/console/connect?code=" + url.QueryEscape(string(raw)), true' 'return string(raw) + url.QueryEscape(""), true'

# Removing both layers proves the response guards, rather than a redundant call.
MUTATION_OCCURRENCE=1 mutate cache-framing TestBBDeviceConnectAllowed internal/api/console_connect.go 'consoleHeaders(w)' '' 'consoleHeaders(w)' ''
MUTATION_OCCURRENCE=1 mutate pragma TestBBDeviceConnectAllowed internal/api/console_connect.go 'w.Header().Set("Pragma", "no-cache")' '' 'w.Header().Set("Pragma", "no-cache")' ''
MUTATION_OCCURRENCE=1 mutate leak-header TestBBDeviceConnectNoLeak internal/api/console_connect.go 'consoleHeaders(w)' 'consoleHeaders(w)
	w.Header().Set("X-Leak-Control", r.Header.Get("Authorization"))'

exit "$fail"
