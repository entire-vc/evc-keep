#!/bin/sh
# Proves the browser scenario of console OIDC sign-in can fail: in a scratch
# copy of the tree, switch off one property of the sign-in flow (link vs form
# under CSP form-action 'self', 2FA enrollment, unmapped user, leak scans,
# approvals wiring, an approval link followed through sign-in) at a time and require TestConsoleLoginBrowser to go red at
# the named step of scripts/check-console-login-browser.mjs. A build error, a
# skip or a failure at another step is not evidence. Needs Chromium and a real
# PostgreSQL: KEEP_DATABASE_URL.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
. "$root/scripts/mutation-helpers.sh"
temp_workspace
mutation_apply_only || : "${KEEP_DATABASE_URL:?KEEP_DATABASE_URL must name disposable PostgreSQL}"

fail=0
test=TestConsoleLoginBrowser
tags=console_browser
pkg=./internal/api
run() { (cd "$1" && go test -tags "$tags" -count=1 -p 1 -timeout 240s -run "^$test\$" -v "$pkg" >"$2" 2>&1); }

# Keep our private GOCACHE well below the 1 GiB /tmp tmpfs on the browser
# runner; never touch a caller-owned GOCACHE.
trim_gocache() {
	[ -n "${gocache_owned_path:-}" ] || return 0
	[ -d "$gocache_owned_path" ] || return 0
	if [ "$(du -sk "$gocache_owned_path" | awk '{print $1}')" -gt 524288 ]; then
		go clean -cache
	fi
}

# Baseline: the scenario passes untouched and nothing is skipped.
if ! mutation_apply_only; then
	if ! run "$root" "$work/base" || grep -q -- '--- SKIP' "$work/base" || ! grep -q -- '--- PASS' "$work/base"; then
		echo "FAIL baseline: the console sign-in scenario is not green on the unmodified tree"
		"$root/scripts/test-result-names.sh" "$root" <"$work/base" ||
			echo "FAIL diagnostics: test-result-names.sh exited $?"
		exit 1
	fi
	echo "ok   baseline: $test passes, no skip"
fi

# mutate NAME FILE FROM TO STEP: replace one literal FROM with TO in FILE and
# require the scenario to fail at STEP (a name without spaces) or with the
# literal message STEP (a text with spaces).
mutate() {
	mutation_take_occurrences
	name=$1 file=$2 from=$3 to=$4 step=$5
	mutation_snapshot "$work/tree"
	if ! { mutation_edit "$work/tree/$file" "$from" "$to" "${mutation_occurrence:-}" >"$work/edited" &&
		mv "$work/edited" "$work/tree/$file"; }
	then
		echo "FAIL $name: mutation did not apply, the source changed, update this script"
		fail=1
		return
	fi
	mutation_applied "$name" && return
	trim_gocache
	if run "$work/tree" "$work/out"; then
		echo "FAIL $name: the scenario stayed green with the property switched off"
		fail=1
	elif mutation_infrastructure_failed "$work/out"; then
		exit 1
	elif ! grep -q -- '--- FAIL' "$work/out"; then
		echo "FAIL $name: mutant did not reach a failing test (build error?)"
		"$root/scripts/test-result-names.sh" "$work/tree" <"$work/out" ||
			echo "FAIL diagnostics: test-result-names.sh exited $?"
		fail=1
	elif case "$step" in *" "*) ! grep -qF -- "$step" "$work/out" ;; *) ! grep -q -- "FAIL step=$step:" "$work/out" ;; esac; then
		echo "FAIL $name: the scenario went red at another step (wanted $step)"
		"$root/scripts/test-result-names.sh" "$work/tree" <"$work/out" ||
			echo "FAIL diagnostics: test-result-names.sh exited $?"
		fail=1
	else
		echo "ok   $name: red at step $step"
	fi
}

# Console sign-in (TestConsoleLoginBrowser, scripts/check-console-login-browser.mjs):
# the identity provider is another origin, so a sign-in started by a form
# submission is stopped by form-action 'self' on the 303 to it. The scenario
# must go red on that CSP refusal, not on a selector or a timeout.
C=internal/api/console_pages.go
mutate console-org-form-restored $C '<p><a class="button" href="/console/login/oidc?org={{.Org}}">Sign in with your identity provider</a></p>' '<form method="get" action="/console/login/oidc"><input type="hidden" name="org" value="{{.Org}}"><button type="submit">Sign in with your identity provider</button></form>' 'FAIL step=org-page: console login browser: CSP form-action blocked'
mutate console-generic-form-to-oidc $C '{{else}}<form method="get" action="/console/login">' '{{else}}<form method="get" action="/console/login/oidc">' 'FAIL step=generic-page: console login browser: CSP form-action blocked'
mutate console-enroll-hidden internal/api/console_2fa.go 'CanEnroll: canEnroll && c.totp != nil, CanRegenerate:' 'CanEnroll: canEnroll && c.totp == nil, CanRegenerate:' twofa
mutate console-stranger-mapped internal/api/console_oidc_fixture_test.go '			sub = "stranger-" + p.sub' '			sub = p.sub' unmapped
# Leak red runs: login material (code, state in the callback URL) printed by
# the script, or written to the server log, must be caught by the scan; and a
# session cookie value printed must be caught too.
mutate console-url-printed    scripts/check-console-login-browser.mjs 'csp: 0, idpOrigin:' "csp: 0, href: (await cdp('Runtime.evaluate', {expression: 'location.href', returnByValue: true})).result.value, idpOrigin:" 'login material in the stdout'
mutate console-material-logged internal/api/console_login_browser_test.go '	visits := p.visits' '	visits := p.visits; f.logbuf.WriteString(p.material[0])' 'login material in the server log'
mutate console-cookie-printed scripts/check-console-login-browser.mjs 'for (const c of found) await appendFile(input.cookieDump, c.value' "for (const c of found) process.stderr.write(c.value + ' '), await appendFile(input.cookieDump, c.value" 'login material in the stderr'
# Without the approvals service the page the callback lands on answers 503;
# the run must report the 5xx at the step that reached that page.
mutate console-approvals-unwired internal/api/console_login_browser_test.go 'Deployments: deployments}))' '})); _ = deployments' 'FAIL step=org-consent: console login browser: 5xx responses: keep/console/approvals=503'
# An approval link opened with no session (scenario d): without the approval's
# organization in the redirect the generic page asks for one; with the return
# cookie read but not followed, the second step ends on the list, not the card.
mutate console-link-org-dropped internal/api/console.go 'login += "?org=" + org.String()' '_ = org' 'FAIL step=approval-link: console login browser: the approval link did not lead to the sign-in with the identity provider'
mutate console-return-not-followed internal/api/console_return.go 'return returnPath(ck.Value)' 'return returnPath(ck.Name)' 'FAIL step=approval-2fa: console login browser: not reached: the approval card after the second step'
# The callback's own bounce page: with the IdP on another site a 303
# from the callback continues the IdP's cross-site chain and the browser holds
# back the SameSite=Strict session, so the cross-site layout stops before the
# requests page. A page without its refresh leads nowhere either. The cookie
# trace prints names and attributes; a value in it must be caught by the scan.
mutate console-bounce-reverted internal/api/console_oidc.go '	c.bounce(w, c.afterFirstFactor(w, r, session))' '	http.Redirect(w, r, c.afterFirstFactor(w, r, session), http.StatusSeeOther)' 'FAIL step=org-consent: console login browser: not reached: the requests page after the callback'
mutate console-bounce-no-refresh internal/api/console_pages.go '<meta http-equiv="refresh" content="0;url={{.Next}}">' '' 'FAIL step=org-consent: console login browser: not reached: the requests page after the callback'
mutate console-trace-value-printed scripts/check-console-login-browser.mjs 'return `set ${name} (${attrs' 'return `set ${pair} (${attrs' 'login material in the stdout'
mutate console-trace-sent-value  scripts/check-console-login-browser.mjs '`${c.cookie.name} sent`' '`${c.cookie.name}=${c.cookie.value} sent`' 'login material in the stdout'
exit $fail
