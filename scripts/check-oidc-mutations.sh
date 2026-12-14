#!/bin/sh
# Proves the console's OIDC relying party (internal/identity/oidc) is guarded
# by its tests: in a scratch copy of the tree, switch off one check at a time
# and require the named test to go red. A check whose removal leaves that
# test green is not tested.
#
# The subject lookup (users.go) is tested on a real PostgreSQL only:
# KEEP_DATABASE_URL must point at an already-migrated database (`go run
# ./cmd/keep-server migrate up`), or its tests would skip, not fail.
#
# Not mutated, on purpose: getJSON's own https check (every URL it is given
# has passed requireHTTPS in discover first, so switching it off alone
# changes nothing), the algorithm test inside verify (signingKey only hands
# it a key of the header's algorithm) and the P-256 curve name (the 32-byte
# coordinate length and the on-curve parse refuse any other curve too).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/mutation-helpers.sh"
. "$root/scripts/lib/gocache.sh"
. "$root/scripts/temp-workspace.sh"
temp_workspace
dir=internal/identity/oidc

if [ -z "${KEEP_DATABASE_URL:-}" ] && ! mutation_apply_only; then
	echo "FAIL check-oidc-mutations: KEEP_DATABASE_URL is not set — the subject lookup's tests would skip, not fail"
	exit 1
fi

fail=0
# mutate NAME FILE TEST FROM TO: replace the only literal occurrence of FROM
# in internal/identity/oidc/FILE with TO; TEST (Test or Test/sub) must fail.
mutate() {
	mutation_take_occurrences
	name=$1 file=$dir/$2 test=$3 from=$4 to=$5
	mutation_snapshot "$work/tree"
	if ! mutation_edit "$root/$file" "$from" "$to" "${mutation_occurrence:-}" >"$work/tree/$file"; then
		echo "FAIL $name: mutation did not apply — the source changed, update this script"
		fail=1
		return
	fi
	mutation_applied "$name" && return
	if (cd "$work/tree" && go test -timeout 300s -count=1 -run "^${test%%/*}\$" "./$dir/" >"$work/out" 2>&1); then
		echo "FAIL $name: tests stayed green with the check switched off"
		fail=1
	elif mutation_infrastructure_failed "$work/out"; then
		fail=1
	elif ! grep -q -- "--- FAIL: $test " "$work/out"; then
		echo "FAIL $name: $test did not fail (build error or wrong test?)"
		fail=1
	else
		echo "ok   $name: $test went red"
	fi
}

# --- id_token claims (OpenID Connect Core 1.0, 3.1.3.7) ---
mutate nonce-unchecked idtoken.go TestCompleteRefusals/wrong_nonce \
	'if c.Nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {' \
	'if subtle.ConstantTimeCompare(nil, nil) != 1 {'
mutate empty-nonce-accepted idtoken.go TestCompleteRefusals/no_nonce \
	'if c.Nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {' \
	'if c.Nonce != "" && subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {'
mutate aud-unchecked idtoken.go TestCompleteRefusals/foreign_audience \
	'if !slices.Contains(c.Aud, p.ClientID) {' 'if !slices.Contains(c.Aud, p.ClientID) && false {'
mutate azp-unchecked idtoken.go TestCompleteRefusals/foreign_azp \
	'if (len(c.Aud) > 1 || c.Azp != "") && c.Azp != p.ClientID {' 'if false {'
mutate iss-unchecked idtoken.go TestCompleteRefusals/foreign_issuer 'if c.Iss != p.Issuer {' 'if false {'
mutate exp-unchecked idtoken.go TestCompleteRefusals/expired \
	'if !ok || !now.Before(exp.Add(clockSkew)) {' 'if !ok || exp.IsZero() {'
mutate iat-unchecked idtoken.go TestCompleteRefusals/issued_long_ago \
	'if !ok || iat.After(now.Add(clockSkew)) || iat.Before(now.Add(-maxTokenAge-clockSkew)) {' 'if !ok || iat.IsZero() {'
mutate nbf-unchecked idtoken.go TestCompleteRefusals/not_yet_valid \
	'if !ok || nbf.After(now.Add(clockSkew)) {' 'if !ok || nbf.After(now.Add(clockSkew)) && false {'
mutate sub-unchecked idtoken.go TestCompleteRefusals/empty_sub 'if !validSubject(c.Sub) {' 'if false {'
mutate sub-length-unbounded idtoken.go TestCompleteRefusals/long_sub \
	'if s == "" || len(s) > maxSubject || !utf8.ValidString(s) {' 'if s == "" || !utf8.ValidString(s) {'

# --- signature: verification, algorithms, key choice, parser limits ---
mutate signature-unchecked idtoken.go TestCompleteRefusals/key_not_in_jwks \
	'if !verify(key, digest[:], sig) {' 'if !verify(key, digest[:], sig) && false {'
mutate es256-signature-unchecked idtoken.go TestCompleteRefusals/es256_key_not_in_jwks \
	'return ecdsa.Verify(pub, digest, r, s)' 'return ecdsa.Verify(pub, digest, r, s) || true'
mutate es256-signature-length-unchecked idtoken.go TestCompleteRefusals/es256_signature_short \
	'if k.alg != algES256 || len(sig) != 64 {' 'if k.alg != algES256 {'
mutate alg-allowlist-open idtoken.go TestCompleteRefusals/hs256_with_public_key \
	'if h.Alg != algRS256 && h.Alg != algES256 {' 'if h.Alg == "" {'
mutate kid-ignored idtoken.go TestCompleteAccepts/rs256 \
	'if k.alg == h.Alg && (h.Kid == "" || k.kid == h.Kid) {' 'if k.alg == h.Alg {'
mutate ambiguous-key-takes-first idtoken.go TestCompleteRefusals/jwks_duplicate_kid \
	'if len(match) == 1 {' 'if len(match) >= 1 {'
mutate crit-ignored idtoken.go TestCompleteRefusals/crit_header 'if len(h.Crit) > 0 {' 'if false {'
mutate token-size-unbounded idtoken.go TestCompleteRefusals/oversize_token 'if len(raw) > maxTokenBytes {' 'if false {'

# --- JWKS: which published keys may verify, how often it is refetched ---
mutate jwks-refetch-unbounded jwks.go TestDiscovery/unknown_kid_refetch_bounded \
	'(!refresh || now.Before(e.fetched.Add(jwksRefreshGap)))' '!refresh'
mutate jwks-weak-rsa-accepted jwks.go TestCompleteRefusals/jwks_weak_rsa_key \
	'if pub.N.BitLen() < minRSABits || pub.E < 3 || pub.E%2 == 0 {' 'if pub.E < 3 || pub.E%2 == 0 {'
mutate jwks-even-exponent-accepted jwks.go TestParseJWKRefusesEvenRSAExponent \
	'pub.E < 3 || pub.E%2 == 0' 'pub.E < 3'
mutate jwks-use-ignored jwks.go TestCompleteRefusals/jwks_encryption_key 'if k.Use != "" && k.Use != "sig" {' 'if false {'
mutate jwks-rsa-alg-ignored jwks.go TestCompleteRefusals/jwks_ps256_key 'if k.Alg != "" && k.Alg != algRS256 {' 'if false {'
mutate jwks-ec-alg-ignored jwks.go TestCompleteRefusals/jwks_es384_key \
	'if (k.Alg != "" && k.Alg != algES256) || k.Crv != "P-256" {' 'if k.Crv != "P-256" {'

# --- the started login: state, one-time, ten minutes, bounded ---
mutate duplicate-parameter-accepted oidc.go TestStateIsOneTime/duplicate_code \
	'if len(query[key]) > 1 {' 'if len(query[key]) > 100 {'
mutate state-uncompared oidc.go TestStateIsOneTime/state_burned_by_failure \
	'if !ok || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(p.state)) != 1 {' \
	'if !ok || subtle.ConstantTimeCompare(nil, nil) != 1 {'
mutate unknown-binding-not-refused oidc.go TestStateIsOneTime/unknown_binding_empty_state \
	'if !ok || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(p.state)) != 1 {' \
	'if (!ok && false) || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(p.state)) != 1 {'
mutate state-reusable pending.go TestStateIsOneTime/replayed_state 's.remove(key, p)' '_ = key'
mutate pending-key-plaintext pending.go TestPendingStoreKeysByBindingHash \
	's.m[sha256.Sum256([]byte(binding))] = p' 'var k [32]byte; copy(k[:], binding); s.m[k] = p'
mutate pending-ttl-off pending.go TestStateIsOneTime/expired_after_ttl \
	'if !ok || !now.Before(p.expires) {' 'if !ok {'
mutate pending-per-org-cap-off pending.go TestPendingLimits \
	'return len(s.m) >= maxPending || s.perOrg[org] >= maxPendingPerOrg' 'return len(s.m) >= maxPending'
mutate pending-cap-not-per-org pending.go TestPendingLimits \
	'return len(s.m) >= maxPending || s.perOrg[org] >= maxPendingPerOrg' 'return len(s.m) >= maxPendingPerOrg'
mutate pending-never-swept pending.go TestPendingLimits \
	'if s.full(p.org) && now.Sub(s.lastSweep) >= sweepGap {' 'if false {'

# --- PKCE S256 and the public client ---
mutate pkce-verifier-dropped oidc.go TestPKCEAndPublicClient '"code_verifier": {p.verifier},' '"code_verifier": {""},'
mutate pkce-plain oidc.go TestPKCEAndPublicClient \
	'q.Set("code_challenge_method", "S256")' 'q.Set("code_challenge_method", "plain")'

# --- mix-up: the callback's organization and IdP ---
mutate mixup-org-unchecked oidc.go TestMixUp/attacker_idp_relays_to_victim_idp \
	'if query.Get("org") != p.org.String() {' 'if false {'
mutate mixup-iss-unchecked oidc.go TestMixUp/iss_of_another_idp \
	'if len(iss) != 1 || iss[0] != p.provider.Issuer {' 'if false {'
mutate mixup-iss-not-required oidc.go TestMixUp/iss_missing_when_advertised \
	'if iss := query["iss"]; len(iss) > 0 || md.IssParameter {' 'if iss := query["iss"]; len(iss) > 0 {'
mutate provider-change-unchecked oidc.go TestMixUp/provider_changed_during_login/client_id \
	'if current != p.provider {' 'if current != p.provider && false {'
mutate idp-error-ignored oidc.go TestMixUp/idp_refused 'if query.Has("error") {' 'if false {'

# --- configuration: callback URL and the organization's setting ---
mutate callback-http-allowed oidc.go TestConfigRefused/http_callback \
	'if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {' \
	'if u.Scheme != "https" && u.Scheme != "http" {'
mutate callback-query-allowed oidc.go TestConfigRefused/callback_with_query 'u.RawQuery != "" || ' ''
mutate client-id-unchecked oidc.go TestConfigRefused/newline_client_id \
	'if p.ClientID == "" || len(p.ClientID) > 255 || strings.ContainsAny(p.ClientID, "\x00\r\n") {' \
	'if p.ClientID == "" {'

# --- discovery: https, its own issuer, S256, an accepted algorithm ---
mutate http-allowed discovery.go TestDiscovery/http_issuer 'u.Scheme != "https" || ' ''
mutate http-authorization-endpoint discovery.go TestDiscovery/http_authorization_endpoint \
	'[]string{md.AuthorizationEndpoint, md.TokenEndpoint, md.JWKSURI}' '[]string{md.TokenEndpoint, md.JWKSURI}'
mutate http-token-endpoint discovery.go TestDiscovery/http_token_endpoint \
	'[]string{md.AuthorizationEndpoint, md.TokenEndpoint, md.JWKSURI}' '[]string{md.AuthorizationEndpoint, md.JWKSURI}'
mutate http-jwks-uri discovery.go TestDiscovery/http_jwks_uri \
	'[]string{md.AuthorizationEndpoint, md.TokenEndpoint, md.JWKSURI}' '[]string{md.AuthorizationEndpoint, md.TokenEndpoint}'
mutate discovery-issuer-unchecked discovery.go TestDiscovery/issuer_mismatch 'if md.Issuer != issuer {' 'if false {'
mutate s256-unchecked discovery.go TestDiscovery/no_s256 \
	'if len(md.CodeChallengeMethods) > 0 && !slices.Contains(md.CodeChallengeMethods, "S256") {' 'if false {'
mutate signing-algs-unchecked discovery.go TestDiscovery/only_hs256 \
	'if len(md.SigningAlgs) > 0 && !slices.ContainsFunc(md.SigningAlgs, func(a string) bool { return a == algRS256 || a == algES256 }) {' \
	'if false {'
mutate redirect-followed oidc.go TestDiscovery/redirect_not_followed \
	'c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }' 'c.CheckRedirect = nil'

# --- leaks: login material in an error or a printed value ---
mutate exchange-error-echoes oidc.go TestNoLoginMaterialLeaks/exchange_refused \
	'if err := s.doJSON(req, &resp); err != nil || resp.IDToken == "" {' \
	'if err := s.doJSON(req, &resp); err != nil || resp.IDToken == "" { return "", fmt.Errorf("%w: %s %s", ErrExchange, code, p.verifier) }; if false {'
mutate state-error-echoes-binding oidc.go TestNoLoginMaterialLeaks/wrong_state \
	'		return Identity{}, ErrState' \
	'		return Identity{}, fmt.Errorf("%w: %s", ErrState, strings.TrimPrefix(binding, bindingPrefix))'
mutate nonce-error-echoes-nonce idtoken.go TestNoLoginMaterialLeaks/wrong_nonce \
	'return "", ErrNonce' 'return "", &Error{"wrong_nonce " + nonce}'
mutate expired-error-echoes-token idtoken.go TestNoLoginMaterialLeaks/expired \
	'return "", ErrExpired' 'return "", &Error{"expired " + raw}'
mutate start-string-prints oidc.go TestNoLoginMaterialLeaks/accepted \
	'func (Start) String() string               { return redacted }' 'func (s Start) String() string { return s.Binding }'
mutate start-gostring-prints oidc.go TestNoLoginMaterialLeaks/accepted \
	'func (Start) GoString() string             { return redacted }' 'func (s Start) GoString() string { return s.Binding }'
mutate start-format-prints oidc.go TestNoLoginMaterialLeaks/accepted \
	'func (Start) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }' \
	'func (s Start) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.Binding)) }'
mutate start-json-prints oidc.go TestNoLoginMaterialLeaks/accepted \
	'func (Start) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }' \
	'func (s Start) MarshalJSON() ([]byte, error) { return []byte(`"` + s.Binding + `"`), nil }'
mutate start-logvalue-prints oidc.go TestNoLoginMaterialLeaks/accepted \
	'func (Start) LogValue() slog.Value         { return slog.StringValue(redacted) }' \
	'func (s Start) LogValue() slog.Value { return slog.StringValue(s.Binding) }'
mutate start-text-prints oidc.go TestNoLoginMaterialLeaks/accepted \
	'func (Start) MarshalText() ([]byte, error) { return []byte(redacted), nil }' \
	'func (s Start) MarshalText() ([]byte, error) { return []byte(s.Binding), nil }'

# --- the subject lookup: active users of the login's organization only ---
mutate bare-sub-accepted users.go TestLoginBindsIssuerAndScheme/bare_sub \
	'users.ByExternalRef(ctx, id.OrgID, ref)' 'users.ByExternalRef(ctx, id.OrgID, func() string { _ = ref; return id.Subject }())'
mutate removed-user-accepted users.go TestLoginMapsSubject/removed_user " AND status = 'active'" ''
mutate any-org-accepted users.go TestLoginMapsSubject/subject_of_another_org \
	'WHERE org_id = $1 AND external_ref = $2' 'WHERE $1::uuid IS NOT NULL AND external_ref = $2'

# And the unmutated tree must be green with nothing skipped, or every "red"
# above means nothing.
if mutation_apply_only; then
	:
elif (cd "$root" && go test -timeout 300s -count=1 -v "./$dir/" >"$work/out" 2>&1) && ! grep -q -- '--- SKIP' "$work/out"; then
	echo "ok   baseline: tests green on the real code, nothing skipped"
else
	echo "FAIL baseline: tests are red or skipped on the real code"
	mutation_result_names "$work/out" "./$dir/"
	fail=1
fi

exit $fail
