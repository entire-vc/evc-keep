#!/bin/sh
# Proves the fingerprint tests can fail (threat model 4.1, guards (a)-(c) and
# the key's leak tests): in a scratch copy of the tree, switch off one
# property of pkg/fingerprint at a time and require `go test
# ./pkg/fingerprint/` to go red. A property whose removal
# leaves the tests green is not tested. Exits 0 only if every mutation is
# caught and the real code is green.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/mutation-helpers.sh"

# Private per-run build cache: on a shared host running several
# clones' go test/build concurrently, a shared $GOCACHE can serve one
# process a build-cache entry another process is evicting mid-write,
# producing a spurious build failure unrelated to any code change
# (seen as "could not import internal/chacha8rand ... no such file").
# Scoping the cache to each run removes the sharing, not just the
# symptom. Respects an already-exported GOCACHE.
. "$root/scripts/lib/gocache.sh"
test -f "$root/go.mod" || { echo "refuse: \$root does not look like the repo root ($root)" >&2; exit 2; }
. "$root/scripts/temp-workspace.sh"
temp_workspace
pkg=pkg/fingerprint

fail=0
# mutate NAME FILE FROM TO: replace the only or explicitly named literal occurrence of FROM with TO.
mutate() {
	mutation_take_occurrences
	name=$1 src=$pkg/$2 from=$3 to=$4
	mutation_snapshot "$work/tree"
	if ! mutation_edit "$root/$src" "$from" "$to" "${mutation_occurrence:-}" >"$work/tree/$src"; then
		echo "FAIL $name: mutation did not apply — the source changed, update this script"
		fail=1
		return
	fi
	mutation_applied "$name" && return
	if (cd "$work/tree" && go test -timeout 120s -count=1 ./$pkg/ >"$work/out" 2>&1); then
		echo "FAIL $name: tests stayed green with the property switched off"
		fail=1
	elif mutation_infrastructure_failed "$work/out"; then
		exit 1
	elif ! grep -q -- '--- FAIL' "$work/out"; then
		# Red because the mutant does not build is not a failing test.
		echo "FAIL $name: mutant did not reach a failing test (build error?)"
		fail=1
	else
		echo "ok   $name: tests went red ($(grep -c -- '--- FAIL' "$work/out") failing)"
	fi
}

# guard (a): the tag depends on the store's key
mutate fixed-key          fingerprint.go 'm := hmac.New(sha256.New, k.b)' 'm := hmac.New(sha256.New, []byte(domain))'
# guard (b): no bare digest
mutate bare-sha256        fingerprint.go 'm := hmac.New(sha256.New, k.b)' 'm := hmac.New(sha256.New, k.b); m = sha256.New()'
mutate zero-key-accepted  fingerprint.go 'if len(k.b) != KeySize || allZero(k.b) {' 'if false {'
# format: domain, separator, truncation, encoding, strict parse
mutate no-domain          fingerprint.go 'm.Write([]byte(domain))' '_ = domain'
mutate no-separator       fingerprint.go 'm.Write([]byte{0})' 'm.Write(nil)'
mutate long-tag           fingerprint.go 'm.Sum(nil)[:TagBytes]' 'm.Sum(nil)[:TagBytes+1]'
mutate upper-tag          fingerprint.go 'lower(b32.EncodeToString(' '(b32.EncodeToString('
mutate unanchored-format  fingerprint.go '{16})$`)' '{16})`)'
mutate loose-key-id       fingerprint.go 'keyIDRe = regexp.MustCompile(`^[a-z0-9]{1,16}$`)' 'keyIDRe = regexp.MustCompile(`^[a-z0-9:-]{0,32}$`)'
# the key never leaves in a printable form, Parse never echoes
mutate key-printed        fingerprint.go 'return "fingerprint.Key(" + k.id + ")"' 'return "fingerprint.Key(" + k.id + fmt.Sprintf("%x", k.b) + ")"'
mutate parse-echoes       fingerprint.go 'return Parsed{}, ErrMalformed' 'return Parsed{}, fmt.Errorf("%w: %s", ErrMalformed, s)'
mutate newkey-aliases     fingerprint.go 'return Key{id: id, b: c}, nil' '_ = c; return Key{id: id, b: b}, nil'
# the shared-secret MAC is keyed and covers its message
mutate mac-unkeyed        mac.go 'm := hmac.New(sha256.New, key)' 'm := hmac.New(sha256.New, []byte("k")); _ = key'
mutate mac-ignores-msg    mac.go 'm.Write(msg)' 'm.Write(nil)'
# TOTP (RFC 6238): window of one step, constant-time comparison over the
# whole window, no work for a malformed code, RFC 4226 truncation
mutate totp-window-2           totp.go 'TOTPSkew   = 1' 'TOTPSkew   = 2'
mutate totp-variable-time      totp.go 'eq := subtle.ConstantTimeCompare(got[:], want)' 'eq := 0; if string(got[:]) == code { eq = 1 }; _ = want'
mutate totp-early-exit         totp.go 'found |= eq' 'found |= eq; if eq == 1 { break }'
mutate totp-no-shape-check     totp.go 'if !totpCodeShape(code) || v.Len() < totpMinSeed {' 'if v.Len() < totpMinSeed {'
mutate totp-wrong-truncation   totp.go 'off := sum[len(sum)-1] & 0x0f' 'off := sum[0] & 0x0f'
mutate totp-sign-bit-kept      totp.go '& 0x7fffffff' '& 0xffffffff'
mutate totp-short-seed-accepted totp.go 'if !totpCodeShape(code) || v.Len() < totpMinSeed {' 'if !totpCodeShape(code) {'
mutate totp-step-branch        totp.go 'step = int64(subtle.ConstantTimeSelect(eq, int(s), int(step)))' 'if eq == 1 { step = s }'

if mutation_apply_only; then
	:
elif (cd "$root" && go test -timeout 120s -count=1 ./$pkg/ >/dev/null 2>&1); then
	echo "ok   baseline: tests green on the real code"
else
	echo "FAIL baseline: tests are red on the real code"
	fail=1
fi

exit $fail
