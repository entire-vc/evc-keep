package builtin

import (
	"encoding/json"
	"unicode/utf8"

	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
)

// Bound the JSON representation so it fits in one environment entry on Linux
// with room for its variable name and terminator.
const maxVersionPairBytes = 64 << 10

func sealVersionPair(j runnerproto.Job, recipient []byte, expected, replacement secret.Value, key fingerprint.Key) (runnerproto.ValueEnvelope, error) {
	if expected.IsZero() || replacement.IsZero() || expected.Len()+replacement.Len() > maxVersionPairBytes ||
		!matchesVersionPair(j, key, expected, replacement) {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	var encoded []byte
	secret.Expose(expected, func(a []byte) {
		secret.Expose(replacement, func(b []byte) {
			if utf8.Valid(a) && utf8.Valid(b) {
				encoded, _ = json.Marshal([2]string{string(a), string(b)})
			}
		})
	})
	defer clear(encoded)
	if len(encoded) == 0 || len(encoded) > maxVersionPairBytes {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	pair := secret.New(encoded)
	defer pair.Wipe()
	return sealRunnerMaterial(j, recipient, pair, key)
}

func checkVersionPair(j runnerproto.Job, key fingerprint.Key, encoded []byte) bool {
	if len(encoded) > maxVersionPairBytes || !utf8.Valid(encoded) {
		return false
	}
	var pair []string
	if json.Unmarshal(encoded, &pair) != nil || len(pair) != 2 || pair[0] == "" || pair[1] == "" {
		return false
	}
	expected := secret.New([]byte(pair[0]))
	defer expected.Wipe()
	replacement := secret.New([]byte(pair[1]))
	defer replacement.Wipe()
	return matchesVersionPair(j, key, expected, replacement)
}

func matchesVersionPair(j runnerproto.Job, key fingerprint.Key, expected, replacement secret.Value) bool {
	a, err := fingerprint.Compute(key, expected)
	if err != nil || a != j.ExpectedFingerprint {
		return false
	}
	b, err := fingerprint.Compute(key, replacement)
	return err == nil && b == j.Exec.ReplacementFingerprint
}
