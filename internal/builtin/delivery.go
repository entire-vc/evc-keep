package builtin

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"

	"github.com/cloudflare/circl/hpke"
	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
)

// ErrDeliveryMaterial deliberately excludes underlying errors and input text.
var ErrDeliveryMaterial = errors.New("builtin: runner material unavailable")

// SealRunnerMaterial produces ciphertext only. The transport must first claim
// the immutable authorized job atomically and supply its registered recipient.
// The caller owns and wipes value and key; this function retains neither.
// External providers receive only the fingerprint key, never a server value.
func SealRunnerMaterial(j runnerproto.Job, recipient []byte, value secret.Value, key fingerprint.Key) (runnerproto.ValueEnvelope, error) {
	if j.Validate() != nil || !j.NeedsValue() || j.Exec.HasVersionPair() {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	parsed, err := fingerprint.Parse(j.ExpectedFingerprint)
	if err != nil || parsed.KeyID != key.ID() {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	// Validate liveness even for an external provider, where no value is held.
	if _, err := fingerprint.Compute(key, secret.Value{}); err != nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	if j.Secret.Provider == runnerproto.ProviderBuiltin {
		actual, err := fingerprint.Compute(key, value)
		if err != nil || actual != j.ExpectedFingerprint {
			return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
		}
	}
	return sealRunnerMaterial(j, recipient, value, key)
}

func sealRunnerMaterial(j runnerproto.Job, recipient []byte, value secret.Value, key fingerprint.Key) (runnerproto.ValueEnvelope, error) {
	var err error
	env := runnerproto.ValueEnvelope{JobID: j.JobID}
	fingerprint.ExposeKey(key, func(raw []byte) {
		if len(raw) != fingerprint.KeySize {
			err = ErrDeliveryMaterial
			return
		}
		env.SealedFingerprintKey, err = sealRunnerBytes(recipient, runnerproto.FingerprintKeyInfo(j), raw)
	})
	if err != nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	if j.Secret.Provider == runnerproto.ProviderBuiltin {
		secret.Expose(value, func(raw []byte) { env.Sealed, err = sealRunnerBytes(recipient, runnerproto.Info(j), raw) })
	}
	if err != nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	return env, nil
}

// OpenRunnerMaterial is the runner's side of SealRunnerMaterial: it opens both
// envelopes with the runner's registered delivery key, each under its own
// info string, and returns the value and the fingerprint key. It does not
// compare a single value with the job's fingerprint; the caller must.
// For a version pair it returns the ordered JSON bundle after checking both
// fingerprints. The caller wipes both results. Errors never carry input.
func OpenRunnerMaterial(j runnerproto.Job, recipient *ecdh.PrivateKey, env runnerproto.ValueEnvelope) (secret.Value, fingerprint.Key, error) {
	parsed, err := fingerprint.Parse(j.ExpectedFingerprint)
	if recipient == nil || err != nil || j.Validate() != nil || !j.NeedsValue() || env.JobID != j.JobID {
		return secret.Value{}, fingerprint.Key{}, ErrDeliveryMaterial
	}
	rawKey, err := openRunnerBytes(recipient, runnerproto.FingerprintKeyInfo(j), env.SealedFingerprintKey)
	defer clear(rawKey)
	if err != nil {
		return secret.Value{}, fingerprint.Key{}, ErrDeliveryMaterial
	}
	key, err := fingerprint.NewKey(parsed.KeyID, rawKey)
	if err != nil {
		return secret.Value{}, fingerprint.Key{}, ErrDeliveryMaterial
	}
	rawValue, err := openRunnerBytes(recipient, runnerproto.Info(j), env.Sealed)
	defer clear(rawValue)
	if err != nil || (j.Exec.HasVersionPair() && !checkVersionPair(j, key, rawValue)) {
		key.Wipe()
		return secret.Value{}, fingerprint.Key{}, ErrDeliveryMaterial
	}
	return secret.New(rawValue), key, nil
}

// SealRunnerKey seals only the fingerprint key for verify or adopt, under
// that action's separate HPKE domain, and never a value. Sealed stays empty
// whatever the provider; the caller owns and wipes key.
func SealRunnerKey(j runnerproto.Job, recipient []byte, key fingerprint.Key) (runnerproto.ValueEnvelope, error) {
	info := readKeyInfo(j)
	if j.Validate() != nil || info == nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	parsed, err := fingerprint.Parse(j.ExpectedFingerprint)
	if err != nil || parsed.KeyID != key.ID() {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	if _, err := fingerprint.Compute(key, secret.Value{}); err != nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	env := runnerproto.ValueEnvelope{JobID: j.JobID}
	fingerprint.ExposeKey(key, func(raw []byte) {
		if len(raw) != fingerprint.KeySize {
			err = ErrDeliveryMaterial
			return
		}
		env.SealedFingerprintKey, err = sealRunnerBytes(recipient, info, raw)
	})
	if err != nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	return env, nil
}

// OpenRunnerKey is the runner's side of SealRunnerKey. An envelope that
// carries a value is refused whole: a read-only job never receives one. The
// caller wipes the key. Errors never carry input.
func OpenRunnerKey(j runnerproto.Job, recipient *ecdh.PrivateKey, env runnerproto.ValueEnvelope) (fingerprint.Key, error) {
	parsed, err := fingerprint.Parse(j.ExpectedFingerprint)
	info := readKeyInfo(j)
	if recipient == nil || err != nil || j.Validate() != nil || info == nil || env.JobID != j.JobID || len(env.Sealed) != 0 {
		return fingerprint.Key{}, ErrDeliveryMaterial
	}
	rawKey, err := openRunnerBytes(recipient, info, env.SealedFingerprintKey)
	defer clear(rawKey)
	if err != nil {
		return fingerprint.Key{}, ErrDeliveryMaterial
	}
	key, err := fingerprint.NewKey(parsed.KeyID, rawKey)
	if err != nil {
		return fingerprint.Key{}, ErrDeliveryMaterial
	}
	return key, nil
}

func readKeyInfo(j runnerproto.Job) []byte {
	switch j.Action {
	case runnerproto.ActionVerify:
		return runnerproto.VerifyKeyInfo(j)
	case runnerproto.ActionAdopt:
		return runnerproto.AdoptKeyInfo(j)
	default:
		return nil
	}
}

func openRunnerBytes(recipient *ecdh.PrivateKey, info, sealed []byte) ([]byte, error) {
	scheme := hpke.KEM(runnerproto.HPKEKEM).Scheme()
	if recipient.Curve() != ecdh.X25519() || len(sealed) <= scheme.CiphertextSize() {
		return nil, ErrDeliveryMaterial
	}
	raw := recipient.Bytes()
	defer clear(raw)
	priv, err := scheme.UnmarshalBinaryPrivateKey(raw)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	suite := hpke.NewSuite(hpke.KEM(runnerproto.HPKEKEM), hpke.KDF(runnerproto.HPKEKDF), hpke.AEAD(runnerproto.HPKEAEAD))
	receiver, err := suite.NewReceiver(priv, info)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	enc, cipher := sealed[:scheme.CiphertextSize()], sealed[scheme.CiphertextSize():]
	opener, err := receiver.Setup(enc)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	plain, err := opener.Open(cipher, nil)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	return plain, nil
}

func sealRunnerBytes(recipient, info, plain []byte) ([]byte, error) {
	pub, err := hpke.KEM(runnerproto.HPKEKEM).Scheme().UnmarshalBinaryPublicKey(recipient)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	suite := hpke.NewSuite(hpke.KEM(runnerproto.HPKEKEM), hpke.KDF(runnerproto.HPKEKDF), hpke.AEAD(runnerproto.HPKEAEAD))
	sender, err := suite.NewSender(pub, info)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	cipher, err := sealer.Seal(plain, nil)
	if err != nil {
		return nil, ErrDeliveryMaterial
	}
	return append(enc, cipher...), nil
}

// SealDiscoverKey seals the store's fingerprint key for a discover job under
// DiscoverKeyInfo. A discover job carries no expected fingerprint, so the key
// id travels inside the sealed payload (length byte, id, key bytes) and the
// runner learns it only by opening. Sealed stays empty: no value. The caller
// owns and wipes key.
func SealDiscoverKey(j runnerproto.Job, recipient []byte, key fingerprint.Key) (runnerproto.ValueEnvelope, error) {
	if j.Validate() != nil || j.Action != runnerproto.ActionDiscover {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	if _, err := fingerprint.Compute(key, secret.Value{}); err != nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	id := key.ID()
	env := runnerproto.ValueEnvelope{JobID: j.JobID}
	var err error
	fingerprint.ExposeKey(key, func(raw []byte) {
		if len(raw) != fingerprint.KeySize || id == "" || len(id) > 16 {
			err = ErrDeliveryMaterial
			return
		}
		plain := append([]byte{byte(len(id))}, id...) //nolint:gosec // G115: len(id) <= 16, checked above
		plain = append(plain, raw...)
		defer clear(plain)
		env.SealedFingerprintKey, err = sealRunnerBytes(recipient, runnerproto.DiscoverKeyInfo(j), plain)
	})
	if err != nil {
		return runnerproto.ValueEnvelope{}, ErrDeliveryMaterial
	}
	return env, nil
}

// OpenDiscoverKey is the runner's side of SealDiscoverKey. The caller wipes
// the key. Errors never carry input.
func OpenDiscoverKey(j runnerproto.Job, recipient *ecdh.PrivateKey, env runnerproto.ValueEnvelope) (fingerprint.Key, error) {
	if recipient == nil || j.Validate() != nil || j.Action != runnerproto.ActionDiscover || env.JobID != j.JobID || len(env.Sealed) != 0 {
		return fingerprint.Key{}, ErrDeliveryMaterial
	}
	plain, err := openRunnerBytes(recipient, runnerproto.DiscoverKeyInfo(j), env.SealedFingerprintKey)
	defer clear(plain)
	if err != nil || len(plain) < 1 {
		return fingerprint.Key{}, ErrDeliveryMaterial
	}
	n := int(plain[0])
	if n == 0 || len(plain) != 1+n+fingerprint.KeySize {
		return fingerprint.Key{}, ErrDeliveryMaterial
	}
	key, err := fingerprint.NewKey(string(plain[1:1+n]), plain[1+n:])
	if err != nil {
		return fingerprint.Key{}, ErrDeliveryMaterial
	}
	return key, nil
}
