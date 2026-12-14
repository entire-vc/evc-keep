package fingerprint

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP is HMAC-SHA1 by definition; HMAC does not rely on SHA-1 collision resistance
	"crypto/subtle"
	"encoding/binary"
	"time"

	"github.com/entire-vc/evc-keep/pkg/secret"
)

// TOTP parameters (RFC 6238 with the defaults every authenticator app uses):
// HMAC-SHA1, six decimal digits, a 30-second step, and one step of clock
// drift accepted on either side.
const (
	TOTPDigits = 6
	TOTPPeriod = 30
	TOTPSkew   = 1
)

// totpMinSeed is the shortest seed VerifyTOTP checks against: RFC 4226 R6
// asks for at least 128 bits. A shorter one, an empty Value above all, has
// codes anyone can compute, so no code is accepted for it.
const totpMinSeed = 16

// hotp computes the RFC 4226 code of counter under v. It is a variable only so
// the package's own tests can count how many codes a verification computes:
// every well-formed code costs the whole window, a malformed one costs none.
var hotp = hotpDigits

// VerifyTOTP reports whether code is the TOTP of the seed v at now, within
// TOTPSkew steps, and if so which time step it matched; the caller stores
// that step to refuse a replay. A code that is not exactly six ASCII digits
// is refused before anything is computed, and so is every code for a seed
// shorter than 128 bits. Every step of the window is
// computed and compared in constant time whatever matches, so neither the
// answer time nor an early exit tells which step, or which digit, was right.
//
// As with VerifyMAC there is deliberately no exported function that returns a
// code: the seed's output for a chosen time is computed and compared here,
// inside the zone, and only the step and a bool leave.
func VerifyTOTP(v secret.Value, code string, now time.Time) (step int64, ok bool) {
	if !totpCodeShape(code) || v.Len() < totpMinSeed {
		return 0, false
	}
	t := now.Unix()
	if t < 0 {
		return 0, false
	}
	cur := t / TOTPPeriod
	want := []byte(code)
	found := 0
	for d := int64(-TOTPSkew); d <= TOTPSkew; d++ {
		s := cur + d
		if s < 0 {
			continue
		}
		got := hotp(v, uint64(s))
		eq := subtle.ConstantTimeCompare(got[:], want)
		step = int64(subtle.ConstantTimeSelect(eq, int(s), int(step)))
		found |= eq
		clear(got[:])
	}
	if found != 1 {
		return 0, false
	}
	return step, true
}

// totpCodeShape reports whether code is exactly TOTPDigits ASCII digits. It
// inspects only the format of the caller's input, never the expected code.
func totpCodeShape(code string) bool {
	if len(code) != TOTPDigits {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// hotpDigits is RFC 4226 HOTP with dynamic truncation to TOTPDigits digits.
func hotpDigits(v secret.Value, counter uint64) [TOTPDigits]byte {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	var out [TOTPDigits]byte
	secret.Expose(v, func(key []byte) {
		m := hmac.New(sha1.New, key)
		m.Write(msg[:])
		sum := m.Sum(nil)
		off := sum[len(sum)-1] & 0x0f
		n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
		clear(sum)
		n %= 1_000_000
		for i := TOTPDigits - 1; i >= 0; i-- {
			out[i] = byte('0' + n%10)
			n /= 10
		}
	})
	return out
}
