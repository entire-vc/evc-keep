package builtin

import (
	"encoding/base32"
	"testing"
	"time"

	"github.com/pquerna/otp/hotp"
)

// Only tests play the authenticator. The independent implementation is a
// test dependency; Keep's production code exposes verification only, and
// imports HMAC solely inside pkg/fingerprint.
const totpTestPeriod = 30

func totpTestStep(at time.Time) int64 { return at.Unix() / totpTestPeriod }

func totpTestAt(key []byte, step int64) string {
	if step < 0 {
		panic("test authenticator: negative step")
	}
	code, err := hotp.GenerateCode(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key), uint64(step))
	if err != nil {
		panic("test authenticator: code generation failed")
	}
	return code
}

func totpTestNow(key []byte, at time.Time) string { return totpTestAt(key, totpTestStep(at)) }

func TestTOTPAuthenticatorMatchesRFC6238(t *testing.T) {
	key := []byte("12345678901234567890") // #nosec G101 -- RFC 6238 test vector
	for ts, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := totpTestNow(key, time.Unix(ts, 0)); got != want {
			t.Errorf("T=%d: authenticator disagrees with RFC 6238", ts)
		}
	}
}
