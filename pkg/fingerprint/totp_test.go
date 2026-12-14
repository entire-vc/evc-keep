package fingerprint

import (
	"crypto/rand"
	"encoding/base32"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/pkg/secret"
	authenticatorHOTP "github.com/pquerna/otp/hotp"
)

// rfc6238Seed is the SHA-1 seed of RFC 6238 appendix B: a published test
// vector, not a credential.
const rfc6238Seed = "12345678901234567890" // #nosec G101 -- RFC 6238 test vector

// countHOTP replaces hotp with a counting wrapper for the length of the test.
func countHOTP(t *testing.T) *int {
	t.Helper()
	n := 0
	orig := hotp
	hotp = func(v secret.Value, c uint64) [TOTPDigits]byte { n++; return orig(v, c) }
	t.Cleanup(func() { hotp = orig })
	return &n
}

func codeAt(v secret.Value, step int64) string {
	if step < 0 {
		panic("codeAt: negative time step")
	}
	c := hotpDigits(v, uint64(step))
	return string(c[:])
}

// RFC 6238 appendix B, SHA-1 rows. The RFC prints eight digits; six-digit
// codes are the same truncated value modulo 10^6, i.e. its last six digits.
func TestVerifyTOTPMatchesRFC6238(t *testing.T) {
	v := secret.New([]byte(rfc6238Seed))
	for _, c := range []struct {
		t    int64
		code string
	}{
		{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"},
		{1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
	} {
		six := c.code[2:]
		if got := codeAt(v, c.t/TOTPPeriod); got != six {
			t.Errorf("T=%d: code %s, want %s", c.t, got, six)
		}
		step, ok := VerifyTOTP(v, six, time.Unix(c.t, 0))
		if !ok || step != c.t/TOTPPeriod {
			t.Errorf("T=%d: VerifyTOTP(%s) = (%d, %v), want (%d, true)", c.t, six, step, ok, c.t/TOTPPeriod)
		}
	}
}

// One step of drift either way is accepted and reported as the step that
// matched; two steps are not.
func TestVerifyTOTPWindowIsOneStep(t *testing.T) {
	v := secret.New([]byte(rfc6238Seed))
	now := time.Unix(1_700_000_015, 0)
	cur := now.Unix() / TOTPPeriod
	for d := int64(-1); d <= 1; d++ {
		step, ok := VerifyTOTP(v, codeAt(v, cur+d), now)
		if !ok || step != cur+d {
			t.Errorf("drift %+d: (%d, %v), want (%d, true)", d, step, ok, cur+d)
		}
	}
	for _, d := range []int64{-3, -2, 2, 3} {
		c := codeAt(v, cur+d)
		if c == codeAt(v, cur-1) || c == codeAt(v, cur) || c == codeAt(v, cur+1) {
			continue // a coincidental collision with an in-window code
		}
		if _, ok := VerifyTOTP(v, c, now); ok {
			t.Errorf("drift %+d accepted", d)
		}
	}
}

func TestVerifyTOTPRefusesOtherSeedAndWrongCode(t *testing.T) {
	v := secret.New([]byte(rfc6238Seed))
	other := secret.New([]byte("abcdefghijabcdefghij"))
	now := time.Unix(1_700_000_015, 0)
	good := codeAt(v, now.Unix()/TOTPPeriod)
	if _, ok := VerifyTOTP(v, good, now); !ok {
		t.Fatal("positive control: the current code is refused")
	}
	if _, ok := VerifyTOTP(other, good, now); ok && codeAt(other, now.Unix()/TOTPPeriod) != good {
		t.Fatal("a code of another seed was accepted")
	}
	wrong := []byte(good)
	wrong[5] = '0' + (wrong[5]-'0'+1)%10
	if _, ok := VerifyTOTP(v, string(wrong), now); ok {
		t.Fatal("a code with one wrong digit was accepted")
	}
	if _, ok := VerifyTOTP(v, good, time.Unix(-60, 0)); ok {
		t.Fatal("a time before the epoch was accepted")
	}
}

// A seed shorter than 128 bits accepts no code, not even its own: an empty
// Value has codes anyone can compute.
func TestVerifyTOTPRefusesShortSeed(t *testing.T) {
	now := time.Unix(1_700_000_015, 0)
	cur := now.Unix() / TOTPPeriod
	for _, n := range []int{0, 1, 10, totpMinSeed - 1} {
		v := secret.New([]byte(rfc6238Seed[:n]))
		if _, ok := VerifyTOTP(v, codeAt(v, cur), now); ok {
			t.Errorf("a %d-byte seed accepted its own code", n)
		}
	}
	v := secret.New([]byte(rfc6238Seed[:totpMinSeed]))
	if _, ok := VerifyTOTP(v, codeAt(v, cur), now); !ok {
		t.Fatal("positive control: a 16-byte seed refused its own code")
	}
}

// A code that is not six ASCII digits costs no HMAC; a well-formed one costs
// the whole window whether it matches the first step, the last or none, so
// the work done does not say which step matched.
func TestVerifyTOTPWorkDoesNotDependOnTheCode(t *testing.T) {
	v := secret.New([]byte(rfc6238Seed))
	now := time.Unix(1_700_000_015, 0)
	cur := now.Unix() / TOTPPeriod
	n := countHOTP(t)
	for _, bad := range []string{"", "12345", "1234567", "12345a", " 12345", "12345 ", "+12345", "１２３４５６", "٠١٢٣٤٥", "12\x0034"} {
		*n = 0
		if _, ok := VerifyTOTP(v, bad, now); ok || *n != 0 {
			t.Errorf("malformed code %q: accepted=%v, %d HMACs computed", bad, ok, *n)
		}
	}
	window := 2*TOTPSkew + 1
	for name, code := range map[string]string{
		"first step": codeAt(v, cur-1), "current step": codeAt(v, cur), "last step": codeAt(v, cur+1), "no step": "000000",
	} {
		*n = 0
		VerifyTOTP(v, code, now)
		if *n != window {
			t.Errorf("%s: %d HMACs computed, want the whole window of %d", name, *n, window)
		}
	}
	if window != 3 {
		t.Fatalf("window is %d steps, want 3 (one step of drift each way)", window)
	}
}

// The candidate is compared with the computed code only through
// subtle.ConstantTimeCompare: no == or != on either, no bytes or strings
// helper. A timing difference cannot be measured reliably in a unit test, so
// the source of VerifyTOTP is held to that shape instead.
func TestVerifyTOTPComparesInConstantTime(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "totp.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "VerifyTOTP" {
			fn = fd
		}
	}
	if fn == nil {
		t.Fatal("VerifyTOTP not found in totp.go")
	}
	// eq is the result of the comparison: branching on it would also say
	// which step matched.
	tainted := map[string]bool{"got": true, "want": true, "code": true, "eq": true}
	compares := map[token.Token]bool{token.EQL: true, token.NEQ: true, token.LSS: true, token.GTR: true, token.LEQ: true, token.GEQ: true}
	mentions := func(n ast.Node) (hit bool) {
		ast.Inspect(n, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && tainted[id.Name] {
				hit = true
			}
			return !hit
		})
		return hit
	}
	ctCalls := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if compares[x.Op] && (mentions(x.X) || mentions(x.Y)) {
				t.Errorf("VerifyTOTP branches on the code or the comparison with %s", x.Op)
			}
		case *ast.SwitchStmt:
			if x.Tag != nil && mentions(x.Tag) {
				t.Error("VerifyTOTP switches on the code")
			}
		case *ast.SelectorExpr:
			if pkg, ok := x.X.(*ast.Ident); ok {
				switch {
				case pkg.Name == "bytes" || pkg.Name == "strings" || pkg.Name == "reflect":
					t.Errorf("VerifyTOTP calls %s.%s", pkg.Name, x.Sel.Name)
				case pkg.Name == "subtle" && x.Sel.Name == "ConstantTimeCompare":
					ctCalls++
				}
			}
		}
		return true
	})
	if ctCalls != 1 {
		t.Errorf("VerifyTOTP calls subtle.ConstantTimeCompare %d times, want once per window step in one loop", ctCalls)
	}
}

// VerifyTOTP accepts what an independent authenticator implementation
// produces for random seeds, at the current step and at each edge of the window.
func TestVerifyTOTPAgreesWithAnIndependentGenerator(t *testing.T) {
	for i := range 50 {
		raw := make([]byte, 20)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		v := secret.New(raw)
		now := time.Unix(1_700_000_000+int64(i)*7919, 0)
		cur := now.Unix() / TOTPPeriod
		for _, d := range []int64{-1, 0, 1} {
			counter := cur + d
			if counter < 0 {
				t.Fatal("independent authenticator counter is negative")
				return
			}
			code, err := authenticatorHOTP.GenerateCode(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), uint64(counter))
			if err != nil {
				t.Fatal("independent authenticator failed")
			}
			step, ok := VerifyTOTP(v, code, now)
			if !ok || step < cur-1 || step > cur+1 {
				t.Fatalf("seed %d drift %+d: (%d, %v)", i, d, step, ok)
			}
		}
	}
}
