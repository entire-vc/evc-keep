package builtin

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func TestTOTPSeedDetector(t *testing.T) {
	seed := []byte(canary.New().Value(1))[:totpSeedBytes]
	// Reserved URL characters make percent encoding a distinct control.
	copy(seed[len(seed)-5:], []byte("/?+&="))
	det := newSeedDetector(seed)
	reversed := append([]byte(nil), seed...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	forms := map[string]string{
		"raw": string(seed), "hex": hex.EncodeToString(seed),
		"percent": url.QueryEscape(string(seed)), "reversed": string(reversed),
		"byte slice": fmt.Sprintf("%v", seed), "Go byte slice": fmt.Sprintf("%#v", seed),
	}
	for i, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
		for shift := 0; shift < 3; shift++ {
			forms[fmt.Sprintf("base64/%d/%d", i, shift)] = enc.EncodeToString(append(make([]byte, shift), seed...))
		}
	}
	for i, enc := range []*base32.Encoding{base32.StdEncoding, base32.HexEncoding} {
		for shift := 0; shift < 5; shift++ {
			s := enc.WithPadding(base32.NoPadding).EncodeToString(append(make([]byte, shift), seed...))
			forms[fmt.Sprintf("base32/%d/%d", i, shift)] = strings.ToLower(s)
		}
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			if !det.In("prefix " + form + " suffix") {
				t.Fatal("detector missed the planted seed")
			}
		})
	}
	if det.In("ordinary metadata without key material") {
		t.Fatal("detector matched the negative control")
	}
}

// Even a wrapper that redacts its own formatting must not hide a leaking
// child from the traversal, including the second child of errors.Join.
type opaqueTOTPError struct{ children []error }

func (e opaqueTOTPError) Error() string              { return "opaque error group" }
func (e opaqueTOTPError) Unwrap() []error            { return e.children }
func (e opaqueTOTPError) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, e.Error()) }

func TestTOTPSeedErrorTree(t *testing.T) {
	seed := []byte(canary.New().Value(1))[:totpSeedBytes]
	det := newSeedDetector(seed)
	leak := errors.New(string(seed))
	if !totpErrorContainsSeed(det, opaqueTOTPError{[]error{
		errors.New("benign"), fmt.Errorf("wrapped: %w", errors.Join(
			errors.New("first child"), opaqueTOTPError{[]error{leak}},
		)),
	}}) {
		t.Fatal("error traversal missed a leaking nested child")
	}
	if totpErrorContainsSeed(det, opaqueTOTPError{[]error{errors.New("benign")}}) {
		t.Fatal("error traversal matched the negative control")
	}
}
