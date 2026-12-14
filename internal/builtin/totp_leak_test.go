package builtin

import (
	"bytes"
	"encoding/base32"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

// seedDetector finds a TOTP seed in text: the canary's six encodings of the
// raw bytes, plus base32 (the otpauth encoding of a seed) at every byte
// alignment, since base32 hides a value shifted by 1-4 bytes the way base64
// does for 1-2.
type seedDetector struct {
	c         canary.Canary
	b32       []string
	formatted []string
}

func newSeedDetector(seed []byte) seedDetector {
	d := seedDetector{
		c:         canary.Of(string(seed)),
		formatted: []string{fmt.Sprintf("%v", seed), fmt.Sprintf("%#v", seed)},
	}
	for _, enc := range []*base32.Encoding{base32.StdEncoding, base32.HexEncoding} {
		for off := 0; off < 5; off++ {
			padded := append(make([]byte, off), seed...)
			s := enc.WithPadding(base32.NoPadding).EncodeToString(padded)
			first, end := (off+4)/5, (off+len(seed))/5
			d.b32 = append(d.b32, s[8*first:8*end])
		}
	}
	return d
}

func (d seedDetector) In(s string) bool {
	if d.c.In(s) {
		return true
	}
	for _, form := range d.formatted {
		if strings.Contains(s, form) {
			return true
		}
	}
	up := strings.ToUpper(s)
	for _, e := range d.b32 {
		if strings.Contains(up, e) {
			return true
		}
	}
	return false
}

func totpErrorContainsSeed(det seedDetector, err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		for _, s := range []string{e.Error(), fmt.Sprintf("%+v", e), fmt.Sprintf("%#v", e)} {
			if det.In(s) {
				return true
			}
		}
		if group, ok := e.(interface{ Unwrap() []error }); ok {
			for _, child := range group.Unwrap() {
				if totpErrorContainsSeed(det, child) {
					return true
				}
			}
		}
	}
	return false
}

// The seed is a canary planted through the vault's random source. It may
// leave the zone exactly once, in the URI Begin returns; through Begin,
// Confirm, Verify, Enrolled and Erase, on their success and refusal paths, it
// is in no log line, key event, error, database row in clear or in any file
// of the data directory.
func TestTOTPSeedNeverLeaves(t *testing.T) {
	f := newTOTPFixtureOn(t, databaseSecurityPool(t))
	c := canary.New()
	seed := []byte(c.Value(1))[:totpSeedBytes]
	det := newSeedDetector(seed)
	other := newSeed(t)

	// Positive controls: the detector sees the seed in every form it checks.
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding)
	for name, s := range map[string]string{
		"raw": "x" + string(seed), "hex": fmt.Sprintf("%x", seed), "base32": b32.EncodeToString(seed),
		"base32 shifted": b32.EncodeToString(append([]byte("ab"), seed...)), "lower base32": strings.ToLower(b32.EncodeToString(seed)),
	} {
		if !det.In(s) {
			t.Fatalf("detector is blind to the %s seed; the test proves nothing", name)
		}
	}

	var errs []error
	record := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
		if matches := totpDatabaseLeaks(t, f, det); len(matches) != 0 {
			t.Errorf("seed in database tables: %v", matches)
		}
	}
	f.seeds.plant(seed)
	uri, err := f.v.Begin(f.ctx, f.org, f.user, "alice@example.test", "Keep")
	record(err)
	if !det.In(uri) {
		t.Fatal("positive control: the URI Begin returns does not carry the planted seed")
	}
	_, err = f.v.Confirm(f.ctx, f.org, f.user, "000000", t0)
	record(err)
	_, err = f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, t0), t0)
	record(err)
	at := t0.Add(time.Minute)
	_, err = f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, at), at)
	record(err)
	_, err = f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, at), at) // replay
	record(err)
	for range totpMaxFailures {
		_, err = f.v.Verify(f.ctx, f.org, f.user, totpTestNow(other, at), at)
		record(err)
	}
	_, err = f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, at), at) // locked
	record(err)
	_, err = f.v.Enrolled(f.ctx, f.org, f.user)
	record(err)
	f.seeds.plant(other)
	_, err = f.v.Begin(f.ctx, f.org, f.user, "a:b", "Keep")
	record(err)
	_, err = f.v.Begin(f.ctx, f.org, uuid.New(), "alice@example.test", "Keep")
	record(err)
	record(f.v.Erase(f.ctx, f.org, f.user))
	_, err = f.v.Verify(f.ctx, f.org, f.user, totpTestNow(seed, at), at)
	record(err)
	_, err = f.v.Confirm(f.ctx, f.org, f.user, totpTestNow(seed, at), at)
	record(err)
	record(f.v.Erase(f.ctx, f.org, f.user))
	if len(errs) < 5 {
		t.Fatalf("positive control: only %d refusals were produced", len(errs))
	}

	for _, err := range errs {
		if totpErrorContainsSeed(det, err) {
			t.Error("seed in an error tree")
		}
	}
	if f.logs.Len() == 0 {
		t.Fatal("positive control: the logger caught nothing")
	}
	if det.In(f.logs.String()) {
		t.Error("seed in the log")
	}
	if det.In(fmt.Sprintf("%+v %#v", *f.events, *f.events)) {
		t.Error("seed in a key event")
	}
	if det.In(fmt.Sprintf("%+v %#v", *f.v, *f.v)) {
		t.Error("seed in the formatted vault")
	}

	// Every file of the data directory (the root key and anything written beside it).
	files := 0
	dir := os.DirFS(f.dataDir)
	err = fs.WalkDir(dir, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(dir, p)
		if err != nil {
			return err
		}
		files++
		if bytes.Contains(b, seed) || det.In(string(b)) {
			t.Errorf("seed in data-dir file %s", filepath.Base(p))
		}
		return nil
	})
	if err != nil || files == 0 {
		t.Fatalf("positive control: data dir not read (%d files): %v", files, err)
	}
}
