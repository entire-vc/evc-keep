//go:build unix

package targets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifySpecErrorsCarryNoLocator(t *testing.T) {
	f := newVerifyFixture(t)
	good := f.fp(t, f.target)
	bad := f.write(t, "broken-canary-name.json", "{not json")
	dir := filepath.Join(f.dir, "dir-canary-name.json")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(f.dir, "link-canary-name.json")
	if err := os.Symlink(bad, link); err != nil {
		t.Fatal(err)
	}
	for name, spec := range map[string]readSpec{
		"malformed":       {formatJSON, bad, "field-canary"},
		"unknown format":  {"xml-canary", bad, "field-canary"},
		"directory":       {formatJSON, dir, "field-canary"},
		"symlink":         {formatJSON, link, "field-canary"},
		"selector":        {formatJSON, bad, "a[field-canary"},
		"env var":         {formatEnv, bad, "field canary"},
		"relative":        {formatJSON, "rel-canary/x.json", "field-canary"},
		"not an object":   {formatJSON, f.write(t, "s-canary-name.json", `["x"]`), "field-canary"},
		"not a string":    {formatJSON, f.write(t, "n-canary-name.json", `{"field-canary":{}}`), "field-canary"},
		"ambiguous":       {formatJSON, f.write(t, "d-canary-name.json", `{"a":[{"k":"v"},{"k":"v"}]}`), "a[k=v].x-canary"},
		"not array":       {formatJSON, f.write(t, "r-canary-name.json", `{"a":{}}`), "a[k=v-canary].z"},
		"walk not object": {formatJSON, f.write(t, "w-canary-name.json", `{"a":"s"}`), "a.b-canary"},
	} {
		_, err := verifySpec(spec, good, f.key)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if strings.Contains(err.Error(), "canary") {
			t.Fatalf("%s: the error echoes the locator: %q", name, err)
		}
	}
}
