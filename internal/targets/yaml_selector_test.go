//go:build unix

package targets

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
)

// noCanaryInError walks the whole error chain in every format a caller could
// print it with.
func noCanaryInError(t *testing.T, err error, cs ...canary.Canary) {
	t.Helper()
	for e := err; e != nil; e = errors.Unwrap(e) {
		s := fmt.Sprintf("%s %v %+v %#v", e, e, e, e)
		for _, c := range cs {
			if c.In(s) {
				t.Fatalf("YAML selector error leaked file content: %s", s)
			}
		}
	}
}

func exposedEquals(v secret.Value, want string) bool {
	ok := false
	secret.Expose(v, func(b []byte) { ok = bytes.Equal(b, []byte(want)) })
	return ok
}

// The selector reads one element of a list of mappings. Every other element
// holds the same field: its value, its name and the whole file stay in the
// zone, on success and on every refusal.
func TestYAMLSelectorNeverLeaks(t *testing.T) {
	file, picked := canary.New(), canary.New()
	if !file.In("prefix "+file.Value(1)) || !picked.In(fmt.Sprintf("%x", picked.Value(1))) {
		t.Fatal("canary detector positive control failed")
	}
	k := observeKey(t)
	defer k.Wipe()
	// The selected element is second: a reader that takes the first element
	// returns the neighbour's value, not an error.
	good := `{"agents":[{"name":"` + file.Value(9) + `","mesh_agent_key":"` + file.Value(1) + `"},` +
		`{"name":"alpha","mesh_agent_key":"` + picked.Value(1) + `"},` +
		`{"name":"beta","mesh_agent_key":"` + file.Value(2) + `"}]}`
	const field = "agents[name=alpha].mesh_agent_key"

	t.Run("selected", func(t *testing.T) {
		v, found, err := readYAMLScalar([]byte(good), field)
		defer v.Wipe()
		noCanaryInError(t, err, file, picked)
		if err != nil || !found || !exposedEquals(v, picked.Value(1)) {
			t.Fatal("selector did not read exactly the named element")
		}
		obs, err := FingerprintYAML([]byte(good), []string{field}, k)
		noCanaryInError(t, err, file, picked)
		if err != nil || len(obs) != 1 || obs[0].Field != field || obs[0].Length != len(picked.Value(1)) {
			t.Fatal("selector observation differs")
		}
		want := secret.New([]byte(picked.Value(1)))
		fp, ferr := computeFingerprint(k, want)
		want.Wipe()
		if ferr != nil || !SameFingerprint(obs[0].Fingerprint, fp) {
			t.Fatal("selector fingerprinted another element")
		}
		if s := fmt.Sprintf("%v %+v %#v", obs, obs, obs); file.In(s) || picked.In(s) {
			t.Fatal("observation carries file content")
		}
	})

	refused := map[string]string{
		"duplicate": `{"agents":[{"name":"alpha","mesh_agent_key":"` + file.Value(1) + `"},` +
			`{"name":"alpha","mesh_agent_key":"` + file.Value(2) + `"}]}`,
		"non-mapping-element": `{"agents":["` + file.Value(1) + `",{"name":"alpha","mesh_agent_key":"` + file.Value(2) + `"}]}`,
		"non-string-member": `{"agents":[{"name":["` + file.Value(1) + `"],"mesh_agent_key":"` + file.Value(2) + `"},` +
			`{"name":"alpha","mesh_agent_key":"` + file.Value(3) + `"}]}`,
		"not-a-sequence":  `{"agents":{"name":"alpha","mesh_agent_key":"` + file.Value(1) + `"}}`,
		"leaf-not-string": `{"agents":[{"name":"alpha","mesh_agent_key":{"v":"` + file.Value(1) + `"}}]}`,
	}
	for name, data := range refused {
		t.Run(name, func(t *testing.T) {
			v, found, err := readYAMLScalar([]byte(data), field)
			v.Wipe()
			if err == nil || found {
				t.Fatal("ambiguous or malformed list was read")
			}
			noCanaryInError(t, err, file, picked)
			// No partial findings: one refused field fails the whole read,
			// including a well-formed field listed before it.
			obs, err := FingerprintYAML([]byte(`{"plain":"`+file.Value(5)+`",`+data[1:]), []string{"plain", field}, k)
			if err == nil || obs != nil {
				t.Fatal("refused selector returned partial findings")
			}
			noCanaryInError(t, err, file, picked)
		})
	}

	t.Run("no-match-is-missing", func(t *testing.T) {
		v, found, err := readYAMLScalar([]byte(good), "agents[name=gamma].mesh_agent_key")
		v.Wipe()
		if err != nil || found {
			t.Fatal("selector without a match is not missing")
		}
	})
}

func readYAMLString(t *testing.T, data, field string) (string, bool, error) {
	t.Helper()
	v, found, err := readYAMLScalar([]byte(data), field)
	defer v.Wipe()
	out := ""
	if found {
		secret.Expose(v, func(b []byte) { out = string(b) })
	}
	return out, found, err
}

func TestYAMLSelectorReadsOneElement(t *testing.T) {
	block := "agents:\n  - name: alpha\n    key: first\n  - name: beta\n    key: second\n    nested:\n      list:\n        - id: x.1\n          token: deep\n"
	ok := map[string]struct{ data, field, want string }{
		"block-second":     {block, "agents[name=beta].key", "second"},
		"block-first":      {block, "agents[name=alpha].key", "first"},
		"nested-selectors": {block, "agents[name=beta].nested.list[id=x.1].token", "deep"},
		"json":             {`{"agents":[{"name":"A","key":"a"},{"name":"B","key":"b"}]}`, "agents[name=B].key", "b"},
		"member-absent":    {`{"agents":[{"key":"a"},{"name":"B","key":"b"}]}`, "agents[name=B].key", "b"},
		"quoted-name":      {"agents:\n  - name: 'yes'\n    key: v\n", "agents[name=yes].key", "v"},
		"dotted-value":     {`{"agents":[{"name":"a.b","key":"v"},{"name":"a","key":"w"}]}`, "agents[name=a.b].key", "v"},
		"other-member":     {`{"agents":[{"name":"A","id":"x","key":"a"},{"name":"A","id":"y","key":"b"}]}`, "agents[id=y].key", "b"},
		"json-escapes":     {"{\n\t\"agents\": [{\"name\": \"A\", \"key\": \"a\\tb\\u00e9\"}]\n}", "agents[name=A].key", "a\tbé"},
	}
	for name, c := range ok {
		t.Run(name, func(t *testing.T) {
			got, found, err := readYAMLString(t, c.data, c.field)
			if err != nil || !found || got != c.want {
				t.Fatalf("got %q found=%v err=%v", got, found, err)
			}
		})
	}
	missing := map[string]struct{ data, field string }{
		"no-match":        {block, "agents[name=gamma].key"},
		"empty-list":      {"agents: []\n", "agents[name=alpha].key"},
		"no-list":         {"other: v\n", "agents[name=alpha].key"},
		"leaf-absent":     {block, "agents[name=alpha].absent"},
		"case-sensitive":  {block, "agents[name=Alpha].key"},
		"prefix-no-match": {block, "agents[name=alph].key"},
	}
	for name, c := range missing {
		t.Run(name, func(t *testing.T) {
			if _, found, err := readYAMLString(t, c.data, c.field); err != nil || found {
				t.Fatalf("not missing: found=%v err=%v", found, err)
			}
		})
	}
	refused := map[string]struct{ data, field string }{
		"duplicate":           {"agents:\n  - {name: a, key: x}\n  - {name: a, key: y}\n", "agents[name=a].key"},
		"duplicate-other-key": {"agents:\n  - {name: a, key: x}\n  - {name: a}\n", "agents[name=a].key"},
		"mapping-not-list":    {"agents: {name: a, key: x}\n", "agents[name=a].key"},
		"scalar-not-list":     {"agents: a\n", "agents[name=a].key"},
		"null-not-list":       {"agents: null\n", "agents[name=a].key"},
		"scalar-element":      {"agents:\n  - a\n  - {name: a, key: x}\n", "agents[name=a].key"},
		"list-element":        {"agents:\n  - [a]\n  - {name: a, key: x}\n", "agents[name=a].key"},
		"null-element":        {"agents:\n  -\n  - {name: a, key: x}\n", "agents[name=a].key"},
		"int-member":          {"agents:\n  - {name: 1, key: x}\n", "agents[name=1].key"},
		"json-int-member":     {`{"agents":[{"name":1,"key":"x"}]}`, "agents[name=1].key"},
		"bool-member":         {"agents:\n  - {name: true, key: x}\n", "agents[name=true].key"},
		"null-member":         {"agents:\n  - {name: null, key: x}\n  - {name: a, key: y}\n", "agents[name=a].key"},
		"ambiguous-member":    {"agents:\n  - {name: yes, key: x}\n", "agents[name=yes].key"},
		"mapping-member":      {"agents:\n  - {name: {a: b}, key: x}\n", "agents[name=a].key"},
		"leaf-is-mapping":     {"agents:\n  - {name: a, key: {v: x}}\n", "agents[name=a].key"},
		"selected-is-leaf":    {"agents:\n  - {name: a, key: x}\n", "agents[name=a]"},
		"leaf-int":            {"agents:\n  - {name: a, key: 5}\n", "agents[name=a].key"},
		"selector-on-scalar":  {"agents:\n  - {name: a, key: x}\n", "agents[name=a].key[name=a]"},
		"key-on-list":         {"agents:\n  - {name: a, key: x}\n", "agents.key"},
		// The YAML decoder does not know JSON's escaped slash: the file
		// is refused whole rather than read differently.
		"json-escaped-slash": {`{"agents":[{"name":"A","key":"a\/b"}]}`, "agents[name=A].key"},
		// Nor a character outside the BMP written as a JSON surrogate pair.
		"json-surrogate-pair": {`{"agents":[{"name":"A","key":"` + `\` + `uD83D` + `\` + `uDE00"}]}`, "agents[name=A].key"},
		"anchor-in-list":      {"agents:\n  - &e {name: a, key: x}\n  - *e\n", "agents[name=a].key"},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			if _, found, err := readYAMLString(t, c.data, c.field); err == nil || found {
				t.Fatalf("read: found=%v err=%v", found, err)
			}
		})
	}
}

// yamlFieldCorpus covers the selector grammar on both sides of each limit.
var yamlFieldCorpus = []string{
	"slot", "a.b", "agents[name=alpha].key", "a[b=c].d[e=f].g", "a[b=c]", "a[b=c.d].e",
	"a[b=" + strings.Repeat("v", 64) + "].k", "a[b=" + strings.Repeat("v", 65) + "].k",
	"a[b=.].k", "a[b=-_.].k", "a-1_B[n-1_X=Z9].k",
	strings.Repeat("a.", 15) + "a", strings.Repeat("a.", 16) + "a",
	strings.Repeat("a[b=c].", 15) + "a", strings.Repeat("a[b=c].", 16) + "a",
	"x" + strings.Repeat("a", 255), "x" + strings.Repeat("a", 256),
	"", ".", "a.", ".a", "a..b", "a[0].b", "a[*].b", "a[].b", "a[=v].b", "a[b=].b", "a[b].b",
	"a[b=c][d=e].f", "a[b=[c]].d", "a[b=c]d", "a[b=c", "a[b=c].", "[b=c].d", "a]b", "a[b=c=d].e",
	"a[b=c/d].e", "a[b=c d].e", "a[b=c*].e", "a.*", "a[b=c].*", "a b", "a\x00b", "a[b=é].c", "é",
}

// The runner reads with internal/targets; the server and the policy validate
// with runnerproto. One field must mean the same on both sides.
func TestYAMLFieldGrammarAgreesWithRunnerproto(t *testing.T) {
	accepted := 0
	for _, f := range yamlFieldCorpus {
		if got, want := yamlField(f), yamlFieldValid(f); got != want {
			t.Errorf("field %q: targets=%v runnerproto=%v", f, got, want)
		}
		if yamlField(f) {
			accepted++
		}
	}
	if accepted == 0 || accepted == len(yamlFieldCorpus) {
		t.Fatal("corpus does not exercise both outcomes")
	}
}

func FuzzYAMLFieldGrammarAgreesWithRunnerproto(f *testing.F) {
	for _, s := range yamlFieldCorpus {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, field string) {
		if got, want := yamlField(field), yamlFieldValid(field); got != want {
			t.Fatalf("field %q: targets=%v runnerproto=%v", field, got, want)
		}
	})
}

func yamlFieldValid(field string) bool {
	return (runnerproto.Target{Kind: runnerproto.TargetYAMLScalar, Path: "/srv/c.json", Field: field, Mode: 0o600}).Validate() == nil
}

// The runner's ordinary path: Observe opens the carrier file and reads the
// selected element. A JSON carrier is read by the same YAML reader.
func TestYAMLSelectorObserveJSONCarrier(t *testing.T) {
	c := canary.New()
	k := observeKey(t)
	defer k.Wipe()
	tg := observeTarget(t, `{"agents":[{"name":"A","mesh_agent_key":"`+c.Value(1)+`"},{"name":"B","mesh_agent_key":"`+c.Value(2)+`"}]}`)
	tg.Kind, tg.Field = runnerproto.TargetYAMLScalar, "agents[name=B].mesh_agent_key"
	owner, exists, err := OwnerOf(tg, nil, nil)
	if err != nil || !exists {
		t.Fatal("JSON carrier owner read refused")
	}
	fpOf := func(s string) string {
		v := secret.New([]byte(s))
		defer v.Wipe()
		fp, err := computeFingerprint(k, v)
		if err != nil {
			t.Fatal("fingerprint")
		}
		return fp
	}
	got, found, err := Observe(tg, owner, nil, nil, k)
	if err != nil || !found || !SameFingerprint(got, fpOf(c.Value(2))) || SameFingerprint(got, fpOf(c.Value(1))) {
		t.Fatal("selector observed another element")
	}
	tg.Field = "agents[name=C].mesh_agent_key"
	if _, found, err := Observe(tg, owner, nil, nil, k); err != nil || found {
		t.Fatal("selector without a match was found")
	}
}

// A field without a selector keeps the refusal texts it had before selectors.
func TestYAMLPlainFieldRefusalsUnchanged(t *testing.T) {
	for data, want := range map[string]string{
		"slot: yes\n":       "ambiguous YAML string scalar",
		"slot: 123\n":       "YAML field is not a string scalar",
		"slot: [a]\n":       "YAML field is not a string scalar",
		"slot: {a: b}\n":    "YAML field is not a string scalar",
		"slot: [a]\nx: y\n": "YAML field is not a string scalar",
	} {
		_, found, err := readYAMLString(t, data, "slot")
		if found || err == nil || err.Error() != "targets: write failed: "+want {
			t.Fatalf("%q: %v", data, err)
		}
	}
	if _, _, err := readYAMLString(t, "slot: ok\n", "slot.key"); err == nil || err.Error() != "targets: write failed: YAML field path is not a mapping" {
		t.Fatalf("path refusal changed: %v", err)
	}
}
