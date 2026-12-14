//go:build unix

package targets

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
)

func assertNoYAMLWriteLeak(t *testing.T, err error, cs ...canary.Canary) {
	t.Helper()
	for e := err; e != nil; e = errors.Unwrap(e) {
		s := fmt.Sprintf("%s %v %+v %#v", e, e, e, e)
		for _, c := range cs {
			if c.In(s) {
				t.Fatalf("error leaked canary: %s", s)
			}
			first := "'" + c.Value(1)[:1] + "'"
			if strings.Contains(s, "invalid character") && strings.Contains(s, first) {
				t.Fatalf("error leaked character fragment of canary: %s", s)
			}
		}
	}
}

func TestYAMLWriteNeverLeaksValueOrNeighbour(t *testing.T) {
	cNew, cOld, cNeigh := canary.New(), canary.New(), canary.New()
	if !cNew.In("prefix "+cNew.Value(1)) || !cNew.In(hex.EncodeToString([]byte(cNew.Value(1)))) || !cNeigh.In("prefix "+cNeigh.Value(1)) {
		t.Fatal("canary detector positive control failed")
	}

	k := testFPKey(t)
	uids, gids := noAgents()

	t.Run("json-selector-success", func(t *testing.T) {
		dir := realDir(t)
		path := filepath.Join(dir, "feeder-agents.json")
		otherAgent := `{"name":"Other","mesh_agent_key":"` + cNeigh.Value(1) + `","extra":{"enabled":true,"weight":2}}`
		existing := "{\n  \"agents\": [\n    " + otherAgent + ",\n    {\"name\":\"Alpha\",\"mesh_agent_key\":\"" + cOld.Value(1) + "\",\"role\":\"feeder\"}\n  ]\n}\n"
		mustWriteFile(t, path, []byte(existing), 0o600)

		tg := target(runnerproto.TargetYAMLScalar, path, "agents[name=Alpha].mesh_agent_key")
		v := secret.New([]byte(cNew.Value(1)))
		defer v.Wipe()

		fp, err := Write(tg, v, uids, gids, k)
		assertNoYAMLWriteLeak(t, err, cNew, cOld, cNeigh)
		if err != nil {
			t.Fatalf("Write JSON yaml-scalar: %v", err)
		}
		if cNew.In(fp) || cOld.In(fp) || cNeigh.In(fp) {
			t.Fatalf("fingerprint leaked canary: %q", fp)
		}
		wantFP, err := fingerprint.Compute(k, v)
		if err != nil {
			t.Fatal(err)
		}
		if fp != wantFP {
			t.Fatalf("fingerprint = %q, want %q", fp, wantFP)
		}
		written := mustReadFile(t, path)
		if !json.Valid(written) {
			t.Fatalf("written JSON carrier is not valid JSON")
		}
		if !bytes.Contains(written, []byte(otherAgent)) {
			t.Fatalf("neighbour agent object was modified")
		}
		if !cNew.In(string(written)) {
			t.Fatalf("positive control: new value missing from written file")
		}
		if cOld.In(string(written)) {
			t.Fatalf("old value still present in written file")
		}
	})

	t.Run("yaml-comments-success", func(t *testing.T) {
		dir := realDir(t)
		path := filepath.Join(dir, "config.yaml")
		existing := "# top-level header comment\nservice:\n  # keep this comment\n  NEIGHBOUR_KEY: \"" + cNeigh.Value(1) + "\" # neighbour inline\n  API_KEY: \"" + cOld.Value(1) + "\" # target inline\n"
		mustWriteFile(t, path, []byte(existing), 0o600)

		tg := target(runnerproto.TargetYAMLScalar, path, "service.API_KEY")
		v := secret.New([]byte(cNew.Value(1)))
		defer v.Wipe()

		fp, err := Write(tg, v, uids, gids, k)
		assertNoYAMLWriteLeak(t, err, cNew, cOld, cNeigh)
		if err != nil {
			t.Fatalf("Write YAML yaml-scalar: %v", err)
		}
		wantFP, err := fingerprint.Compute(k, v)
		if err != nil {
			t.Fatal(err)
		}
		if fp != wantFP {
			t.Fatalf("fingerprint = %q, want %q", fp, wantFP)
		}
		written := mustReadFile(t, path)
		for _, keep := range []string{"# top-level header comment", "# keep this comment", "# neighbour inline", "# target inline", cNeigh.Value(1)} {
			if !strings.Contains(string(written), keep) {
				t.Fatalf("YAML write lost %q", keep)
			}
		}
		if !cNew.In(string(written)) || cOld.In(string(written)) {
			t.Fatalf("YAML write did not replace only the target scalar")
		}
	})

	t.Run("refusals-never-leak", func(t *testing.T) {
		cases := map[string]struct {
			existing string
			field    string
			val      string
			want     error
		}{
			"yaml-malformed-alias": {
				existing: "other: \"" + cNeigh.Value(1) + "\"\nslot: *" + cOld.Value(1) + "\n",
				field:    "slot",
				val:      cNew.Value(1),
				want:     ErrWrite,
			},
			"json-malformed-unquoted": {
				existing: `{"agents":[{"name":"Other","mesh_agent_key":` + cNeigh.Value(1) + `}]}`,
				field:    "agents[name=Alpha].mesh_agent_key",
				val:      cNew.Value(1),
				want:     ErrWrite,
			},
			"json-duplicate-selector": {
				existing: `{"agents":[{"name":"Alpha","mesh_agent_key":"` + cOld.Value(1) + `"},{"name":"Alpha","mesh_agent_key":"` + cNeigh.Value(1) + `"}]}`,
				field:    "agents[name=Alpha].mesh_agent_key",
				val:      cNew.Value(1),
				want:     ErrWrite,
			},
			"invalid-utf8": {
				existing: `{"agents":[{"name":"Other","mesh_agent_key":"` + cNeigh.Value(1) + `"},{"name":"Alpha","mesh_agent_key":"` + cOld.Value(1) + `"}]}`,
				field:    "agents[name=Alpha].mesh_agent_key",
				val:      cNew.Value(1) + "\xff",
				want:     ErrPolicy,
			},
			"nul-byte": {
				existing: "other: \"" + cNeigh.Value(1) + "\"\nslot: \"" + cOld.Value(1) + "\"\n",
				field:    "slot",
				val:      cNew.Value(1) + "\x00tail",
				want:     ErrPolicy,
			},
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				dir := realDir(t)
				path := filepath.Join(dir, name+".cfg")
				mustWriteFile(t, path, []byte(tc.existing), 0o600)
				tg := target(runnerproto.TargetYAMLScalar, path, tc.field)
				v := secret.New([]byte(tc.val))
				defer v.Wipe()

				_, err := Write(tg, v, uids, gids, k)
				wantErr(t, err, tc.want, name)
				assertNoYAMLWriteLeak(t, err, cNew, cOld, cNeigh)
				if got := string(mustReadFile(t, path)); got != tc.existing {
					t.Fatalf("refused write modified file")
				}
			})
		}
	})

	t.Run("broken-json-quoter-refuses-without-leak", func(t *testing.T) {
		orig := jsonQuoteBytes
		defer func() { jsonQuoteBytes = orig }()
		jsonQuoteBytes = func(val []byte) []byte {
			out := make([]byte, 0, len(val)+2)
			out = append(out, '"')
			out = append(out, val...)
			out = append(out, '"')
			return out
		}
		dir := realDir(t)
		path := filepath.Join(dir, "agents.json")
		existing := `{"agents":[{"name":"Other","mesh_agent_key":"` + cNeigh.Value(1) + `"},{"name":"Alpha","mesh_agent_key":"` + cOld.Value(1) + `"}]}`
		mustWriteFile(t, path, []byte(existing), 0o600)

		tg := target(runnerproto.TargetYAMLScalar, path, "agents[name=Alpha].mesh_agent_key")
		v := secret.New([]byte(`"` + cNew.Value(1)))
		defer v.Wipe()
		_, err := Write(tg, v, uids, gids, k)
		wantErr(t, err, ErrWrite, "invalid quoted JSON")
		assertNoYAMLWriteLeak(t, err, cNew, cOld, cNeigh)
		if got := string(mustReadFile(t, path)); got != existing {
			t.Fatal("broken JSON quoter modified file")
		}
	})
}

func TestYAMLWritePreservesJSONFormatAndNeighbourByteForByte(t *testing.T) {
	cNew, cOld, cOther := canary.New(), canary.New(), canary.New()
	dir := realDir(t)
	path := filepath.Join(dir, "feeder-agents.json")
	otherBlock := `    {
      "name": "Worker",
      "mesh_agent_key": "` + cOther.Value(1) + `",
      "poll_seconds": 15,
      "tags": ["ops", "read"]
    }`
	existing := "{\n  \"version\": 2,\n  \"agents\": [\n" + otherBlock + ",\n    {\n      \"name\": \"Alpha\",\n      \"mesh_agent_key\": \"" + cOld.Value(1) + "\",\n      \"poll_seconds\": 5\n    }\n  ]\n}\n"
	mustWriteFile(t, path, []byte(existing), 0o600)

	k := testFPKey(t)
	uids, gids := noAgents()
	tg := target(runnerproto.TargetYAMLScalar, path, "agents[name=Alpha].mesh_agent_key")
	v := secret.New([]byte(cNew.Value(1)))
	defer v.Wipe()

	fp, err := Write(tg, v, uids, gids, k)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	written := mustReadFile(t, path)
	if !json.Valid(written) {
		t.Fatalf("written file is not valid JSON")
	}
	if !bytes.Contains(written, []byte(otherBlock)) {
		t.Fatalf("neighbour agent block was not preserved byte-for-byte")
	}
	var parsed struct {
		Version int               `json:"version"`
		Agents  []json.RawMessage `json:"agents"`
	}
	if err := json.Unmarshal(written, &parsed); err != nil {
		t.Fatalf("json.Unmarshal written: %v", err)
	}
	if parsed.Version != 2 || len(parsed.Agents) != 2 {
		t.Fatalf("unexpected top-level structure: version=%d agents=%d", parsed.Version, len(parsed.Agents))
	}
	if !bytes.Equal(bytes.TrimSpace(parsed.Agents[0]), bytes.TrimSpace([]byte(otherBlock))) {
		t.Fatalf("neighbour agent JSON raw bytes changed")
	}
	owner, exists, err := OwnerOf(tg, uids, gids)
	if err != nil || !exists {
		t.Fatalf("OwnerOf: exists=%v err=%v", exists, err)
	}
	obsFP, found, err := Observe(tg, owner, uids, gids, k)
	if err != nil || !found || !SameFingerprint(obsFP, fp) {
		t.Fatalf("Observe after Write: found=%v fp=%q want=%q err=%v", found, obsFP, fp, err)
	}
	back, found, err := readYAMLScalar(written, tg.Field)
	if err != nil || !found {
		t.Fatalf("readYAMLScalar after Write: found=%v err=%v", found, err)
	}
	defer back.Wipe()
	if !exposedEquals(back, cNew.Value(1)) {
		t.Fatalf("readBack value mismatch")
	}
	otherBack, found, err := readYAMLScalar(written, "agents[name=Worker].mesh_agent_key")
	if err != nil || !found {
		t.Fatalf("readYAMLScalar neighbour: found=%v err=%v", found, err)
	}
	defer otherBack.Wipe()
	if !exposedEquals(otherBack, cOther.Value(1)) {
		t.Fatalf("neighbour value changed")
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("unexpected backup file")
	}

	// Dotted JSON path without list selector also stays valid JSON and preserves siblings.
	plainPath := filepath.Join(dir, "plain.json")
	plainExisting := "{\n  \"keep\": {\"num\": 42, \"arr\": [1, 2]},\n  \"service\": {\n    \"API_KEY\": \"" + cOld.Value(2) + "\",\n    \"OTHER\": \"" + cOther.Value(2) + "\"\n  }\n}\n"
	mustWriteFile(t, plainPath, []byte(plainExisting), 0o600)
	plainTG := target(runnerproto.TargetYAMLScalar, plainPath, "service.API_KEY")
	v2 := secret.New([]byte(cNew.Value(2)))
	defer v2.Wipe()
	fp2, err := Write(plainTG, v2, uids, gids, k)
	if err != nil {
		t.Fatalf("Write dotted JSON: %v", err)
	}
	plainWritten := mustReadFile(t, plainPath)
	if !json.Valid(plainWritten) || !bytes.Contains(plainWritten, []byte(`"keep": {"num": 42, "arr": [1, 2]}`)) {
		t.Fatalf("dotted JSON write broke format or sibling")
	}
	wantFP2, _ := fingerprint.Compute(k, v2)
	if fp2 != wantFP2 {
		t.Fatalf("dotted JSON fingerprint mismatch")
	}
}

func TestYAMLWritePreservesYAMLCommentsAndSpecialCharactersRoundTrip(t *testing.T) {
	k := testFPKey(t)
	uids, gids := noAgents()

	specials := []struct {
		name string
		val  string
	}{
		{"quotes-and-backslash", `a"b\c'd`},
		{"yaml-metachars", `: # & * ! > | { } [ ] , % @`},
		{"yaml-1.1-bool-text", "yes"},
		{"newline-tab-cr", "line1\nline2\tcol\rend"},
		{"controls-and-del", "ctrl\x01\x08\x0c\x1f\x7fend"},
		{"unicode-separators-and-utf8", "caf\u00e9-\u0085-\u2028-\u2029-\ufeff-\U0001f511"},
		{"unicode-noncharacters", "a\ufffe-\uffffb"},
		{"empty-string", ""},
	}

	// Pre-existing empty string scalars in both YAML and JSON are valid string
	// leaves and can be updated.
	for _, tc := range []struct {
		name, file, existing string
		isJSON               bool
	}{
		{"preexisting-empty-yaml", "empty.yaml", "slot: \"\"\n", false},
		{"preexisting-empty-json", "empty.json", `{"slot":""}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := canary.New()
			dir := realDir(t)
			path := filepath.Join(dir, tc.file)
			mustWriteFile(t, path, []byte(tc.existing), 0o600)
			tg := target(runnerproto.TargetYAMLScalar, path, "slot")
			v := secret.New([]byte(c.Value(1)))
			defer v.Wipe()
			fp, err := Write(tg, v, uids, gids, k)
			if err != nil {
				t.Fatalf("Write(%s): %v", tc.name, err)
			}
			wantFP, _ := fingerprint.Compute(k, v)
			if fp != wantFP {
				t.Fatalf("fp mismatch for %s", tc.name)
			}
			written := mustReadFile(t, path)
			if tc.isJSON && !json.Valid(written) {
				t.Fatalf("%s output is not valid JSON", tc.name)
			}
		})
	}

	for _, format := range []string{"yaml", "yaml-selector", "json-selector"} {
		for _, sc := range specials {
			t.Run(format+"/"+sc.name, func(t *testing.T) {
				dir := realDir(t)
				var path, field, existing string
				switch format {
				case "yaml":
					path = filepath.Join(dir, "config.yaml")
					field = "mcp_servers.mesh-bridge.env.MESH_AGENT_KEY"
					existing = "# header\nmcp_servers:\n  mesh-bridge:\n    # keep comment\n    env:\n      OTHER: \"keep-me\"\n      MESH_AGENT_KEY: \"old\" # inline\n"
				case "yaml-selector":
					path = filepath.Join(dir, "agents.yaml")
					field = "agents[name=Alpha].mesh_agent_key"
					existing = "# agents list\nagents:\n  - name: Other\n    mesh_agent_key: \"keep-other\"\n  - name: Alpha\n    mesh_agent_key: \"old\" # alpha key\n"
				case "json-selector":
					path = filepath.Join(dir, "agents.json")
					field = "agents[name=Alpha].mesh_agent_key"
					existing = "{\n  \"agents\": [\n    {\"name\":\"Other\",\"mesh_agent_key\":\"keep-other\"},\n    {\"name\":\"Alpha\",\"mesh_agent_key\":\"old\"}\n  ]\n}\n"
				}
				mustWriteFile(t, path, []byte(existing), 0o600)
				tg := target(runnerproto.TargetYAMLScalar, path, field)
				v := secret.New([]byte(sc.val))
				defer v.Wipe()

				fp, err := Write(tg, v, uids, gids, k)
				if err != nil {
					t.Fatalf("Write(%s, %s): %v", format, sc.name, err)
				}
				wantFP, err := fingerprint.Compute(k, v)
				if err != nil {
					t.Fatal(err)
				}
				if fp != wantFP {
					t.Fatalf("fp = %q, want %q", fp, wantFP)
				}
				written := mustReadFile(t, path)
				if format == "json-selector" && !json.Valid(written) {
					t.Fatalf("output is not valid JSON")
				}
				back, found, err := readYAMLScalar(written, field)
				if err != nil || !found {
					t.Fatalf("readYAMLScalar: found=%v err=%v", found, err)
				}
				defer back.Wipe()
				if !exposedEquals(back, sc.val) {
					t.Fatalf("round-trip mismatch for %s", sc.name)
				}
			})
		}
	}
}

func TestYAMLWriteWipesIntermediateBuffers(t *testing.T) {
	for _, mode := range []string{"json", "json-needs-extra", "yaml"} {
		t.Run(mode, func(t *testing.T) {
			cNew, cOld, cNeigh := canary.New(), canary.New(), canary.New()
			type snap struct {
				before []byte
				live   []byte
			}
			var snaps []snap
			orig := wipe
			defer func() { wipe = orig }()
			wipe = func(b []byte) {
				if len(b) > 0 {
					cp := make([]byte, len(b))
					copy(cp, b)
					snaps = append(snaps, snap{before: cp, live: b})
				}
				orig(b)
			}

			var existing []byte
			var field string
			newVal := cNew.Value(1)
			if mode == "json" || mode == "json-needs-extra" {
				existing = []byte(`{"agents":[{"name":"Other","mesh_agent_key":"` + cNeigh.Value(1) + `"},{"name":"Alpha","mesh_agent_key":"` + cOld.Value(1) + `"}]}`)
				field = "agents[name=Alpha].mesh_agent_key"
				if mode == "json-needs-extra" {
					newVal = cNew.Value(1) + "\u2028\u2029\x7f\ufffe"
				}
			} else {
				existing = []byte("# header\nservice:\n  OTHER_KEY: \"" + cNeigh.Value(1) + "\"\n  API_KEY: \"" + cOld.Value(1) + "\"\n")
				field = "service.API_KEY"
			}

			h := yamlScalarHandler{}
			if !h.foldsExisting() {
				t.Fatal("yamlScalarHandler.foldsExisting must be true")
			}
			out, err := h.build(existing, true, target(runnerproto.TargetYAMLScalar, "/unused", field), secret.New([]byte(newVal)))
			if err != nil {
				t.Fatalf("build(%s): %v", mode, err)
			}
			defer orig(out)

			if !bytes.Contains(out, []byte(cNew.Value(1))) {
				t.Fatal("out missing new value (aliased with a wiped buffer?)")
			}
			if (mode == "json" || mode == "json-needs-extra") && !json.Valid(out) {
				t.Fatal("json out is not valid JSON")
			}

			rawCount := 0
			quotedCount := 0
			neighCount := 0
			for i, s := range snaps {
				for j, b := range s.live {
					if b != 0 {
						t.Fatalf("wiped slice %d not zero at byte %d", i, j)
					}
				}
				text := string(s.before)
				if text == newVal {
					rawCount++
				}
				if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' && strings.Contains(text, cNew.Value(1)) {
					quotedCount++
				}
				if strings.Contains(text, cNeigh.Value(1)) {
					neighCount++
				}
			}
			wantQuoted := 1
			if mode == "json-needs-extra" {
				// Both jsonQuoteBytes's raw slice and jsonQuoteYAMLSafe's escaped slice must be wiped.
				wantQuoted = 2
			}
			if rawCount < 1 || quotedCount < wantQuoted {
				t.Fatalf("%s: wiped raw=%d quoted=%d, want raw>=1 quoted>=%d", mode, rawCount, quotedCount, wantQuoted)
			}
			wantNeigh := 1
			if mode == "json" || mode == "json-needs-extra" {
				// locateJSONMember (agents raw), locateJSONArrayElement (Other elRaw),
				// and jsonObjectMatchesSelector (Other mesh_agent_key valRaw).
				wantNeigh = 3
			}
			if neighCount < wantNeigh {
				t.Fatalf("%s: wiped neighbour buffers=%d, want >=%d", mode, neighCount, wantNeigh)
			}
		})
	}

	t.Run("json-invalid-out-wiped", func(t *testing.T) {
		origQuote := jsonQuoteBytes
		defer func() { jsonQuoteBytes = origQuote }()
		jsonQuoteBytes = func(val []byte) []byte {
			out := make([]byte, 0, len(val)+2)
			out = append(out, '"')
			out = append(out, val...)
			out = append(out, '"')
			return out
		}
		cNew, cOld, cNeigh := canary.New(), canary.New(), canary.New()
		var wipedOut bool
		origWipe := wipe
		defer func() { wipe = origWipe }()
		wipe = func(b []byte) {
			if bytes.Contains(b, []byte(cNew.Value(1))) && bytes.Contains(b, []byte(cNeigh.Value(1))) {
				wipedOut = true
			}
			origWipe(b)
		}
		existing := []byte(`{"agents":[{"name":"Other","mesh_agent_key":"` + cNeigh.Value(1) + `"},{"name":"Alpha","mesh_agent_key":"` + cOld.Value(1) + `"}]}`)
		h := yamlScalarHandler{}
		if _, err := h.build(existing, true, target(runnerproto.TargetYAMLScalar, "/unused", "agents[name=Alpha].mesh_agent_key"), secret.New([]byte(`"`+cNew.Value(1)))); !errors.Is(err, ErrWrite) {
			t.Fatalf("expected ErrWrite on invalid JSON out, got %v", err)
		}
		if !wipedOut {
			t.Fatal("invalid JSON out buffer holding secret and neighbour was not wiped")
		}
	})
}

// TestYAMLWriteTemplateGrowthWipesOutgrownArrays: the YAML template is
// re-encoded with a two-space indent, so a long sequence written without
// indentation makes the template outgrow the array reserved for it. Every
// array it outgrows holds a copy of the neighbour value and must be wiped
// before it is dropped, not left to the garbage collector.
func TestYAMLWriteTemplateGrowthWipesOutgrownArrays(t *testing.T) {
	cNew, cOld, cNeigh := canary.New(), canary.New(), canary.New()
	var sb strings.Builder
	sb.WriteString("service:\n  OTHER_KEY: \"" + cNeigh.Value(1) + "\"\n  API_KEY: \"" + cOld.Value(1) + "\"\nitems:\n")
	for range 3000 {
		sb.WriteString("- item\n")
	}
	existing := []byte(sb.String())

	type wiped struct{ before, live []byte }
	var wipes []wiped
	orig := wipe
	defer func() { wipe = orig }()
	wipe = func(b []byte) {
		wipes = append(wipes, wiped{before: append([]byte(nil), b...), live: b})
		orig(b)
	}

	tgt := target(runnerproto.TargetYAMLScalar, "/unused", "service.API_KEY")
	out, err := yamlScalarHandler{}.build(existing, true, tgt, secret.New([]byte(cNew.Value(1))))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer orig(out)
	if !bytes.Contains(out, []byte(cNew.Value(1))) || !bytes.Contains(out, []byte(cNeigh.Value(1))) {
		t.Fatal("out lost the new value or the neighbour")
	}
	// The template is out minus the new value plus the quoted placeholder,
	// so out this long means the template outgrew its first reservation.
	if reserved := len(existing) + 256; len(out) <= reserved+66 {
		t.Fatalf("precondition: a template of about %d bytes fits the first reservation of %d; the input does not force growth", len(out), reserved)
	}

	neighCopies := 0
	for i, w := range wipes {
		for j, b := range w.live {
			if b != 0 {
				t.Fatalf("wiped slice %d not zero at byte %d", i, j)
			}
		}
		if bytes.Contains(w.before, []byte(cNeigh.Value(1))) {
			neighCopies++
		}
	}
	if neighCopies < 2 {
		t.Fatalf("wiped %d buffers holding the neighbour value; the template outgrew its first array, so the outgrown arrays and the final template must all be wiped (want >= 2)", neighCopies)
	}
}

// TestYAMLTemplateWipedWhenEncodePanics: yaml.v3 re-raises every panic that is
// not its own error, so the template wipe has to be registered before Encode
// to run on that path. A nil node at the end of the document is the vehicle:
// the encoder dereferences it after the neighbour has already been flushed
// into the template.
func TestYAMLTemplateWipedWhenEncodePanics(t *testing.T) {
	cNew, cNeigh := canary.New(), canary.New()
	var sb strings.Builder
	sb.WriteString("service:\n  OTHER_KEY: \"" + cNeigh.Value(1) + "\"\n  API_KEY: \"old\"\n")
	for i := range 40 {
		fmt.Fprintf(&sb, "  pad%02d: \"padding padding padding padding\"\n", i)
	}
	existing := []byte(sb.String())
	doc, err := parseYAML(existing)
	if err != nil {
		t.Fatalf("parseYAML: %v", err)
	}
	svc := doc.Content[0].Content[1]
	leaf := svc.Content[3]
	svc.Content = append(svc.Content, nil, nil)

	neighWipes, wipes := 0, 0
	nonZero := false
	orig := wipe
	defer func() { wipe = orig }()
	wipe = func(b []byte) {
		wipes++
		if bytes.Contains(b, []byte(cNeigh.Value(1))) {
			neighWipes++
		}
		orig(b)
		for _, c := range b {
			if c != 0 {
				nonZero = true
			}
		}
	}

	panicked := false
	func() {
		defer func() { panicked = recover() != nil }()
		out, err := buildYAMLSentinel(existing, doc, leaf, []byte(cNew.Value(1)))
		orig(out)
		_ = err
	}()
	if !panicked {
		t.Fatal("precondition: a nil node did not make Encode panic; the test lost its vehicle")
	}
	if nonZero {
		t.Fatal("a wiped slice is not zero")
	}
	if neighWipes == 0 {
		t.Fatalf("Encode panicked with the neighbour already in the template and no wipe saw it (%d wipes): the template wipe must be registered before Encode", wipes)
	}
}

// TestValueQuotersReserveTheirExactLength: every quoter that copies the new
// value builds its literal in one array reserved at the exact final length.
// An under-reservation makes append move to a bigger array and drop the old
// one, which holds most of the value, unwiped; len == cap rules that out.
// "plain" is the positive control: it needs no escape on any path.
func TestValueQuotersReserveTheirExactLength(t *testing.T) {
	v := canary.New().Value(1)
	values := map[string]string{
		"plain":              v,
		"quote":              v + `"`,
		"backslash-first":    `\` + v,
		"newline-cr-tab":     v + "\n\r\t",
		"control":            v + "\x01\x1f",
		"pem-like":           "-----BEGIN KEY-----\n" + v + "\n-----END KEY-----\n",
		"json-cred":          `{"user":"a","pass":"` + v + `"}`,
		"del-and-separators": v + "\x7f  ￾",
		"backspace-formfeed": v + "\b\f",
		"c1-next-line":       v + "\u0085",
		"bom-and-ffff":       v + "\ufeff\uffff",
		"astral":             v + "\U0001F600",
	}
	quoters := map[string]func([]byte) []byte{
		"jsonQuoteBytes":       jsonQuoteBytes,
		"jsonQuoteYAMLSafe":    jsonQuoteYAMLSafe,
		"yamlDoubleQuoteBytes": yamlDoubleQuoteBytes,
	}
	for qn, q := range quoters {
		for vn, val := range values {
			if out := q([]byte(val)); len(out) != cap(out) {
				t.Errorf("%s(%s): len %d, cap %d: the literal outgrew its reservation and dropped a copy of the value", qn, vn, len(out), cap(out))
			}
		}
	}
}

// TestYAMLTemplateBufferWipesEveryOutgrownArray holds on to each backing
// array the buffer leaves behind and checks every one of them is zero, while
// the live buffer still carries exactly what was written.
func TestYAMLTemplateBufferWipesEveryOutgrownArray(t *testing.T) {
	c := canary.New()
	chunk := []byte(c.Value(1) + "\n")
	w := &yamlTemplateBuffer{b: make([]byte, 0, len(chunk))}
	var want []byte
	moves := 0
	for range 64 {
		prev := w.b
		if n, err := w.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
		want = append(want, chunk...)
		if len(prev) == 0 || &prev[0] == &w.b[0] {
			continue
		}
		moves++
		for j, b := range prev {
			if b != 0 {
				t.Fatalf("outgrown array %d not wiped at byte %d", moves, j)
			}
		}
	}
	if moves < 2 {
		t.Fatalf("precondition: the buffer moved %d times; the test needs growth to happen", moves)
	}
	if !bytes.Equal(w.b, want) {
		t.Fatal("live buffer does not hold what was written")
	}
}

func TestYAMLWriteRefusesUnsafeInputsAndFilesystemGuards(t *testing.T) {
	k := testFPKey(t)
	uids, gids := noAgents()

	t.Run("missing-file", func(t *testing.T) {
		dir := realDir(t)
		path := filepath.Join(dir, "absent.yaml")
		tg := target(runnerproto.TargetYAMLScalar, path, "service.API_KEY")
		_, err := Write(tg, newValue("v1"), uids, gids, k)
		wantErr(t, err, ErrWrite, "missing YAML file")
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatal("missing YAML file was created")
		}
		// Direct build check isolates the !exists guard from parseYAML(nil).
		if _, err := (yamlScalarHandler{}).build([]byte("service:\n  API_KEY: \"old\"\n"), false, tg, newValue("v1")); !errors.Is(err, ErrWrite) {
			t.Fatalf("build with exists=false was not refused: %v", err)
		}
	})

	structuralCases := map[string]struct {
		existing string
		field    string
	}{
		"missing-key":                {"service:\n  OTHER: \"x\"\n", "service.API_KEY"},
		"json-missing-key":           {`{"service":{"OTHER":"x"}}`, "service.API_KEY"},
		"missing-selector-match":     {"agents:\n  - name: Other\n    key: \"x\"\n", "agents[name=Alpha].key"},
		"json-missing-selector":      {`{"agents":[{"name":"Other","key":"x"}]}`, "agents[name=Alpha].key"},
		"duplicate-selector-yaml":    {"agents:\n  - name: Alpha\n    key: \"a\"\n  - name: Alpha\n    key: \"b\"\n", "agents[name=Alpha].key"},
		"duplicate-selector-json":    {`{"agents":[{"name":"Alpha","key":"a"},{"name":"Alpha","key":"b"}]}`, "agents[name=Alpha].key"},
		"non-mapping-element-yaml":   {"agents:\n  - \"raw\"\n  - name: Alpha\n    key: \"a\"\n", "agents[name=Alpha].key"},
		"non-mapping-element-json":   {`{"agents":["raw",{"name":"Alpha","key":"a"}]}`, "agents[name=Alpha].key"},
		"non-string-selector-yaml":   {"agents:\n  - name: 1\n    key: \"a\"\n  - name: Alpha\n    key: \"b\"\n", "agents[name=Alpha].key"},
		"non-string-selector-json":   {`{"agents":[{"name":1,"key":"a"},{"name":"Alpha","key":"b"}]}`, "agents[name=Alpha].key"},
		"leaf-int-yaml":              {"slot: 123\n", "slot"},
		"leaf-bool-yaml":             {"slot: true\n", "slot"},
		"leaf-null-yaml":             {"slot: null\n", "slot"},
		"leaf-seq-yaml":              {"slot: [a, b]\n", "slot"},
		"leaf-map-yaml":              {"slot: {a: b}\n", "slot"},
		"leaf-int-json":              {`{"slot":123}`, "slot"},
		"leaf-null-json":             {`{"slot":null}`, "slot"},
		"leaf-bare-empty-yaml":       {"slot:\n", "slot"},
		"yaml-1.1-yes":               {"slot: yes\n", "slot"},
		"yaml-1.1-no":                {"slot: no\n", "slot"},
		"yaml-1.1-on":                {"slot: on\n", "slot"},
		"yaml-1.1-off":               {"slot: off\n", "slot"},
		"yaml-1.1-y":                 {"slot: y\n", "slot"},
		"yaml-1.1-n":                 {"slot: n\n", "slot"},
		"yaml-1.1-upper-yes":         {"slot: YES\n", "slot"},
		"yaml-1.1-mixed-on":          {"slot: On\n", "slot"},
		"yaml-1.1-upper-off":         {"slot: OFF\n", "slot"},
		"yaml-1.1-selector-member":   {"agents:\n  - name: yes\n    key: \"old\"\n", "agents[name=yes].key"},
		"duplicate-key-yaml":         {"slot: \"a\"\nslot: \"b\"\n", "slot"},
		"duplicate-key-json":         {`{"slot":"a","slot":"b"}`, "slot"},
		"duplicate-sibling-key-json": {`{"other":"a","other":"b","slot":"old"}`, "slot"},
		"duplicate-nested-key-json":  {`{"agents":[{"name":"Other","k":"a","k":"b"},{"name":"Alpha","mesh_agent_key":"old"}]}`, "agents[name=Alpha].mesh_agent_key"},
		"anchor-alias":               {"other: &a \"x\"\nslot: *a\n", "slot"},
		"unused-anchor":              {"other: &a \"x\"\nslot: \"y\"\n", "slot"},
		"merge-key":                  {"slot: \"y\"\nother: {<<: {k: v}}\n", "slot"},
		"complex-key":                {"? [a, b]\n: v\nslot: \"y\"\n", "slot"},
		"explicit-tag":               {"slot: !!str \"y\"\n", "slot"},
		"oversize-input":             {"slot: \"" + strings.Repeat("x", maxYAMLBytes) + "\"\n", "slot"},
		"json-oversize-input":        {`{"slot":"` + strings.Repeat("x", maxYAMLBytes) + `"}`, "slot"},
		"depth-exceeded":             {"slot: \"ok\"\nother: " + strings.Repeat("[", maxYAMLDepth+1) + "null" + strings.Repeat("]", maxYAMLDepth+1) + "\n", "slot"},
		"json-depth-exceeded":        {`{"slot":"ok","other":` + strings.Repeat("[", maxYAMLDepth+1) + "null" + strings.Repeat("]", maxYAMLDepth+1) + "}", "slot"},
		"nodes-exceeded":             {"slot: \"ok\"\nother: [" + strings.Repeat("x,", maxYAMLNodes) + "x]\n", "slot"},
		"json-nodes-exceeded":        {`{"slot":"ok","other":[` + strings.Repeat("1,", maxYAMLNodes) + "1]}", "slot"},
	}

	for name, tc := range structuralCases {
		t.Run(name, func(t *testing.T) {
			dir := realDir(t)
			path := filepath.Join(dir, "target.cfg")
			mustWriteFile(t, path, []byte(tc.existing), 0o600)
			tg := target(runnerproto.TargetYAMLScalar, path, tc.field)
			_, err := Write(tg, newValue("replacement"), uids, gids, k)
			wantErr(t, err, ErrWrite, name)
			if got := string(mustReadFile(t, path)); got != tc.existing {
				t.Fatalf("%s modified file despite refusal", name)
			}
		})
	}

	t.Run("oversize-output-yaml", func(t *testing.T) {
		c := canary.New()
		dir := realDir(t)
		path := filepath.Join(dir, "big.yaml")
		existing := "slot: \"x\"\n"
		mustWriteFile(t, path, []byte(existing), 0o600)
		tg := target(runnerproto.TargetYAMLScalar, path, "slot")
		_, err := Write(tg, newValue(c.Value(1)+strings.Repeat("a", maxYAMLBytes)), uids, gids, k)
		wantErr(t, err, ErrWrite, "oversize YAML output")
		assertNoYAMLWriteLeak(t, err, c)
		if got := string(mustReadFile(t, path)); got != existing {
			t.Fatal("oversize YAML output modified file")
		}
	})

	t.Run("oversize-output-json", func(t *testing.T) {
		c := canary.New()
		dir := realDir(t)
		path := filepath.Join(dir, "big.json")
		existing := `{"slot":"x"}`
		mustWriteFile(t, path, []byte(existing), 0o600)
		tg := target(runnerproto.TargetYAMLScalar, path, "slot")
		_, err := Write(tg, newValue(c.Value(1)+strings.Repeat("a", maxYAMLBytes)), uids, gids, k)
		wantErr(t, err, ErrWrite, "oversize JSON output")
		assertNoYAMLWriteLeak(t, err, c)
		if got := string(mustReadFile(t, path)); got != existing {
			t.Fatal("oversize JSON output modified file")
		}
	})

	t.Run("sentinel-collision-refused", func(t *testing.T) {
		orig := randomYAMLSentinel
		defer func() { randomYAMLSentinel = orig }()
		fixed := strings.Repeat("ab", 32)
		randomYAMLSentinel = func() (string, error) { return fixed, nil }
		c := canary.New()

		for name, existing := range map[string]string{
			"comment-unquoted": "# sentinel " + fixed + "\nslot: \"old\"\n",
			"scalar-quoted":    "note: \"" + fixed + "\"\nslot: \"old\"\n",
			// YAML escape \x61 decodes to 'a', so existing does not contain raw
			// sentinel bytes, while yaml.NewEncoder re-emits the decoded string
			// as a double-quoted sentinel — isolating bytes.Count(...) != 1.
			"scalar-yaml-escaped": "note: \"\\x61" + fixed[1:] + "\"\nslot: \"old\"\n",
		} {
			t.Run(name, func(t *testing.T) {
				dir := realDir(t)
				path := filepath.Join(dir, "config.yaml")
				mustWriteFile(t, path, []byte(existing), 0o600)
				tg := target(runnerproto.TargetYAMLScalar, path, "slot")
				_, err := Write(tg, newValue(c.Value(1)), uids, gids, k)
				wantErr(t, err, ErrWrite, "sentinel collision")
				assertNoYAMLWriteLeak(t, err, c)
				if got := string(mustReadFile(t, path)); got != existing {
					t.Fatal("sentinel collision modified file")
				}
			})
		}

		t.Run("short-sentinel", func(t *testing.T) {
			randomYAMLSentinel = func() (string, error) { return "short", nil }
			dir := realDir(t)
			path := filepath.Join(dir, "config.yaml")
			existing := "slot: \"old\"\n"
			mustWriteFile(t, path, []byte(existing), 0o600)
			tg := target(runnerproto.TargetYAMLScalar, path, "slot")
			_, err := Write(tg, newValue(c.Value(1)), uids, gids, k)
			wantErr(t, err, ErrWrite, "short sentinel")
			assertNoYAMLWriteLeak(t, err, c)
			if got := string(mustReadFile(t, path)); got != existing {
				t.Fatal("short sentinel modified file")
			}
		})
	})

	t.Run("symlink-target-refused", func(t *testing.T) {
		dir := realDir(t)
		realPath := filepath.Join(dir, "real.yaml")
		linkPath := filepath.Join(dir, "link.yaml")
		existing := "slot: \"old\"\n"
		mustWriteFile(t, realPath, []byte(existing), 0o600)
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatal(err)
		}
		tg := target(runnerproto.TargetYAMLScalar, linkPath, "slot")
		_, err := Write(tg, newValue("new"), uids, gids, k)
		wantErr(t, err, ErrPolicy, "symlink YAML target")
		if got := string(mustReadFile(t, realPath)); got != existing {
			t.Fatal("symlink write modified real target")
		}
	})

	t.Run("agent-writable-parent-refused", func(t *testing.T) {
		dir := realDir(t)
		sub := filepath.Join(dir, "open")
		if err := os.Mkdir(sub, 0o777); err != nil { //nolint:gosec // G301: deliberately world-writable parent fixture
			t.Fatal(err)
		}
		if err := os.Chmod(sub, 0o777); err != nil { //nolint:gosec // G302: deliberately world-writable parent fixture
			t.Fatal(err)
		}
		path := filepath.Join(sub, "config.yaml")
		existing := "slot: \"old\"\n"
		mustWriteFile(t, path, []byte(existing), 0o600)
		tg := target(runnerproto.TargetYAMLScalar, path, "slot")
		_, err := Write(tg, newValue("new"), uids, gids, k)
		wantErr(t, err, ErrPolicy, "world-writable parent directory")
		if got := string(mustReadFile(t, path)); got != existing {
			t.Fatal("agent-writable parent modified file")
		}
	})

	t.Run("agent-writable-file-refused", func(t *testing.T) {
		dir := realDir(t)
		path := filepath.Join(dir, "config.yaml")
		existing := "slot: \"old\"\n"
		mustWriteFile(t, path, []byte(existing), 0o666)
		if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // G302: deliberately world-writable target fixture
			t.Fatal(err)
		}
		tg := target(runnerproto.TargetYAMLScalar, path, "slot")
		_, err := Write(tg, newValue("new"), uids, gids, k)
		wantErr(t, err, ErrPolicy, "world-writable YAML target file")
		if got := string(mustReadFile(t, path)); got != existing {
			t.Fatal("agent-writable file was modified")
		}
	})

	t.Run("hardlink-file-refused", func(t *testing.T) {
		dir := realDir(t)
		path := filepath.Join(dir, "config.yaml")
		other := filepath.Join(dir, "alias.yaml")
		existing := "slot: \"old\"\n"
		mustWriteFile(t, path, []byte(existing), 0o600)
		if err := os.Link(path, other); err != nil {
			t.Fatal(err)
		}
		tg := target(runnerproto.TargetYAMLScalar, path, "slot")
		_, err := Write(tg, newValue("new"), uids, gids, k)
		wantErr(t, err, ErrPolicy, "hardlinked YAML target")
		if got := string(mustReadFile(t, path)); got != existing {
			t.Fatal("hardlinked file was modified")
		}
	})
}
