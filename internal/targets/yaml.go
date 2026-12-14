//go:build unix

package targets

import (
	"bytes"
	"io"
	"strings"

	"github.com/entire-vc/evc-keep/pkg/fingerprint"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"go.yaml.in/yaml/v3"
)

const (
	maxYAMLBytes = 1 << 20
	maxYAMLDepth = 32
	maxYAMLNodes = 16384
)

// YAMLObservation contains only policy-supplied metadata and a keyed digest.
type YAMLObservation struct {
	Field       string
	Fingerprint string
	Length      int
}

// FingerprintYAML reads exact, policy-supplied fields using the same bounded
// reader as target observation. It never returns file-supplied names or values.
// A malformed document or an unsupported selected value fails the whole read.
func FingerprintYAML(content []byte, fields []string, key fingerprint.Key) ([]YAMLObservation, error) {
	if len(fields) == 0 || len(fields) > 256 {
		return nil, writeFailed("unsupported YAML fields")
	}
	seen := map[string]bool{}
	for _, field := range fields {
		if !yamlField(field) || seen[field] {
			return nil, writeFailed("unsupported YAML field")
		}
		seen[field] = true
	}
	doc, err := parseYAML(content)
	if err != nil {
		return nil, err
	}
	out := []YAMLObservation{}
	for _, field := range fields {
		v, found, err := yamlScalar(doc, field)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		length := v.Len()
		fp, err := computeFingerprint(key, v)
		v.Wipe()
		if err != nil {
			return nil, writeFailed("YAML fingerprint failed")
		}
		out = append(out, YAMLObservation{Field: field, Fingerprint: fp, Length: length})
	}
	return out, nil
}

func readYAMLScalar(content []byte, field string) (secret.Value, bool, error) {
	if !yamlField(field) {
		return secret.Value{}, false, writeFailed("unsupported YAML field")
	}
	doc, err := parseYAML(content)
	if err != nil {
		return secret.Value{}, false, err
	}
	return yamlScalar(doc, field)
}

func parseYAML(content []byte) (*yaml.Node, error) {
	if len(content) > maxYAMLBytes {
		return nil, writeFailed("unsupported YAML size")
	}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(content))
	if dec.Decode(&doc) != nil {
		// Never wrap parser diagnostics: they can contain values, keys,
		// alias names or excerpts from a neighbouring secret.
		return nil, writeFailed("invalid YAML document")
	}
	var extra yaml.Node
	if dec.Decode(&extra) != io.EOF || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || !safeYAML(&doc) {
		return nil, writeFailed("unsupported or ambiguous YAML document")
	}
	return &doc, nil
}

func yamlScalar(doc *yaml.Node, field string) (secret.Value, bool, error) {
	n, found, err := yamlScalarNode(doc, field)
	if err != nil || !found {
		return secret.Value{}, false, err
	}
	// Like encoding/json, the YAML decoder owns immutable string copies.
	// They stay inside this zone and become collectible with the node tree;
	// only our owned byte copy and secret.Value can be explicitly wiped.
	raw := []byte(n.Value)
	defer wipe(raw)
	return secret.New(raw), true, nil
}

func yamlScalarNode(doc *yaml.Node, field string) (*yaml.Node, bool, error) {
	segs, ok := parseYAMLField(field)
	if !ok {
		return nil, false, writeFailed("unsupported YAML field")
	}
	n := doc.Content[0]
	for _, seg := range segs {
		if n.Kind != yaml.MappingNode {
			return nil, false, writeFailed("YAML field path is not a mapping")
		}
		hit := yamlMember(n, seg.key)
		if hit == nil {
			return nil, false, nil
		}
		if seg.pick {
			el, err := yamlPick(hit, seg)
			if err != nil || el == nil {
				return nil, false, err
			}
			hit = el
		}
		n = hit
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return nil, false, writeFailed("YAML field is not a string scalar")
	}
	if !yamlString(n) {
		return nil, false, writeFailed("ambiguous YAML string scalar")
	}
	return n, true, nil
}

// yamlMember returns the value of key in mapping m, or nil. safeYAML has
// already refused a mapping with a repeated key.
func yamlMember(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// yamlPick returns the one element of seq, a sequence of mappings, whose
// string member seg.matchKey equals seg.matchVal; nil when none does. Like
// the JSON locator (parseSelectors), more than one match is refused rather
// than resolved by order. Stricter than it, an element that is not a mapping
// or a member that is not a string is refused, not skipped: a consumer may
// read such a list differently. An element without the member is no match.
// Refusals name no element, member or value.
func yamlPick(seq *yaml.Node, seg yamlSeg) (*yaml.Node, error) {
	if seq.Kind != yaml.SequenceNode {
		return nil, writeFailed("YAML field path is not a sequence")
	}
	var hit *yaml.Node
	matches := 0
	for _, el := range seq.Content {
		if el.Kind != yaml.MappingNode {
			return nil, writeFailed("YAML sequence element is not a mapping")
		}
		m := yamlMember(el, seg.matchKey)
		if m == nil {
			continue
		}
		if !yamlString(m) {
			return nil, writeFailed("YAML selector member is not a string scalar")
		}
		if m.Value == seg.matchVal {
			if hit == nil {
				hit = el
			}
			matches++
		}
	}
	if matches > 1 {
		return nil, writeFailed("YAML selector matches more than one element")
	}
	return hit, nil
}

// yamlString reports whether n is a string scalar every YAML consumer reads
// as a string.
func yamlString(n *yaml.Node) bool {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return false
	}
	// YAML 1.1 consumers may resolve these plain strings as booleans. Require
	// quotes rather than attest a value whose interpretation is ambiguous.
	if n.Style == 0 {
		switch strings.ToLower(n.Value) {
		case "y", "n", "yes", "no", "on", "off":
			return false
		}
	}
	return true
}

// yamlSeg is one parsed segment of a yaml-scalar field.
type yamlSeg struct {
	key                string
	pick               bool
	matchKey, matchVal string
}

// yamlField reports whether field is a valid yaml-scalar field.
func yamlField(field string) bool {
	_, ok := parseYAMLField(field)
	return ok
}

// parseYAMLField reads the grammar of runnerproto's yaml-scalar field: 1 to
// 16 dot-separated segments, at most 256 bytes; a segment is a key of
// [A-Za-z0-9_-] and optionally one [name=value] selector, name of the same
// alphabet, value of [A-Za-z0-9_.-] and 1 to 64 bytes. The value may contain
// dots, so the field is scanned, not split.
func parseYAMLField(field string) ([]yamlSeg, bool) {
	if field == "" || len(field) > 256 {
		return nil, false
	}
	var out []yamlSeg
	i := 0
	for {
		var seg yamlSeg
		seg.key, i = yamlRun(field, i, false)
		if seg.key == "" {
			return nil, false
		}
		if i < len(field) && field[i] == '[' {
			seg.matchKey, i = yamlRun(field, i+1, false)
			if seg.matchKey == "" || i >= len(field) || field[i] != '=' {
				return nil, false
			}
			seg.matchVal, i = yamlRun(field, i+1, true)
			if seg.matchVal == "" || len(seg.matchVal) > 64 || i >= len(field) || field[i] != ']' {
				return nil, false
			}
			seg.pick = true
			i++
		}
		out = append(out, seg)
		if len(out) > 16 {
			return nil, false
		}
		if i == len(field) {
			return out, true
		}
		if field[i] != '.' {
			return nil, false
		}
		i++
	}
}

// yamlRun returns the longest run of key characters (and dots, if dots)
// starting at i, and the index after it.
func yamlRun(s string, i int, dots bool) (string, int) {
	j := i
	for ; j < len(s); j++ {
		c := s[j]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		case c == '.' && dots:
		default:
			return s[i:j], j
		}
	}
	return s[i:j], j
}

// safeYAML checks the entire document, not just the selected branch. A
// duplicate or an alias elsewhere can change how a consumer interprets it.
// No decode into interface{} and no alias/merge resolution is performed.
func safeYAML(doc *yaml.Node) bool {
	type item struct {
		n     *yaml.Node
		depth int
	}
	stack := []item{{doc, 0}}
	count := 0
	for len(stack) != 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n := i.n
		count++
		if count > maxYAMLNodes || i.depth > maxYAMLDepth || n.Anchor != "" || n.Alias != nil || n.Style&yaml.TaggedStyle != 0 {
			return false
		}
		switch n.Kind {
		case yaml.DocumentNode:
			if n != doc || len(n.Content) != 1 {
				return false
			}
		case yaml.MappingNode:
			if n.Tag != "!!map" || len(n.Content)%2 != 0 {
				return false
			}
			seen := map[string]bool{}
			for j := 0; j < len(n.Content); j += 2 {
				k := n.Content[j]
				if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Value == "<<" || seen[k.Value] {
					return false
				}
				seen[k.Value] = true
			}
		case yaml.SequenceNode:
			if n.Tag != "!!seq" {
				return false
			}
		case yaml.ScalarNode:
			switch n.Tag {
			case "!!str", "!!null", "!!bool", "!!int", "!!float", "!!timestamp":
			default:
				return false
			}
		default:
			return false
		}
		if count+len(stack)+len(n.Content) > maxYAMLNodes {
			return false
		}
		for _, child := range n.Content {
			stack = append(stack, item{child, i.depth + 1})
		}
	}
	return true
}
