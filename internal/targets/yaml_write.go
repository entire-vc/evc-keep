//go:build unix

package targets

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"

	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"go.yaml.in/yaml/v3"
)

// yamlScalarHandler updates one pre-existing string scalar inside an existing
// YAML or JSON carrier file. It never creates files, keys or list elements,
// preserves JSON format for JSON inputs (so JSON-only consumers keep parsing
// byte-valid JSON with untouched siblings), and keeps new secret bytes out of
// Go strings and out of yaml.v3 by replacing a random sentinel in raw bytes.
type yamlScalarHandler struct{}

func (yamlScalarHandler) foldsExisting() bool { return true }

// randomYAMLSentinel generates a 32-byte random hex sentinel (64 ASCII hex
// characters) used in the YAML template substitution path. Behind a var seam
// so tests can exercise sentinel-collision and length refusals.
var randomYAMLSentinel = func() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (yamlScalarHandler) build(existing []byte, exists bool, t runnerproto.Target, v secret.Value) ([]byte, error) {
	if !exists {
		return nil, writeFailed("YAML target file does not exist")
	}
	segs, ok := parseYAMLField(t.Field)
	if !ok {
		return nil, writeFailed("unsupported YAML field")
	}

	val := bytesOf(v)
	defer wipe(val)
	if !utf8.Valid(val) {
		return nil, denied("value is not valid UTF-8; a YAML scalar cannot hold it byte for byte")
	}
	if bytes.IndexByte(val, 0) >= 0 {
		return nil, denied("value contains a NUL byte; a YAML scalar cannot hold it")
	}

	// Parse and validate the entire document uniformly through parseYAML +
	// yamlScalarNode before branching on JSON vs YAML. This enforces size,
	// depth, node count, duplicate-key, anchor/alias/merge/tag/complex-key,
	// selector-uniqueness, mapping-element, string-leaf and YAML 1.1 boolean
	// ambiguity guards identically for both formats.
	doc, err := parseYAML(existing)
	if err != nil {
		return nil, err
	}
	leaf, found, err := yamlScalarNode(doc, t.Field)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, writeFailed("YAML field does not exist")
	}

	if json.Valid(existing) {
		return buildYAMLJSON(existing, segs, val)
	}
	return buildYAMLSentinel(existing, doc, leaf, val)
}

func (yamlScalarHandler) readBack(content []byte, t runnerproto.Target) (secret.Value, error) {
	v, found, err := readYAMLScalar(content, t.Field)
	if err != nil {
		return secret.Value{}, err
	}
	if !found {
		return secret.Value{}, writeFailed("YAML field not found after write")
	}
	return v, nil
}

// buildYAMLJSON updates only the selected JSON string scalar inside existing,
// preserving all other keys, array elements and formatting byte-for-byte via
// json.RawMessage span location and jsonQuoteBytes. Neither the new value nor
// neighbouring secret values are converted to Go strings, and every buffer
// this function allocates is wiped. The json.Decoder that locates the leaf
// keeps its own growing copy of existing (neighbours and the old value, never
// the new one), which is out of reach.
func buildYAMLJSON(existing []byte, segs []yamlSeg, val []byte) ([]byte, error) {
	leafStart, leafEnd, err := locateJSONLeaf(existing, segs)
	if err != nil {
		return nil, err
	}
	leafRaw := existing[leafStart:leafEnd]
	if len(leafRaw) < 2 || leafRaw[0] != '"' || leafRaw[len(leafRaw)-1] != '"' || !json.Valid(leafRaw) {
		return nil, writeFailed("JSON field is not a string scalar")
	}

	quoted := jsonQuoteYAMLSafe(val)
	defer wipe(quoted)

	outLen := leafStart + len(quoted) + (len(existing) - leafEnd)
	if outLen > maxYAMLBytes {
		return nil, writeFailed("YAML target exceeds size limit")
	}
	out := make([]byte, 0, outLen)
	out = append(out, existing[:leafStart]...)
	out = append(out, quoted...)
	out = append(out, existing[leafEnd:]...)
	if !json.Valid(out) {
		wipe(out)
		return nil, writeFailed("encode JSON failed")
	}
	return out, nil
}

// buildYAMLSentinel replaces the target scalar node with a unique random
// 32-byte hex sentinel, serializes the YAML node tree to template bytes so
// yaml.v3 preserves comments, key order and sibling fields without ever seeing
// a byte of the new value, and splices the YAML double-quoted bytes of val in
// place of the quoted sentinel.
func buildYAMLSentinel(existing []byte, doc *yaml.Node, leaf *yaml.Node, val []byte) ([]byte, error) {
	sentinel, err := randomYAMLSentinel()
	if err != nil || len(sentinel) != 64 || bytes.Contains(existing, []byte(sentinel)) {
		return nil, writeFailed("generate YAML placeholder failed")
	}

	leaf.Kind = yaml.ScalarNode
	leaf.Tag = "!!str"
	leaf.Style = yaml.DoubleQuotedStyle
	leaf.Value = sentinel

	// The template carries every neighbour value of the document and is
	// re-indented, so it can outgrow any reservation made from len(existing).
	// yamlTemplateBuffer wipes each array it outgrows, and the final one is
	// wiped by a defer registered before Encode, so a panic yaml.v3 re-raises
	// does not skip it. What stays out of reach is yaml.v3's own: the
	// neighbour strings of the parsed doc, the []byte copy the encoder makes
	// of each scalar and comment, and its fixed 128-byte staging buffer, as on
	// the read path. None of them ever holds a byte of val: the leaf carries
	// the placeholder.
	tmpl := &yamlTemplateBuffer{b: make([]byte, 0, len(existing)+256)}
	defer func() { wipe(tmpl.b) }()
	enc := yaml.NewEncoder(tmpl)
	enc.SetIndent(2)
	encErr := enc.Encode(doc)
	closeErr := enc.Close()
	template := tmpl.b
	if encErr != nil || closeErr != nil {
		return nil, writeFailed("encode YAML failed")
	}

	quotedSentinel := make([]byte, 0, len(sentinel)+2)
	quotedSentinel = append(quotedSentinel, '"')
	quotedSentinel = append(quotedSentinel, sentinel...)
	quotedSentinel = append(quotedSentinel, '"')
	if bytes.Count(template, quotedSentinel) != 1 {
		return nil, writeFailed("YAML placeholder count mismatch")
	}

	quotedVal := yamlDoubleQuoteBytes(val)
	defer wipe(quotedVal)

	idx := bytes.Index(template, quotedSentinel)
	outLen := len(template) - len(quotedSentinel) + len(quotedVal)
	if outLen > maxYAMLBytes {
		return nil, writeFailed("YAML target exceeds size limit")
	}
	out := make([]byte, 0, outLen)
	out = append(out, template[:idx]...)
	out = append(out, quotedVal...)
	out = append(out, template[idx+len(quotedSentinel):]...)
	return out, nil
}

// yamlTemplateBuffer is the io.Writer the YAML encoder writes the template
// into. When a write does not fit, the content moves to a larger array and
// the old one is wiped before it is dropped; bytes.Buffer, or a bare append,
// would hand every outgrown copy of the document to the garbage collector
// unwiped. Bytes past len(b) are never written, so wiping b is enough.
type yamlTemplateBuffer struct{ b []byte }

func (w *yamlTemplateBuffer) Write(p []byte) (int, error) {
	if need := len(w.b) + len(p); need > cap(w.b) {
		grown := make([]byte, len(w.b), max(2*cap(w.b), need))
		copy(grown, w.b)
		wipe(w.b)
		w.b = grown
	}
	w.b = append(w.b, p...)
	return len(p), nil
}

// locateJSONLeaf walks src along segs (supporting both dotted object keys and
// [name=value] array selectors) and returns the exact byte range [start, end)
// of the selected JSON leaf value inside src.
func locateJSONLeaf(src []byte, segs []yamlSeg) (int, int, error) {
	curStart, curEnd := 0, len(src)
	for _, seg := range segs {
		valStart, valEnd, err := locateJSONMember(src, curStart, curEnd, seg.key)
		if err != nil {
			return 0, 0, err
		}
		if seg.pick {
			elStart, elEnd, err := locateJSONArrayElement(src, valStart, valEnd, seg.matchKey, seg.matchVal)
			if err != nil {
				return 0, 0, err
			}
			curStart, curEnd = elStart, elEnd
			continue
		}
		curStart, curEnd = valStart, valEnd
	}
	return curStart, curEnd, nil
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func locateJSONMember(src []byte, objStart, objEnd int, key string) (int, int, error) {
	obj := src[objStart:objEnd]
	dec := json.NewDecoder(bytes.NewReader(obj))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return 0, 0, writeFailed("JSON field path is not an object")
	}
	var hitStart, hitEnd int
	matches := 0
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return 0, 0, writeFailed("invalid JSON object")
		}
		k, ok := kTok.(string)
		if !ok {
			return 0, 0, writeFailed("invalid JSON object")
		}
		afterKey := int(dec.InputOffset())
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			wipe(raw)
			return 0, 0, writeFailed("invalid JSON object")
		}
		afterVal := int(dec.InputOffset())
		p := skipJSONSpace(obj, afterKey)
		if p >= len(obj) || obj[p] != ':' {
			wipe(raw)
			return 0, 0, writeFailed("invalid JSON object")
		}
		p = skipJSONSpace(obj, p+1)
		valStart := objStart + p
		valEnd := valStart + len(raw)
		validSpan := valEnd <= objStart+afterVal && valEnd <= objEnd && bytes.Equal(src[valStart:valEnd], raw)
		wipe(raw)
		if !validSpan {
			return 0, 0, writeFailed("invalid JSON object")
		}
		if k == key {
			hitStart, hitEnd = valStart, valEnd
			matches++
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return 0, 0, writeFailed("invalid JSON object")
	}
	if matches == 0 {
		return 0, 0, writeFailed("YAML field does not exist")
	}
	if matches > 1 {
		return 0, 0, writeFailed("duplicate JSON object key")
	}
	return hitStart, hitEnd, nil
}

func locateJSONArrayElement(src []byte, arrStart, arrEnd int, matchKey, matchVal string) (int, int, error) {
	arr := src[arrStart:arrEnd]
	dec := json.NewDecoder(bytes.NewReader(arr))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return 0, 0, writeFailed("YAML field path is not a sequence")
	}
	var hitStart, hitEnd int
	matches := 0
	first := true
	for dec.More() {
		beforeEl := int(dec.InputOffset())
		var elRaw json.RawMessage
		if err := dec.Decode(&elRaw); err != nil {
			wipe(elRaw)
			return 0, 0, writeFailed("invalid JSON array")
		}
		afterEl := int(dec.InputOffset())
		p := skipJSONSpace(arr, beforeEl)
		if !first {
			if p >= len(arr) || arr[p] != ',' {
				wipe(elRaw)
				return 0, 0, writeFailed("invalid JSON array")
			}
			p = skipJSONSpace(arr, p+1)
		}
		first = false
		elStart := arrStart + p
		elEnd := elStart + len(elRaw)
		validSpan := elEnd <= arrStart+afterEl && elEnd <= arrEnd && bytes.Equal(src[elStart:elEnd], elRaw)
		if !validSpan {
			wipe(elRaw)
			return 0, 0, writeFailed("invalid JSON array")
		}
		matched, merr := jsonObjectMatchesSelector(elRaw, matchKey, matchVal)
		wipe(elRaw)
		if merr != nil {
			return 0, 0, merr
		}
		if matched {
			hitStart, hitEnd = elStart, elEnd
			matches++
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim(']') {
		return 0, 0, writeFailed("invalid JSON array")
	}
	if matches == 0 {
		return 0, 0, writeFailed("YAML field does not exist")
	}
	if matches > 1 {
		return 0, 0, writeFailed("YAML selector matches more than one element")
	}
	return hitStart, hitEnd, nil
}

func jsonObjectMatchesSelector(elRaw []byte, matchKey, matchVal string) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(elRaw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return false, writeFailed("YAML sequence element is not a mapping")
	}
	matched := false
	seenKey := false
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return false, writeFailed("invalid JSON object")
		}
		k, ok := kTok.(string)
		if !ok {
			return false, writeFailed("invalid JSON object")
		}
		var valRaw json.RawMessage
		if err := dec.Decode(&valRaw); err != nil {
			wipe(valRaw)
			return false, writeFailed("invalid JSON object")
		}
		if k != matchKey {
			wipe(valRaw)
			continue
		}
		if seenKey {
			wipe(valRaw)
			return false, writeFailed("duplicate JSON object key")
		}
		seenKey = true
		if len(valRaw) < 2 || valRaw[0] != '"' || valRaw[len(valRaw)-1] != '"' {
			wipe(valRaw)
			return false, writeFailed("YAML selector member is not a string scalar")
		}
		var s string
		uerr := json.Unmarshal(valRaw, &s)
		wipe(valRaw)
		if uerr != nil {
			return false, writeFailed("YAML selector member is not a string scalar")
		}
		if s == matchVal {
			matched = true
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return false, writeFailed("invalid JSON object")
	}
	return matched, nil
}

func needsYAMLUnicodeEscape(r rune) bool {
	return (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || r == 0xfeff || r == 0xfffe || r == 0xffff
}

func appendUnicodeEscape4(dst []byte, r rune) []byte {
	return append(dst,
		'\\', 'u',
		hexDigits[(r>>12)&0xF],
		hexDigits[(r>>8)&0xF],
		hexDigits[(r>>4)&0xF],
		hexDigits[r&0xF],
	)
}

// jsonQuoteYAMLSafe encodes val via jsonQuoteBytes and escapes any DEL, C1
// control, Unicode line separator, BOM or non-character (U+FFFE/U+FFFF) as
// \uXXXX so the resulting literal is valid RFC 8259 JSON and round-trips
// losslessly through yaml.v3. The output slice is pre-sized to its exact final
// length so append never reallocates and abandons an unwiped prefix copy.
func jsonQuoteYAMLSafe(val []byte) []byte {
	raw := jsonQuoteBytes(val)
	extraBytes := 0
	for i := 0; i < len(raw); {
		if raw[i] < 0x80 {
			if raw[i] == 0x7f {
				extraBytes += 6 - 1
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(raw[i:])
		if needsYAMLUnicodeEscape(r) {
			extraBytes += 6 - size
		}
		i += size
	}
	if extraBytes == 0 {
		return raw
	}
	defer wipe(raw)
	out := make([]byte, 0, len(raw)+extraBytes)
	for i := 0; i < len(raw); {
		if raw[i] < 0x80 {
			if raw[i] == 0x7f {
				out = appendUnicodeEscape4(out, 0x7f)
			} else {
				out = append(out, raw[i])
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(raw[i:])
		if needsYAMLUnicodeEscape(r) {
			out = appendUnicodeEscape4(out, r)
		} else {
			out = append(out, raw[i:i+size]...)
		}
		i += size
	}
	return out
}

// yamlDoubleQuoteBytes encodes val as a YAML 1.2 double-quoted scalar without
// ever converting val to a Go string. The output slice is pre-sized to its
// exact encoded length so append never reallocates an unwiped prefix copy.
func yamlDoubleQuoteBytes(val []byte) []byte {
	exactLen := 2
	for i := 0; i < len(val); {
		c := val[i]
		if c < 0x80 {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t' || c == '\b' || c == '\f':
				exactLen += 2
			case c < 0x20 || c == 0x7f:
				exactLen += 6
			default:
				exactLen++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(val[i:])
		if needsYAMLUnicodeEscape(r) {
			exactLen += 6
		} else {
			exactLen += size
		}
		i += size
	}

	out := make([]byte, 0, exactLen)
	out = append(out, '"')
	for i := 0; i < len(val); {
		c := val[i]
		if c < 0x80 {
			switch {
			case c == '"' || c == '\\':
				out = append(out, '\\', c)
			case c == '\n':
				out = append(out, '\\', 'n')
			case c == '\r':
				out = append(out, '\\', 'r')
			case c == '\t':
				out = append(out, '\\', 't')
			case c == '\b':
				out = append(out, '\\', 'b')
			case c == '\f':
				out = append(out, '\\', 'f')
			case c < 0x20 || c == 0x7f:
				out = appendUnicodeEscape4(out, rune(c))
			default:
				out = append(out, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(val[i:])
		if needsYAMLUnicodeEscape(r) {
			out = appendUnicodeEscape4(out, r)
		} else {
			out = append(out, val[i:i+size]...)
		}
		i += size
	}
	out = append(out, '"')
	return out
}
