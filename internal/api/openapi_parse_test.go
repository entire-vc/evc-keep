package api

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// This file makes sure api/openapi.yaml is a real YAML document. The
// route-table cross-check in openapi_test.go reads the file line by line on
// purpose, so it stays green on a file no YAML parser accepts — which is how
// unquoted descriptions like {description: Body is not exactly {mode}} got
// in. Here the file goes through a strict parser, and flow mappings ("{...}"
// on one line) are held to the stricter reading libyaml applies, since
// clients and tooling built on it must load the same file.

// checkOpenAPIDocument parses doc strictly and reports every problem found:
//   - a YAML syntax error or a duplicate key (map decoding rejects both);
//   - a root that is not a mapping, or lacks the "openapi" or "paths" keys;
//   - inside a flow mapping, a key with no value — a plain scalar containing
//     "," is split there, so {description: a, b} silently becomes
//     {description: a, b: null};
//   - inside a flow collection, a plain scalar containing ":" — yaml.v3
//     accepts {description: role restart:poll}, libyaml rejects it.
func checkOpenAPIDocument(doc []byte) []string {
	if len(bytes.TrimSpace(doc)) == 0 {
		return []string{"document is empty"}
	}

	var root map[string]any
	if err := yaml.Unmarshal(doc, &root); err != nil {
		return []string{fmt.Sprintf("strict YAML parse: %v", err)}
	}
	if root == nil {
		return []string{"root is not a mapping"}
	}
	var problems []string
	for _, key := range []string{"openapi", "paths"} {
		if _, ok := root[key]; !ok {
			problems = append(problems, fmt.Sprintf("root mapping has no %q key", key))
		}
	}
	if paths, ok := root["paths"]; ok {
		if _, isMap := paths.(map[string]any); !isMap {
			problems = append(problems, `"paths" is not a mapping`)
		}
	}

	var node yaml.Node
	if err := yaml.Unmarshal(doc, &node); err != nil {
		return append(problems, fmt.Sprintf("strict YAML parse (node tree): %v", err))
	}
	return append(problems, flowScalarProblems(&node)...)
}

// flowScalarProblems walks the node tree and reports the flow-context scalars
// checkOpenAPIDocument's doc describes. Only a flow collection's own children
// need checking: a block collection cannot sit inside a flow one, and a
// nested flow collection carries the flow style itself.
func flowScalarProblems(n *yaml.Node) []string {
	var problems []string
	flow := n.Style&yaml.FlowStyle != 0
	if n.Kind == yaml.MappingNode && flow {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind == yaml.ScalarNode && v.Tag == "!!null" && v.Value == "" {
				problems = append(problems, fmt.Sprintf("line %d: flow-mapping key %q has no value (an unquoted \",\" split a scalar?)", k.Line, k.Value))
			}
		}
	}
	for _, c := range n.Content {
		if c.Kind == yaml.ScalarNode && flow && c.Style == 0 && strings.Contains(c.Value, ":") {
			problems = append(problems, fmt.Sprintf("line %d: plain scalar %q in a flow collection contains \":\" — quote it", c.Line, c.Value))
		}
		problems = append(problems, flowScalarProblems(c)...)
	}
	return problems
}

func TestOpenAPIDocumentParses(t *testing.T) {
	doc, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatalf("read api/openapi.yaml: %v", err)
	}
	for _, problem := range checkOpenAPIDocument(doc) {
		t.Error("api/openapi.yaml: " + problem)
	}
}

// TestOpenAPIDocumentParses_RedRun is this guard's own proof that it can
// fail: every class of broken document it exists for must be reported, and a
// well-formed one must not.
func TestOpenAPIDocumentParses_RedRun(t *testing.T) {
	// The positive control also holds the look-alikes each check must let
	// through: an explicit null and an empty string in a flow mapping, and a
	// plain scalar with ":" in block context, where every parser accepts it.
	const good = "openapi: 3.1.0\npaths:\n  /healthz:\n    get:\n      summary: needs role restart:poll\n      responses:\n        '200': {description: \"Ready: yes, {ok}\", x-a: ~, x-b: \"\"}\n"
	if problems := checkOpenAPIDocument([]byte(good)); len(problems) != 0 {
		t.Fatalf("well-formed document reported as broken (positive control): %v", problems)
	}

	cases := []struct {
		name, doc, want string
	}{
		{"braces in a flow scalar", strings.Replace(good, `"Ready: yes, {ok}"`, "Body is not exactly {mode}", 1), "strict YAML parse"},
		{"colon in a flow scalar", strings.Replace(good, `"Ready: yes, {ok}"`, "role restart:poll", 1), `contains ":"`},
		{"comma in a flow scalar", strings.Replace(good, `"Ready: yes, {ok}"`, "Unknown, foreign", 1), `"foreign" has no value`},
		{"duplicate key", good + "paths: {}\n", "strict YAML parse"},
		{"no paths", "openapi: 3.1.0\ncomponents: {}\n", `no "paths" key`},
		{"no openapi", "paths: {}\n", `no "openapi" key`},
		{"paths not a mapping", "openapi: 3.1.0\npaths: [a]\n", `"paths" is not a mapping`},
		{"scalar root", "just a string\n", "strict YAML parse"},
		{"null root", "~\n", "root is not a mapping"},
		{"empty", "\n  \n", "document is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := checkOpenAPIDocument([]byte(tc.doc))
			joined := strings.Join(problems, "\n")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("broken document not reported as %q; got %q", tc.want, joined)
			}
		})
	}
}
