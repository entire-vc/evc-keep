package runnerproto

import (
	"encoding/json"
	"strings"
	"testing"
)

const selectorField = "agents[name=alpha].mesh_agent_key"

// A yaml-scalar field may select one list element by a string member; the
// field stays one exact string on the wire, in policy grants and findings.
func TestYAMLSelectorFieldIsExactOnEverySurface(t *testing.T) {
	j := adoptJob(t)
	j.Target.Field = selectorField
	p := testPolicy()
	p.Targets = []TargetRule{{Kind: TargetYAMLScalar, PathPrefixes: []string{"/etc/keep"}, Fields: []string{selectorField}}}
	p.AdoptionTargets = []AdoptionTarget{{Path: j.Target.Path, Field: selectorField}}
	if err := p.Validate(); err != nil {
		t.Fatalf("selector policy refused: %v", err)
	}
	if err := Check(j, p); err != nil {
		t.Fatalf("exact selector grant refused: %v", err)
	}
	b, err := EncodeJob(j)
	if err != nil {
		t.Fatal("encode selector adoption")
	}
	if got, err := DecodeJob(b); err != nil || got.Target != j.Target {
		t.Fatal("selector field changed on the wire")
	}
	for _, neighbour := range []string{"agents[name=beta].mesh_agent_key", "agents[name=alpha.x].mesh_agent_key", "agents.mesh_agent_key", "agents[id=alpha].mesh_agent_key"} {
		other := j
		other.Target.Field = neighbour
		if Check(other, p) == nil {
			t.Fatalf("grant for %q covered %q", selectorField, neighbour)
		}
	}
	d := goodDiscovery()
	d.Roots[0].Rules[0] = DiscoveryRule{Kind: string(TargetYAMLScalar), Glob: "*.json", Names: []string{selectorField, "agents[name=beta].mesh_agent_key"}}
	if err := policyWith(d).Validate(); err != nil {
		t.Fatalf("selector discovery names refused: %v", err)
	}
	f := goodFinding()
	f.Path, f.Name = "/srv/app/agents.json", selectorField
	raw, _ := json.Marshal(DiscoverResult{OK: true, Findings: []DiscoverFinding{f}})
	if got, err := DecodeDiscoverResult(raw); err != nil || got.Findings[0].Name != selectorField {
		t.Fatal("selector finding refused or changed")
	}
}

func TestYAMLSelectorGrammarRefusals(t *testing.T) {
	bad := []string{
		"agents[0].key", "agents[*].key", "agents[].key", "agents[name=].key", "agents[=a].key",
		"agents[name].key", "agents[name=a][id=b].key", "agents[name=[a]].key", "agents[name=a/b].key",
		"agents[name=a b].key", "agents[name=a*].key", "agents[name=a]key", "agents[name=a", "agents[name=a].",
		"[name=a].key", "agents[name=" + strings.Repeat("v", 65) + "].key",
		strings.Repeat("a[b=c].", 16) + "a",
	}
	for _, field := range bad {
		j := adoptJob(t)
		j.Target.Field = field
		if j.Validate() == nil {
			t.Errorf("job accepted %q", field)
		}
		d := goodDiscovery()
		d.Roots[0].Rules[0] = DiscoveryRule{Kind: string(TargetYAMLScalar), Glob: "*.json", Names: []string{field}}
		if policyWith(d).Validate() == nil {
			t.Errorf("discovery policy accepted %q", field)
		}
		f := goodFinding()
		f.Name = field
		raw, _ := json.Marshal(DiscoverResult{OK: true, Findings: []DiscoverFinding{f}})
		if _, err := DecodeDiscoverResult(raw); err == nil && !nameRe.MatchString(field) {
			t.Errorf("finding accepted %q", field)
		}
	}
	j := adoptJob(t)
	j.Target.Field = "a[b=" + strings.Repeat("v", 64) + "]." + strings.Repeat("c", 256-70)
	if len(j.Target.Field) != 256 || j.Validate() != nil {
		t.Fatal("selector at both limits refused")
	}
	j.Target.Field += "c"
	if j.Validate() == nil {
		t.Fatal("selector field over 256 bytes accepted")
	}
}

// The selector belongs to yaml-scalar only: mcp-config builds JSON paths and
// keeps the plain dotted key.
func TestMCPConfigRefusesYAMLSelector(t *testing.T) {
	j := deployJob(t)
	j.Target.Kind, j.Target.Field = TargetMCPConfig, "mcpServers[name=x].env.K"
	if j.Validate() == nil {
		t.Fatal("mcp-config accepted a list selector")
	}
	p := testPolicy()
	p.Targets = []TargetRule{{Kind: TargetMCPConfig, PathPrefixes: []string{"/etc/keep"}, Fields: []string{"mcpServers.x[name=y].env.API_KEY"}}}
	if p.Validate() == nil {
		t.Fatal("mcp-config policy accepted a list selector")
	}
}
