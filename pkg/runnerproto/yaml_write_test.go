package runnerproto

import (
	"errors"
	"testing"
)

func TestYAMLAllowWriteOptInContract(t *testing.T) {
	if !TargetYAMLScalar.SupportsAction(ActionDeploy) {
		t.Fatal("TargetYAMLScalar must support ActionDeploy")
	}
	if !TargetYAMLScalar.SupportsAction(ActionVerify) || !TargetYAMLScalar.SupportsAction(ActionAdopt) {
		t.Fatal("TargetYAMLScalar lost ActionVerify or ActionAdopt")
	}

	raw := []byte(`{
		"version": 1,
		"max_deploys_per_hour": 10,
		"agent_uids": [900],
		"agent_gids": [900],
		"targets": [{
			"kind": "yaml-scalar",
			"path_prefixes": ["/etc/keep"],
			"fields": ["agents[name=Alpha].mesh_agent_key"],
			"allow_write": true,
			"units": ["systemd:feeder.service"],
			"health": {"kind": "unit-active", "settle_seconds": 5}
		}]
	}`)
	p, err := ParseHostPolicy(raw)
	if err != nil {
		t.Fatalf("ParseHostPolicy with allow_write=true on yaml-scalar: %v", err)
	}

	j := deployJob(t)
	j.Target = Target{
		Kind:     TargetYAMLScalar,
		Path:     "/etc/keep/feeder-agents.json",
		Field:    "agents[name=Alpha].mesh_agent_key",
		Consumer: "systemd:feeder.service",
		Mode:     0o600,
		UID:      100,
		GID:      100,
	}
	if err := Check(j, p); err != nil {
		t.Fatalf("Check refused yaml-scalar deploy with allow_write=true: %v", err)
	}
	if h := ResolveHealth(p, j.Target); h.Kind != HealthKindUnitActive || h.SettleSeconds != 5 {
		t.Fatalf("ResolveHealth did not resolve allow_write rule health: %+v", h)
	}

	// Neighbour field or neighbour path prefix stays refused.
	for name, mut := range map[string]func(*Job){
		"other-selector-field": func(j *Job) { j.Target.Field = "agents[name=Other].mesh_agent_key" },
		"other-prefix":         func(j *Job) { j.Target.Path = "/etc/other/feeder-agents.json" },
		"agent-owner":          func(j *Job) { j.Target.UID = 900 },
		"world-readable":       func(j *Job) { j.Target.Mode = 0o604 },
		"agent-group-readable": func(j *Job) { j.Target.Mode = 0o640; j.Target.GID = 900 },
	} {
		t.Run("deploy-refused/"+name, func(t *testing.T) {
			other := j
			mut(&other)
			if err := Check(other, p); !errors.Is(err, ErrPolicy) {
				t.Fatalf("%s: expected ErrPolicy, got %v", name, err)
			}
		})
	}

	// UIDShared refuses prod deploy on yaml-scalar even with allow_write=true.
	sharedP := p
	sharedP.UIDShared = true
	if err := Check(j, sharedP); !errors.Is(err, ErrPolicy) {
		t.Fatalf("UIDShared allowed prod yaml-scalar deploy: %v", err)
	}

	// Without allow_write, even with AdoptionTargets, deploy must be refused fail-closed.
	roRaw := []byte(`{
		"version": 1,
		"max_deploys_per_hour": 10,
		"agent_uids": [900],
		"agent_gids": [900],
		"targets": [{
			"kind": "yaml-scalar",
			"path_prefixes": ["/etc/keep"],
			"fields": ["agents[name=Alpha].mesh_agent_key"]
		}],
		"adoption_targets": [{
			"path": "/etc/keep/feeder-agents.json",
			"field": "agents[name=Alpha].mesh_agent_key"
		}]
	}`)
	roPolicy, err := ParseHostPolicy(roRaw)
	if err != nil {
		t.Fatalf("ParseHostPolicy read-only yaml-scalar: %v", err)
	}
	noConsumer := j
	noConsumer.Target.Consumer = ""
	if err := Check(noConsumer, roPolicy); !errors.Is(err, ErrPolicy) {
		t.Fatalf("Check allowed yaml-scalar deploy without allow_write: %v", err)
	}
	// Verify and adopt still work on read-only policy.
	vj := noConsumer
	vj.Action = ActionVerify
	if err := Check(vj, roPolicy); err != nil {
		t.Fatalf("Check refused verify on read-only yaml-scalar: %v", err)
	}
	aj := noConsumer
	aj.Action = ActionAdopt
	if err := Check(aj, roPolicy); err != nil {
		t.Fatalf("Check refused adopt on read-only yaml-scalar: %v", err)
	}

	// A read-only yaml-scalar rule must not authorize consumer restarts or
	// supply healthchecks for a separate allow_write rule that has no units.
	splitPolicy := HostPolicy{
		Version:           1,
		MaxDeploysPerHour: 10,
		AgentUIDs:         []int64{900},
		AgentGIDs:         []int64{900},
		Targets: []TargetRule{
			{
				Kind:         TargetYAMLScalar,
				PathPrefixes: []string{"/etc/keep"},
				Fields:       []string{"agents[name=Alpha].mesh_agent_key"},
				Units:        []string{"systemd:feeder.service"},
				Health:       HealthCheck{Kind: HealthKindUnitActive, SettleSeconds: 5},
			},
			{
				Kind:         TargetYAMLScalar,
				PathPrefixes: []string{"/etc/keep"},
				Fields:       []string{"agents[name=Alpha].mesh_agent_key"},
				AllowWrite:   true,
			},
		},
	}
	if err := Check(j, splitPolicy); !errors.Is(err, ErrPolicy) {
		t.Fatalf("read-only yaml-scalar rule authorized consumer restart: %v", err)
	}
	if h := ResolveHealth(splitPolicy, j.Target); h != (HealthCheck{}) {
		t.Fatalf("read-only yaml-scalar rule supplied healthcheck: %+v", h)
	}

	// An allow_write rule with its own launchd unit_uids and healthcheck
	// overrides an earlier read-only rule on the same prefix.
	splitWithOwn := splitPolicy
	splitWithOwn.Targets = []TargetRule{
		{
			Kind:         TargetYAMLScalar,
			PathPrefixes: []string{"/etc/keep"},
			Fields:       []string{"agents[name=Alpha].mesh_agent_key"},
			Units:        []string{"launchd:com.example.feeder"},
			UnitUIDs:     []int64{100},
			Health:       HealthCheck{Kind: HealthKindUnitActive, SettleSeconds: 5},
		},
		{
			Kind:         TargetYAMLScalar,
			PathPrefixes: []string{"/etc/keep"},
			Fields:       []string{"agents[name=Alpha].mesh_agent_key"},
			AllowWrite:   true,
			Units:        []string{"launchd:com.example.feeder"},
			UnitUIDs:     []int64{100},
			Health:       HealthCheck{Kind: HealthKindUnitActive, SettleSeconds: 12},
		},
	}
	lj := j
	lj.Target.Consumer = "launchd:com.example.feeder"
	if err := Check(lj, splitWithOwn); err != nil {
		t.Fatalf("allow_write launchd rule refused: %v", err)
	}
	if h := ResolveHealth(splitWithOwn, lj.Target); h.Kind != HealthKindUnitActive || h.SettleSeconds != 12 {
		t.Fatalf("ResolveHealth picked read-only rule health instead of allow_write rule: %+v", h)
	}

	// allow_write: true on any non-yaml-scalar kind must fail Validate().
	for _, kind := range TargetKinds {
		if kind == TargetYAMLScalar {
			continue
		}
		fields := `,"fields":["API_KEY"]`
		if kind == TargetMCPConfig {
			fields = `,"fields":["mcpServers.s.env.API_KEY"]`
		} else if !kindHasField(kind) {
			fields = ``
		}
		bad := []byte(`{
			"version": 1,
			"max_deploys_per_hour": 10,
			"agent_uids": [900],
			"agent_gids": [900],
			"targets": [{
				"kind": "` + string(kind) + `",
				"path_prefixes": ["/etc/keep"]` + fields + `,
				"allow_write": true
			}]
		}`)
		if _, err := ParseHostPolicy(bad); err == nil {
			t.Fatalf("ParseHostPolicy accepted allow_write=true for kind %s", kind)
		}
	}
}
