//go:build unix

package loop

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
)

func TestYAMLVerifyReadsOnlyAndReportsMatchOrMismatch(t *testing.T) {
	for _, match := range []bool{true, false} {
		t.Run(map[bool]string{true: "match", false: "mismatch"}[match], func(t *testing.T) {
			e := newEnv(t)
			c := canary.New()
			value := c.Value(1)
			body := []byte("service:\n  API_KEY: '" + value + "'\n")
			if err := os.WriteFile(e.target, body, 0o600); err != nil {
				t.Fatal("create YAML fixture")
			}
			e.r.Policy.Targets = []runnerproto.TargetRule{{Kind: runnerproto.TargetYAMLScalar, PathPrefixes: []string{filepath.Dir(e.target)}, Fields: []string{"service.API_KEY"}}}
			j := e.verifyJob(func(j *runnerproto.Job) {
				j.Target.Kind, j.Target.Field = runnerproto.TargetYAMLScalar, "service.API_KEY"
				j.ExpectedFingerprint = e.fpOf(value)
				if !match {
					j.ExpectedFingerprint = e.fpOf(c.Value(2))
				}
			})
			e.once()
			r := e.f.results[j.JobID]
			if r.OK != match || r.Fingerprint != e.fpOf(value) || r.Healthcheck != nil || e.f.fetches != 1 {
				t.Fatal("YAML verify result or key request differed")
			}
			if !match && r.ErrorClass != runnerproto.ErrClassFingerprintMismatch {
				t.Fatal("YAML mismatch error class differed")
			}
			encoded, err := json.Marshal(r)
			if err != nil || c.In(string(encoded)) {
				t.Fatal("YAML verify result leaked canary")
			}
			after, err := os.ReadFile(e.target)
			if err != nil || !bytes.Equal(after, body) {
				t.Fatal("YAML verify changed file")
			}
			if _, err := os.Stat(e.target + ".bak"); !os.IsNotExist(err) {
				t.Fatal("YAML verify created backup")
			}
		})
	}
}

func TestYAMLDeployRequiresAllowWriteAndPreservesYAMLAndJSON(t *testing.T) {
	cases := []struct {
		name     string
		field    string
		existing func(oldVal, otherVal string) []byte
		isJSON   bool
	}{
		{
			name:  "yaml",
			field: "service.API_KEY",
			existing: func(oldVal, otherVal string) []byte {
				return []byte("# comment\nservice:\n  OTHER_KEY: \"" + otherVal + "\"\n  API_KEY: \"" + oldVal + "\"\n")
			},
		},
		{
			name:   "json-selector",
			field:  "agents[name=Alpha].mesh_agent_key",
			isJSON: true,
			existing: func(oldVal, otherVal string) []byte {
				return []byte(`{"agents":[{"name":"Other","mesh_agent_key":"` + otherVal + `"},{"name":"Alpha","mesh_agent_key":"` + oldVal + `"}]}`)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/allowed", func(t *testing.T) {
			e := newEnv(t)
			cOld, cOther := canary.New(), canary.New()
			body := tc.existing(cOld.Value(1), cOther.Value(1))
			if err := os.WriteFile(e.target, body, 0o600); err != nil {
				t.Fatal(err)
			}
			e.r.Policy.Targets = []runnerproto.TargetRule{{
				Kind:         runnerproto.TargetYAMLScalar,
				PathPrefixes: []string{filepath.Dir(e.target)},
				Fields:       []string{tc.field},
				AllowWrite:   true,
			}}
			j := e.job(func(j *runnerproto.Job) {
				j.Target.Kind = runnerproto.TargetYAMLScalar
				j.Target.Field = tc.field
				j.Target.Consumer = ""
			})
			e.once()
			res := e.f.results[j.JobID]
			if !res.OK || res.ErrorClass != "" || res.Fingerprint != e.fpOf(e.value) || e.f.fetches != 1 {
				t.Fatalf("yaml deploy result = %+v fetches=%d", res, e.f.fetches)
			}
			encoded, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []canary.Canary{e.c, cOld, cOther} {
				if c.In(string(encoded)) || c.In(e.logbuf.String()) {
					t.Fatal("yaml deploy result or log leaked canary")
				}
			}
			written, err := os.ReadFile(e.target)
			if err != nil {
				t.Fatal(err)
			}
			if tc.isJSON && !json.Valid(written) {
				t.Fatal("written JSON carrier is not valid JSON")
			}
			if !bytes.Contains(written, []byte(cOther.Value(1))) || !bytes.Contains(written, []byte(e.value)) || bytes.Contains(written, []byte(cOld.Value(1))) {
				t.Fatal("yaml deploy did not preserve neighbour and update target")
			}
		})

		t.Run(tc.name+"/denied-without-allow-write", func(t *testing.T) {
			e := newEnv(t)
			cOld, cOther := canary.New(), canary.New()
			body := tc.existing(cOld.Value(1), cOther.Value(1))
			if err := os.WriteFile(e.target, body, 0o600); err != nil {
				t.Fatal(err)
			}
			e.r.Policy.Targets = []runnerproto.TargetRule{{
				Kind:         runnerproto.TargetYAMLScalar,
				PathPrefixes: []string{filepath.Dir(e.target)},
				Fields:       []string{tc.field},
			}}
			e.r.Policy.AdoptionTargets = []runnerproto.AdoptionTarget{{Path: e.target, Field: tc.field}}
			j := e.job(func(j *runnerproto.Job) {
				j.Target.Kind = runnerproto.TargetYAMLScalar
				j.Target.Field = tc.field
				j.Target.Consumer = ""
			})
			e.once()
			res := e.f.results[j.JobID]
			if res.OK || res.ErrorClass != runnerproto.ErrClassPolicyDenied || e.f.fetches != 0 {
				t.Fatalf("yaml deploy without allow_write: res=%+v fetches=%d", res, e.f.fetches)
			}
			after, err := os.ReadFile(e.target)
			if err != nil || !bytes.Equal(after, body) {
				t.Fatal("denied yaml deploy modified file")
			}
		})
	}
}
