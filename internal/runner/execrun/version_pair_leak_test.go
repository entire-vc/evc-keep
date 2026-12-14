package execrun

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/entire-vc/evc-keep/pkg/secret"
)

func TestExecWithSecretVersionPairRequiresIsolation(t *testing.T) {
	w := newWorld(t)
	tpl := &w.policy.ExecTemplates[0]
	tpl.Argv, tpl.Params = tpl.Argv[:1], nil
	job := w.job(nil)
	job.Exec.ReplacementVersion, job.Exec.ReplacementFingerprint = "2", "kfp1:s1:bcdefghijklmnopq"
	w.policy.UIDShared = true
	if _, err := Prepare(job, w.policy); err == nil {
		t.Fatal("shared local UID accepted a version pair")
	}
	w.policy.UIDShared = false
	w.policy.ExecNetUnenforced = true
	plan, err := Prepare(job, w.policy)
	if err != nil {
		t.Fatal("prepare fixed pair template")
	}
	d, _ := w.deps(nil)
	if _, class := Run(context.Background(), plan, secret.Value{}, w.policy, d); class != runnerproto.ErrClassPolicyDenied {
		t.Fatal("runner accepted a pair without kernel network isolation")
	}
}

func TestExecWithSecretNoLeak(t *testing.T) {
	w := newWorld(t)
	// The canaries contain only shell-safe ASCII without quotes or commas.
	// Echo both entries separately to exercise the output boundary when the tool
	// processes them individually and returns an error.
	setScript(t, w, `case "$TOOL_KEY" in
  '["'*'","'*'"]') ;;
  *) exit 1 ;;
esac
pair=${TOOL_KEY#'["'}
pair=${pair%'"]'}
expected=${pair%%'","'*}
replacement=${pair#*'","'}
for arg do
  case "$arg" in *"$expected"*|*"$replacement"*) exit 2 ;; esac
done
printf '%s\n' "$expected"
printf '%s\n' "$replacement" >&2
exit 3`)
	c := canary.New()
	if !c.In(c.Value(1)) || !c.In(c.Value(2)) {
		t.Fatal("positive_control: pair leak detector missed planted output")
	}
	raw, err := json.Marshal([2]string{c.Value(1), c.Value(2)})
	if err != nil {
		t.Fatal("marshal canary pair")
	}
	defer clear(raw)
	v := secret.New(raw)
	defer v.Wipe()

	d, logs := w.deps(fullIso())
	tpl := &w.policy.ExecTemplates[0]
	tpl.Argv, tpl.Params = tpl.Argv[:1], nil
	job := w.job(nil)
	job.Exec.ReplacementVersion, job.Exec.ReplacementFingerprint = "2", "kfp1:s1:bcdefghijklmnopq"
	plan, err := Prepare(job, w.policy)
	if err != nil {
		t.Fatal("prepare fixed pair template")
	}
	out, class := Run(context.Background(), plan, v, w.policy, d)
	if class != "" || out.ExitCode != 3 {
		t.Fatal("child did not check the supplied pair and argv")
	}
	if !strings.Contains(logs.String(), "exec.run") || !strings.Contains(logs.String(), "exit_3") {
		t.Fatal("runner did not log its closed execution receipt")
	}
	for channel, payload := range map[string]string{
		"stdout": out.Stdout,
		"stderr": out.Stderr,
		"class":  string(class),
		"log":    logs.String(),
	} {
		if c.In(payload) {
			t.Errorf("pair member reached %s", channel)
		}
	}
	if out.Stdout != "" || out.Stderr != "" {
		t.Fatal("pair execution returned child output")
	}
}
