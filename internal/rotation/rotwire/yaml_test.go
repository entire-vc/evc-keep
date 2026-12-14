package rotwire

import (
	"context"
	"errors"
	"testing"

	"github.com/entire-vc/evc-keep/internal/carriers"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
)

func TestYAMLRotationRefusesBeforeLookingForWriteEvidence(t *testing.T) {
	adopted := carriers.Carrier{
		Metadata:   carriers.Metadata{TargetKind: runnerproto.TargetYAMLScalar, TargetPath: "/etc/keep/config.yaml", TargetField: "service.API_KEY"},
		Provenance: "adoption",
	}
	promoted := adopted
	promoted.Provenance = "deployment"
	unknown := carriers.Carrier{
		Metadata:   carriers.Metadata{TargetKind: runnerproto.TargetKind("unknown")},
		Provenance: "deployment",
	}

	if allowRotateCarrier(adopted) {
		t.Fatal("adopted YAML carrier permitted for rotation before promotion")
	}
	if !allowRotateCarrier(promoted) {
		t.Fatal("promoted YAML carrier refused for rotation")
	}
	if allowRotateCarrier(unknown) {
		t.Fatal("unsupported target kind permitted for rotation")
	}

	for name, c := range map[string]carriers.Carrier{"adopted YAML": adopted, "unsupported kind": unknown} {
		reached, err := lastTargetUntilQuery(c)
		if reached {
			t.Fatalf("%s carrier reached the write-evidence query: lastTarget did not refuse it first", name)
		}
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("%s carrier accepted by lastTarget", name)
		}
	}
}

// lastTargetUntilQuery runs lastTarget on a Deployer without a pool. A carrier
// that gets past the guard reaches the write-evidence query, where the nil pool
// panics; the panic is reported as reached, so dropping the guard fails the
// test on an assertion rather than on a crash.
func lastTargetUntilQuery(c carriers.Carrier) (reached bool, err error) {
	defer func() {
		if recover() != nil {
			reached = true
		}
	}()
	_, err = (&Deployer{}).lastTarget(context.Background(), c)
	return false, err
}
