package notify

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func TestRotationIncidentCarriesOnlyMetadata(t *testing.T) {
	c := canary.New()
	b := &bot{}
	tg := newTG(t, b, "123456:"+c.Value(9))

	n := IncidentNotice{
		Event:       "opened",
		OrgID:       uuid.New(),
		SecretID:    uuid.New(),
		RunID:       uuid.New(),
		ErrorClass:  "deploy_failed",
		CarrierCnt:  2,
		ForwardOnly: true,
	}
	if err := tg.RotationIncident(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	if len(b.reqs) != 1 {
		t.Fatalf("received %d requests, want 1", len(b.reqs))
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(b.reqs[0].body), &payload); err != nil {
		t.Fatal(err)
	}
	text, _ := payload["text"].(string)
	for _, want := range []string{"opened", n.OrgID.String(), n.SecretID.String(), n.RunID.String(), "deploy_failed", "forward_only", "Carriers: 2"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q: %s", want, text)
		}
	}
	if c.In(b.reqs[0].body) {
		t.Fatal("bot token leaked into body")
	}

	b.code = 500
	err := tg.RotationIncident(context.Background(), n)
	if !errors.Is(err, ErrSend) || c.In(err.Error()) {
		t.Fatalf("bad failure handling: %v", err)
	}
}
