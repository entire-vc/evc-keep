package notify

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
)

// IncidentNotice is a metadata-only rotation incident alert. Secret values and
// host carrier paths are excluded by type shape.
type IncidentNotice struct {
	Event       string
	OrgID       uuid.UUID
	SecretID    uuid.UUID
	RunID       uuid.UUID
	ErrorClass  string
	CarrierCnt  int
	ForwardOnly bool
}

func renderIncident(n IncidentNotice) string {
	mode := "dual_key"
	if n.ForwardOnly {
		mode = "forward_only"
	}
	return fmt.Sprintf(
		"Keep: rotation incident %s\nOrg: %s\nSecret: %s\nRun: %s\nKind: %s\nMode: %s\nCarriers: %d",
		closed(n.Event), n.OrgID, n.SecretID, n.RunID, closed(n.ErrorClass), mode, n.CarrierCnt,
	)
}

// RotationIncident delivers a metadata-only incident message through the Bot API.
// A nil *Telegram is a valid no-op.
func (t *Telegram) RotationIncident(ctx context.Context, n IncidentNotice) error {
	if t == nil {
		return nil
	}
	return t.sendIncidentText(ctx, renderIncident(n))
}

// TestIncident sends a fixed probe through the configured Telegram route.
func (t *Telegram) TestIncident(ctx context.Context) error {
	return t.sendIncidentText(ctx, "Keep: test notification")
}

func (t *Telegram) sendIncidentText(ctx context.Context, message string) error {
	body, err := json.Marshal(map[string]any{
		"chat_id": t.chatID, "text": message, "disable_web_page_preview": true,
	})
	if err != nil {
		return ErrSend
	}
	return PostIncident(ctx, t.client, t.api+"/bot"+t.token+"/sendMessage", "", body)
}
