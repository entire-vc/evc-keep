package notify

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
)

const (
	WebhookChannel  = "webhook"
	TelegramChannel = "telegram"
)

// OrgAlertChannels configures and uses sealed alert settings. Callers can
// inspect channel status and send notices without reading credentials.
type OrgAlertChannels interface {
	Settings(ctx context.Context, org uuid.UUID) ([]ChannelStatus, error)
	Configure(ctx context.Context, org uuid.UUID, kind, destination, token string) error
	Disable(ctx context.Context, org uuid.UUID, kind string) error
	SendTest(ctx context.Context, org uuid.UUID, kind string) error
	Deliver(ctx context.Context, org uuid.UUID, body []byte, incident IncidentNotice) (bool, error)
}

// ChannelStatus is the only settings projection exposed to console readers.
type ChannelStatus struct {
	Kind    string `json:"kind"`
	Enabled bool   `json:"enabled"`
}

var (
	ErrChannelConfig   = errors.New("invalid alert channel settings")
	ErrChannelDisabled = errors.New("alert channel is disabled")
)

// ValidateChannel accepts only values that can be used as HTTP credentials or
// Telegram's chat selector. In particular a bot token cannot change the path
// or host of the fixed Telegram API endpoint.
func ValidateChannel(kind, destination, token string) error {
	if kind == WebhookChannel && len(destination) <= 2048 && ValidateWebhookURL(destination) == nil &&
		len(token) > 0 && len(token) <= 1024 && allIn(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/=") {
		return nil
	}
	if kind == TelegramChannel && validChat(destination) && validBotToken(token) {
		return nil
	}
	return ErrChannelConfig
}

func validChat(chat string) bool {
	if len(chat) == 0 || len(chat) > 64 {
		return false
	}
	if name, ok := strings.CutPrefix(chat, "@"); ok {
		return allIn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
	}
	return allIn(strings.TrimPrefix(chat, "-"), "0123456789")
}

func validBotToken(token string) bool {
	id, key, ok := strings.Cut(token, ":")
	return ok && len(token) <= 256 && allIn(id, "0123456789") &&
		allIn(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
}

func allIn(s, alphabet string) bool {
	return s != "" && strings.Trim(s, alphabet) == ""
}
