package config

import (
	"errors"
	"net/url"
	"os"
	"strings"
)

// IncidentNotifier configures optional out-of-band sinks for rotation
// incidents. All fields are optional; an empty URL disables webhook delivery
// and an empty Telegram token or chat ID disables Telegram delivery.
type IncidentNotifier struct {
	WebhookURL     string
	WebhookToken   string
	TelegramToken  string
	TelegramChatID string
}

// IncidentFromEnv reads rotation incident notification settings from the
// process environment. A non-empty KEEP_ROTATION_INCIDENT_WEBHOOK_URL must use
// https://; errors never echo credential or URL values.
func IncidentFromEnv() (IncidentNotifier, error) {
	cfg := IncidentNotifier{
		WebhookURL:     strings.TrimSpace(os.Getenv("KEEP_ROTATION_INCIDENT_WEBHOOK_URL")),
		WebhookToken:   strings.TrimSpace(os.Getenv("KEEP_ROTATION_INCIDENT_WEBHOOK_TOKEN")),
		TelegramToken:  strings.TrimSpace(os.Getenv("KEEP_TELEGRAM_BOT_TOKEN")),
		TelegramChatID: strings.TrimSpace(os.Getenv("KEEP_TELEGRAM_CHAT_ID")),
	}
	if cfg.WebhookURL != "" {
		u, err := url.Parse(cfg.WebhookURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil {
			return IncidentNotifier{}, errors.New("KEEP_ROTATION_INCIDENT_WEBHOOK_URL must be an https:// URL")
		}
	}
	if strings.ContainsAny(cfg.WebhookToken, "\r\n") {
		return IncidentNotifier{}, errors.New("KEEP_ROTATION_INCIDENT_WEBHOOK_TOKEN must not contain newlines")
	}
	if cfg.TelegramToken == "" || cfg.TelegramChatID == "" {
		cfg.TelegramToken = ""
		cfg.TelegramChatID = ""
	}
	return cfg, nil
}
