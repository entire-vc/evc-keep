package config

import (
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func TestIncidentFromEnv(t *testing.T) {
	clearEnv := func(t *testing.T) {
		t.Helper()
		for _, k := range []string{
			"KEEP_ROTATION_INCIDENT_WEBHOOK_URL",
			"KEEP_ROTATION_INCIDENT_WEBHOOK_TOKEN",
			"KEEP_TELEGRAM_BOT_TOKEN",
			"KEEP_TELEGRAM_CHAT_ID",
		} {
			t.Setenv(k, "")
		}
	}

	t.Run("empty", func(t *testing.T) {
		clearEnv(t)
		got, err := IncidentFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != (IncidentNotifier{}) {
			t.Fatalf("got %+v, want zero value", got)
		}
	})

	t.Run("https webhook and telegram", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_URL", "https://hooks.example.test/incidents")
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_TOKEN", "wh-token")
		t.Setenv("KEEP_TELEGRAM_BOT_TOKEN", "bot-token")
		t.Setenv("KEEP_TELEGRAM_CHAT_ID", "-100123")
		got, err := IncidentFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.WebhookURL != "https://hooks.example.test/incidents" || got.WebhookToken != "wh-token" ||
			got.TelegramToken != "bot-token" || got.TelegramChatID != "-100123" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("non-https webhook refused without echoing value", func(t *testing.T) {
		c := canary.New()
		clearEnv(t)
		for _, bad := range []string{
			"http://hooks.example.test/" + c.Value(0),
			"ftp://hooks.example.test/" + c.Value(1),
			"https://user:" + c.Value(2) + "@hooks.example.test/hook",
			"://not-a-url/" + c.Value(3),
			"https:///no-host/" + c.Value(4),
		} {
			t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_URL", bad)
			_, err := IncidentFromEnv()
			if err == nil {
				t.Fatalf("accepted invalid webhook URL")
			}
			if !strings.Contains(err.Error(), "KEEP_ROTATION_INCIDENT_WEBHOOK_URL") || c.In(err.Error()) {
				t.Fatalf("bad error text: %v", err)
			}
		}
	})

	t.Run("partial telegram disables telegram cleanly", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("KEEP_TELEGRAM_BOT_TOKEN", "only-token")
		got, err := IncidentFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.TelegramToken != "" || got.TelegramChatID != "" {
			t.Fatalf("partial telegram config was kept: %+v", got)
		}
	})
}
