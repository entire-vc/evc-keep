package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/entire-vc/evc-keep/internal/obs"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
)

func TestNewIncidentNotifierFromEnv(t *testing.T) {
	t.Run("default slog only", func(t *testing.T) {
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_URL", "")
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_TOKEN", "")
		t.Setenv("KEEP_TELEGRAM_BOT_TOKEN", "")
		t.Setenv("KEEP_TELEGRAM_CHAT_ID", "")
		inc := newIncidentNotifier(obs.New(&bytes.Buffer{}))
		if len(inc.Sinks) != 0 {
			t.Fatalf("got %d sinks, want 0", len(inc.Sinks))
		}
	})

	t.Run("webhook and telegram configured", func(t *testing.T) {
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_URL", "https://hooks.example.test/incidents")
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_TOKEN", "bearer-tok")
		t.Setenv("KEEP_TELEGRAM_BOT_TOKEN", "12345:bot-tok")
		t.Setenv("KEEP_TELEGRAM_CHAT_ID", "-100123")
		inc := newIncidentNotifier(obs.New(&bytes.Buffer{}))
		if len(inc.Sinks) != 2 {
			t.Fatalf("got %d sinks, want 2 (webhook + telegram)", len(inc.Sinks))
		}
	})

	t.Run("invalid non-https webhook degrades to slog without leaking", func(t *testing.T) {
		c := canary.New()
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_URL", "http://hooks.example.test/"+c.Value(0))
		t.Setenv("KEEP_ROTATION_INCIDENT_WEBHOOK_TOKEN", "")
		t.Setenv("KEEP_TELEGRAM_BOT_TOKEN", "")
		t.Setenv("KEEP_TELEGRAM_CHAT_ID", "")
		var buf bytes.Buffer
		inc := newIncidentNotifier(obs.New(&buf))
		if len(inc.Sinks) != 0 {
			t.Fatalf("invalid config registered %d sinks", len(inc.Sinks))
		}
		if !strings.Contains(buf.String(), "incident_config_invalid") || c.In(buf.String()) {
			t.Fatalf("unexpected log output: %s", buf.String())
		}
	})
}
