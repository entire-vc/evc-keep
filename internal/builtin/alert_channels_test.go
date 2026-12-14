package builtin

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/entire-vc/evc-keep/internal/notify"
	"github.com/entire-vc/evc-keep/internal/testutil/canary"
	"github.com/google/uuid"
)

func TestAlertChannelEnvelopeRoundTripAndOrgIsolation(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	org, other := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, "INSERT INTO organizations (id, name) VALUES ($1, 'alerts'), ($2, 'other')", org, other); err != nil {
		t.Fatal("create test organizations")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal("generate test root key")
	}
	local, err := NewLocal(pool, randID(t, "alerts-root"), key, nil, nopAudit)
	if err != nil {
		t.Fatal("open local envelope store")
	}
	channels := &alertChannels{local: local}
	sample := canary.New()
	destination := "https://receiver.example.test/" + sample.Value(1)
	token := sample.Value(2)
	if err := channels.Configure(ctx, org, notify.WebhookChannel, destination, token); err != nil {
		t.Fatal("seal organization alert channel")
	}
	got, err := channels.credentials(ctx, org, notify.WebhookChannel)
	if err != nil || got.Destination != destination || got.Token != token {
		t.Fatal("open organization alert channel")
	}
	if _, err := channels.credentials(ctx, other, notify.WebhookChannel); !errors.Is(err, notify.ErrChannelDisabled) {
		t.Fatal("another organization could open the channel")
	}
	notice := notify.IncidentNotice{}
	if configured, err := channels.Deliver(ctx, other, nil, notice); configured || err != nil {
		t.Fatal("an unconfigured organization lost its default delivery")
	}
	if err := channels.Disable(ctx, org, notify.WebhookChannel); err != nil {
		t.Fatal("disable organization alert channel")
	}
	if _, err := channels.credentials(ctx, org, notify.WebhookChannel); !errors.Is(err, notify.ErrChannelDisabled) {
		t.Fatal("disabled channel still has usable credentials")
	}
	if configured, err := channels.Deliver(ctx, org, nil, notice); !configured || err != nil {
		t.Fatal("an explicit disable fell through to default delivery")
	}
}
