package builtin

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/entire-vc/evc-keep/internal/builtin/sealer"
	"github.com/entire-vc/evc-keep/internal/notify"
	"github.com/entire-vc/evc-keep/pkg/provider"
	"github.com/entire-vc/evc-keep/pkg/secret"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Catalog workspace scopes are UUIDs. This organization-owned envelope
// scope is unreachable through a catalog store.
const alertVaultWorkspace = "_keep_alert_channels"

var errAlertVault = errors.New("alert channel store unavailable")

// alertChannels seals the entire destination and credential in the existing
// envelope store, so KEK changes cover the channel along with other values.
// An internal store scope keeps channels outside catalog provider access.
type alertChannels struct{ local *Local }

// AlertChannels provides organization alert operations without a credential reader.
func (l *Local) AlertChannels() notify.OrgAlertChannels { return &alertChannels{local: l} }

type alertCredentials struct {
	Destination string
	Token       string
}

func (a *alertChannels) Settings(ctx context.Context, org uuid.UUID) ([]notify.ChannelStatus, error) {
	out := make([]notify.ChannelStatus, 0, 2)
	rows, err := a.local.pool.Query(ctx, `SELECT kind, sealed_version IS NOT NULL
		FROM org_alert_channels WHERE org_id=$1 ORDER BY kind`, org)
	if err != nil {
		return nil, errAlertVault
	}
	defer rows.Close()
	for rows.Next() {
		var ch notify.ChannelStatus
		if err := rows.Scan(&ch.Kind, &ch.Enabled); err != nil {
			return nil, errAlertVault
		}
		out = append(out, ch)
	}
	if rows.Err() != nil {
		return nil, errAlertVault
	}
	return out, nil
}

func (a *alertChannels) Configure(ctx context.Context, org uuid.UUID, kind, destination, token string) error {
	if err := notify.ValidateChannel(kind, destination, token); err != nil {
		return err
	}
	encoded, err := json.Marshal(alertCredentials{Destination: destination, Token: token})
	if err != nil {
		return errAlertVault
	}
	defer clear(encoded)
	return a.replace(ctx, org, kind, encoded)
}

func (a *alertChannels) Disable(ctx context.Context, org uuid.UUID, kind string) error {
	if kind != notify.WebhookChannel && kind != notify.TelegramChannel {
		return notify.ErrChannelConfig
	}
	return a.replace(ctx, org, kind, nil)
}

func (a *alertChannels) txProvider(org uuid.UUID, tx pgx.Tx) *Provider {
	p := a.local.Provider(org.String(), alertVaultWorkspace, "", "")
	p.db = p.db.withTx(tx)
	p.seal = p.seal.WithStore(p.db)
	return p
}

func (a *alertChannels) replace(ctx context.Context, org uuid.UUID, kind string, encoded []byte) error {
	tx, err := a.local.pool.BeginTx(ctx, readCommitted)
	if err != nil {
		return errAlertVault
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO org_alert_channels (org_id,kind) VALUES ($1,$2)
		ON CONFLICT (org_id,kind) DO NOTHING`, org, kind); err != nil {
		return errAlertVault
	}
	var old *int64
	if err := tx.QueryRow(ctx, `SELECT sealed_version FROM org_alert_channels
		WHERE org_id=$1 AND kind=$2 FOR UPDATE`, org, kind).Scan(&old); err != nil {
		return errAlertVault
	}
	p := a.txProvider(org, tx)
	ref := provider.Ref{Path: kind}
	var next any
	if encoded != nil {
		value := secret.New(encoded)
		defer value.Wipe()
		meta, err := p.writeTx(ctx, tx, ref, value)
		if err != nil {
			return errAlertVault
		}
		next = meta.Version
	}
	if old != nil {
		if err := p.db.erase(ctx, p.scope, ref.Path, *old); err != nil {
			return errAlertVault
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE org_alert_channels SET sealed_version=$3::text::bigint
		WHERE org_id=$1 AND kind=$2`, org, kind, next); err != nil {
		return errAlertVault
	}
	if tx.Commit(ctx) != nil {
		return errAlertVault
	}
	return nil
}

func (a *alertChannels) credentials(ctx context.Context, org uuid.UUID, kind string) (alertCredentials, error) {
	tx, err := a.local.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return alertCredentials{}, errAlertVault
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var version *int64
	err = tx.QueryRow(ctx, `SELECT sealed_version FROM org_alert_channels WHERE org_id=$1 AND kind=$2`, org, kind).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && version == nil {
		return alertCredentials{}, notify.ErrChannelDisabled
	}
	if err != nil {
		return alertCredentials{}, errAlertVault
	}
	p := a.txProvider(org, tx)
	ref := provider.Ref{Path: kind, Version: versionString(*version)}
	row, err := p.lookup(ctx, ref)
	if err != nil || row.status != "active" {
		return alertCredentials{}, errAlertVault
	}
	env := sealer.Envelope{KEKID: row.kekID, WrappedDEK: row.wrapped, Ciphertext: row.cipher}
	value, err := p.seal.Open(ctx, p.sealerRef(ref, row), env)
	if err != nil {
		return alertCredentials{}, errAlertVault
	}
	defer value.Wipe()
	var creds alertCredentials
	secret.Expose(value, func(raw []byte) { err = json.Unmarshal(raw, &creds) })
	if err != nil || notify.ValidateChannel(kind, creds.Destination, creds.Token) != nil {
		return alertCredentials{}, errAlertVault
	}
	return creds, nil
}

func (a *alertChannels) SendTest(ctx context.Context, org uuid.UUID, kind string) error {
	if kind != notify.WebhookChannel && kind != notify.TelegramChannel {
		return notify.ErrChannelConfig
	}
	return a.send(ctx, org, kind, []byte(`{"event":"test"}`), nil)
}

// Deliver sends rotation metadata to the enabled channels. A configured org,
// including one whose channels are disabled, owns its delivery policy.
func (a *alertChannels) Deliver(ctx context.Context, org uuid.UUID, body []byte, incident notify.IncidentNotice) (bool, error) {
	channels, err := a.Settings(ctx, org)
	if err != nil {
		return true, err
	}
	var deliveryErr error
	for _, ch := range channels {
		if ch.Enabled {
			if err := a.send(ctx, org, ch.Kind, body, &incident); err != nil && !errors.Is(err, notify.ErrChannelDisabled) {
				deliveryErr = err
			}
		}
	}
	return len(channels) != 0, deliveryErr
}

func (a *alertChannels) send(ctx context.Context, org uuid.UUID, kind string, body []byte, incident *notify.IncidentNotice) error {
	creds, err := a.credentials(ctx, org, kind)
	if err != nil {
		return err
	}
	if kind == notify.WebhookChannel {
		return notify.SendWebhook(ctx, creds.Destination, creds.Token, body)
	}
	telegram := notify.NewTelegram(notify.Config{Token: creds.Token, ChatID: creds.Destination})
	if incident == nil {
		return telegram.TestIncident(ctx)
	}
	return telegram.RotationIncident(ctx, *incident)
}
