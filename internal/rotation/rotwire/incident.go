package rotwire

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/entire-vc/evc-keep/internal/notify"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/google/uuid"
)

const defaultWebhookTimeout = 10 * time.Second

// IncidentSink delivers metadata-only rotation incident notifications out of band.
type IncidentSink interface {
	Notify(ctx context.Context, event string, r rotation.IncidentRecord) error
}

// OrgIncidentChannels dispatches a notice according to the org's sealed policy.
type OrgIncidentChannels interface {
	Deliver(context.Context, uuid.UUID, []byte, notify.IncidentNotice) (configured bool, err error)
}

// Incident logs rotation incident lifecycle events and fans them out to
// optional metadata-only sinks. External delivery failures are logged without
// secrets and never fail or compromise rotation state transitions.
type Incident struct {
	Log      *slog.Logger
	Sinks    []IncidentSink
	Repo     *rotation.IncidentRepo
	Channels OrgIncidentChannels
}

func (i Incident) Open(ctx context.Context, r rotation.IncidentRecord) error {
	if i.Repo != nil {
		changed, err := i.Repo.RecordOpen(ctx, r)
		if err != nil || !changed {
			return err
		}
	}
	if i.Log != nil {
		i.Log.ErrorContext(ctx, "rotation incident opened",
			"run_id", r.RunID.String(),
			"secret_id", r.Ref.SecretID.String(),
			"error_class", safeClass(string(r.Class)))
	}
	i.dispatch(ctx, "opened", r)
	return nil
}

func (i Incident) Resolve(ctx context.Context, r rotation.IncidentRecord) error {
	if i.Repo != nil {
		changed, err := i.Repo.RecordResolved(ctx, r)
		if err != nil || !changed {
			return err
		}
	}
	if i.Log != nil {
		i.Log.InfoContext(ctx, "rotation incident resolved",
			"run_id", r.RunID.String(),
			"secret_id", r.Ref.SecretID.String(),
			"error_class", safeClass(string(r.Class)))
	}
	i.dispatch(ctx, "resolved", r)
	return nil
}

func (i Incident) dispatch(ctx context.Context, event string, r rotation.IncidentRecord) {
	if i.Channels != nil {
		body, err := incidentBody(event, r, time.Now())
		if err != nil {
			i.logDeliveryFailure(ctx, event, r)
			return
		}
		configured, err := i.Channels.Deliver(ctx, r.Ref.OrgID, body, telegramNotice(event, r))
		if err != nil {
			i.logDeliveryFailure(ctx, event, r)
			return
		}
		if configured {
			return
		}
	}
	for _, s := range i.Sinks {
		if s == nil {
			continue
		}
		if err := s.Notify(ctx, event, r); err != nil {
			i.logDeliveryFailure(ctx, event, r)
		}
	}
}

func (i Incident) logDeliveryFailure(ctx context.Context, event string, r rotation.IncidentRecord) {
	if i.Log != nil {
		i.Log.ErrorContext(ctx, "rotation incident sink failed",
			"run_id", r.RunID.String(),
			"secret_id", r.Ref.SecretID.String(),
			"error_class", "incident_delivery_failed",
			"op", safeEvent(event),
			"outcome", "failed")
	}
}

// WebhookIncidentSink POSTs metadata-only rotation incident JSON to an HTTPS endpoint.
type WebhookIncidentSink struct {
	url    string
	token  string
	client *http.Client
	now    func() time.Time
}

// NewWebhookIncidentSink builds a metadata-only HTTPS webhook sink. Non-HTTPS
// URLs or tokens with line breaks are rejected without echoing their values.
func NewWebhookIncidentSink(rawURL, token string, client *http.Client) (*WebhookIncidentSink, error) {
	target := strings.TrimSpace(rawURL)
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("webhook URL must be an https:// URL")
	}
	tok := strings.TrimSpace(token)
	if strings.ContainsAny(tok, "\r\n") {
		return nil, errors.New("webhook token must not contain newlines")
	}
	c := client
	if c == nil {
		c = &http.Client{Timeout: defaultWebhookTimeout}
	} else {
		cp := *c
		if cp.Timeout <= 0 {
			cp.Timeout = defaultWebhookTimeout
		}
		c = &cp
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &WebhookIncidentSink{
		url:    target,
		token:  tok,
		client: c,
		now:    time.Now,
	}, nil
}

type webhookIncidentPayload struct {
	Event       string   `json:"event"`
	OrgID       string   `json:"org_id"`
	SecretID    string   `json:"secret_id"`
	RunID       string   `json:"run_id"`
	Kind        string   `json:"kind"`
	Carriers    []string `json:"carriers"`
	ForwardOnly bool     `json:"forward_only,omitempty"`
	OccurredAt  string   `json:"occurred_at"`
}

// Notify posts a metadata-only JSON payload containing no secret values or host paths.
func (w *WebhookIncidentSink) Notify(ctx context.Context, event string, r rotation.IncidentRecord) error {
	if w == nil {
		return nil
	}
	now := w.now
	if now == nil {
		now = time.Now
	}
	body, err := incidentBody(event, r, now())
	if err != nil {
		return notify.ErrSend
	}
	return notify.PostIncident(ctx, w.client, w.url, w.token, body)
}

func incidentBody(event string, r rotation.IncidentRecord, now time.Time) ([]byte, error) {
	return json.Marshal(webhookIncidentPayload{
		Event:       safeEvent(event),
		OrgID:       r.Ref.OrgID.String(),
		SecretID:    r.Ref.SecretID.String(),
		RunID:       r.RunID.String(),
		Kind:        safeClass(string(r.Class)),
		Carriers:    safeCarriers(r.Carriers),
		ForwardOnly: r.ForwardOnly,
		OccurredAt:  now.UTC().Format(time.RFC3339),
	})
}

// TelegramIncidentSink forwards metadata-only rotation incident alerts via Telegram.
type TelegramIncidentSink struct {
	Telegram *notify.Telegram
}

// Notify delivers a metadata-only incident alert when Telegram is configured.
func (t TelegramIncidentSink) Notify(ctx context.Context, event string, r rotation.IncidentRecord) error {
	if t.Telegram == nil {
		return nil
	}
	return t.Telegram.RotationIncident(ctx, telegramNotice(event, r))
}

func telegramNotice(event string, r rotation.IncidentRecord) notify.IncidentNotice {
	return notify.IncidentNotice{
		Event:       safeEvent(event),
		OrgID:       r.Ref.OrgID,
		SecretID:    r.Ref.SecretID,
		RunID:       r.RunID,
		ErrorClass:  safeClass(string(r.Class)),
		CarrierCnt:  len(r.Carriers),
		ForwardOnly: r.ForwardOnly,
	}
}

func safeEvent(s string) string {
	switch s {
	case "opened", "resolved":
		return s
	default:
		return "unknown"
	}
}

func safeClass(s string) string {
	if s == "" || len(s) > 48 {
		return "unknown"
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return "unknown"
		}
	}
	return s
}

func safeCarriers(in []string) []string {
	out := make([]string, 0, len(in))
	for _, c := range in {
		if u, err := uuid.Parse(c); err == nil && u.String() == c {
			out = append(out, c)
		} else {
			out = append(out, "invalid")
		}
	}
	return out
}
