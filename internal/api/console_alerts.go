package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/notify"
	"github.com/google/uuid"
)

const consoleAlertChannelsPath = "/console/alerts/channels"

// ConsoleAlertChannels is a write-only credential boundary. Settings exposes
// channel kind and enabled state, and test delivery exposes an outcome only.
type ConsoleAlertChannels interface {
	Settings(context.Context, uuid.UUID) ([]notify.ChannelStatus, error)
	Configure(ctx context.Context, org uuid.UUID, kind, destination, token string) error
	Disable(context.Context, uuid.UUID, string) error
	SendTest(context.Context, uuid.UUID, string) error
}

func (c *consoleRoutes) alertSettings(w http.ResponseWriter, r *http.Request, v consoleVisit) ([]notify.ChannelStatus, bool) {
	if c.alerts != nil {
		channels, err := c.alerts.Settings(r.Context(), v.Principal.OrgID)
		if err == nil {
			return channels, true
		}
	}
	c.fail(w, r, http.StatusServiceUnavailable, "Alert channels are temporarily unavailable.")
	return nil, false
}

func (c *consoleRoutes) alertsJSON(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	if channels, ok := c.alertSettings(w, r, v); ok {
		writeJSON(w, http.StatusOK, struct {
			Channels []notify.ChannelStatus `json:"channels"`
		}{Channels: channels})
	}
}

func (c *consoleRoutes) alertsPage(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	message := map[string]string{
		"saved": "Channel saved.", "disabled": "Channel disabled.", "sent": "Test notification sent.",
	}[r.URL.Query().Get("status")]
	c.renderAlerts(w, r, v, http.StatusOK, message)
}

func (c *consoleRoutes) renderAlerts(w http.ResponseWriter, r *http.Request, v consoleVisit, status int, message string) {
	channels, ok := c.alertSettings(w, r, v)
	if !ok {
		return
	}
	enabled := make(map[string]bool, len(channels))
	for _, ch := range channels {
		enabled[ch.Kind] = ch.Enabled
	}
	c.render(w, status, "alerts", map[string]any{
		"CSRF": v.CSRF, "Message": message, "Error": status >= 400,
		"Webhook": enabled[notify.WebhookChannel], "Telegram": enabled[notify.TelegramChannel],
		"Managed": len(channels) != 0,
	})
}

type alertInput struct {
	Destination string `json:"destination"`
	Token       string `json:"token"`
}

func readAlertInput(w http.ResponseWriter, r *http.Request, s identity.Session, asJSON, save bool) (alertInput, bool) {
	if !asJSON {
		if !csrfOK(r, s) {
			return alertInput{}, false
		}
		return alertInput{Destination: r.PostForm.Get("destination"), Token: r.PostForm.Get("token")}, true
	}
	if !validConsoleCSRF(r.Header.Get("X-CSRF-Token"), s) {
		return alertInput{}, false
	}
	if !save {
		return alertInput{}, true
	}
	var input alertInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		return alertInput{}, false
	}
	return input, true
}

func (c *consoleRoutes) changeAlert(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	kind, action := r.PathValue("kind"), r.PathValue("action")
	if kind != notify.WebhookChannel && kind != notify.TelegramChannel {
		c.fail(w, r, http.StatusNotFound, "Alert channel not found.")
		return
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	asJSON := mt == "application/json"
	input, ok := readAlertInput(w, r, v.Session, asJSON, action == "save")
	if !ok {
		c.fail(w, r, http.StatusForbidden, "The request could not be verified.")
		return
	}
	if c.alerts == nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Alert channels are temporarily unavailable.")
		return
	}
	ctx, org := r.Context(), v.Principal.OrgID
	var status string
	var err error
	switch action {
	case "save":
		status, err = "saved", c.alerts.Configure(ctx, org, kind, input.Destination, input.Token)
	case "disable":
		status, err = "disabled", c.alerts.Disable(ctx, org, kind)
	case "test":
		if ok, retry := c.alertTests.take(bucketKey{org: org}); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			c.alertReply(w, r, v, asJSON, http.StatusTooManyRequests, "Wait before sending another test.")
			return
		}
		status, err = "sent", c.alerts.SendTest(ctx, org, kind)
	default:
		c.fail(w, r, http.StatusNotFound, "Alert action not found.")
		return
	}
	switch {
	case errors.Is(err, notify.ErrChannelConfig):
		c.alertReply(w, r, v, asJSON, http.StatusBadRequest, "Check the destination and credential.")
	case errors.Is(err, notify.ErrChannelDisabled):
		c.alertReply(w, r, v, asJSON, http.StatusConflict, "Save the channel before sending a test.")
	case errors.Is(err, notify.ErrSend):
		c.alertReply(w, r, v, asJSON, http.StatusBadGateway, "The notification could not be delivered.")
	case err != nil:
		c.alertReply(w, r, v, asJSON, http.StatusServiceUnavailable, "Alert channels are temporarily unavailable.")
	case asJSON:
		writeJSON(w, http.StatusOK, map[string]string{"status": status})
	default:
		http.Redirect(w, r, "/console/alerts?status="+status, http.StatusSeeOther)
	}
}

func (c *consoleRoutes) alertReply(w http.ResponseWriter, r *http.Request, v consoleVisit, asJSON bool, status int, message string) {
	if asJSON {
		writeJSON(w, status, map[string]string{"error": message})
		return
	}
	c.renderAlerts(w, r, v, status, message)
}

func (c *consoleRoutes) incidentsPage(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	if c.incidents == nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Rotation incidents are temporarily unavailable.")
		return
	}
	query := r.URL.Query()
	var run *uuid.UUID
	if raw := query.Get("run"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			c.fail(w, r, http.StatusBadRequest, "Enter a valid rotation run ID.")
			return
		}
		run = &id
	}
	page, _ := strconv.Atoi(query.Get("page"))
	if page < 1 || page > 10000 {
		page = 1
	}
	const pageSize = 25
	rows, err := c.incidents.ListActive(r.Context(), v.Principal.OrgID, run, pageSize+1, (page-1)*pageSize)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Rotation incidents are temporarily unavailable.")
		return
	}
	next := 0
	if len(rows) > pageSize && page < 10000 {
		next = page + 1
	}
	rows = rows[:min(pageSize, len(rows))]
	c.render(w, http.StatusOK, "incidents", map[string]any{
		"CSRF": v.CSRF, "CanDecide": v.AAL >= identity.AAL2, "ShowAlerts": c.alerts != nil,
		"Rows": rows, "Run": run, "Previous": page - 1, "Next": next,
	})
}

func (c *consoleRoutes) decideIncident(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	if !csrfOK(r, v.Session) {
		c.fail(w, r, http.StatusForbidden, "The request could not be verified.")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	action := r.PathValue("action")
	if err != nil || action != "acknowledge" && action != "close" {
		c.fail(w, r, http.StatusNotFound, "Active incident not found.")
		return
	}
	if c.incidents == nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Rotation incidents are temporarily unavailable.")
		return
	}
	ok, err := c.incidents.Decide(r.Context(), v.Principal.OrgID, v.Principal.ID, id, action == "close")
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Rotation incidents are temporarily unavailable.")
		return
	}
	if !ok {
		c.fail(w, r, http.StatusNotFound, "Active incident not found.")
		return
	}
	http.Redirect(w, r, "/console/incidents", http.StatusSeeOther)
}
