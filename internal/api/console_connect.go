package api

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

// Connect deliberately does not use the console's conditional second-factor
// policy: issuing an installation credential always requires a human at AAL2.
type consoleConnectRoutes struct {
	*consoleRoutes
	service identity.DeviceConnectService
}

func registerConsoleConnect(mux *http.ServeMux, logger *slog.Logger, ir *identity.Repo, totp ConsoleTOTP, publicURL string, service identity.DeviceConnectService) {
	c := &consoleConnectRoutes{newConsoleRoutes(ir, nil, totp, publicURL), service}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		mux.Handle(method+" /console/connect", logged("/console/connect", logger, c.serve))
	}
}

func (c *consoleConnectRoutes) serve(w http.ResponseWriter, r *http.Request) {
	consoleHeaders(w)
	w.Header().Set("Pragma", "no-cache")
	s, ok, err := c.session(r)
	if err != nil {
		c.unavailable(w, http.StatusServiceUnavailable)
		return
	}
	if !ok {
		if r.Method == http.MethodGet && validConnectQuery(r.URL.Query()) {
			c.rememberConnectReturn(w, r.URL.Query().Get("code"))
			http.Redirect(w, r, "/console/login", http.StatusSeeOther)
		} else {
			c.unavailable(w, http.StatusForbidden)
		}
		return
	}
	// Preserve the looked-up Session, including its CSRF and current AAL.
	c.handle(w, r, consoleVisit{Session: s})
}

func validConnectQuery(query url.Values) bool {
	return len(query) == 1 && len(query["code"]) == 1 && validConnectUserCode(query.Get("code"))
}

func (c *consoleConnectRoutes) handle(w http.ResponseWriter, r *http.Request, visit consoleVisit) {
	consoleHeaders(w)
	w.Header().Set("Pragma", "no-cache")
	s := visit.Session
	if s.Principal.Kind != identity.KindUser || s.Principal.ID == uuid.Nil || s.Principal.OrgID == uuid.Nil {
		c.unavailable(w, http.StatusForbidden)
		return
	}
	if s.AAL != identity.AAL2 {
		if s.AAL == identity.AAL1 && r.Method == http.MethodGet && validConnectQuery(r.URL.Query()) {
			c.rememberConnectReturn(w, r.URL.Query().Get("code"))
			c.renderConnect(w, http.StatusForbidden, deviceConnectPageView{State: "reauth"})
		} else {
			c.unavailable(w, http.StatusForbidden)
		}
		return
	}
	if c.service == nil {
		c.unavailable(w, http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		c.page(w, r, s)
		return
	}
	c.decide(w, r, s)
}

func (c *consoleConnectRoutes) page(w http.ResponseWriter, r *http.Request, s identity.Session) {
	if !validConnectQuery(r.URL.Query()) {
		c.unavailable(w, http.StatusBadRequest)
		return
	}
	code := r.URL.Query().Get("code")
	v, err := c.service.DescribeConnect(r.Context(), s, code)
	if err != nil {
		c.serviceError(w, err)
		return
	}
	if !c.validSnapshot(v) {
		c.unavailable(w, http.StatusGone)
		return
	}
	view := deviceConnectPageView{CSRF: s.CSRF, UserCode: code, RequestID: v.RequestID.String(), Client: v.Client, Label: v.Label, State: v.State, Profile: v.Profile, Sponsor: s.Principal.ID.String(), ExpiresAt: when(v.ExpiresAt)}
	if v.SupersedesConnectionID != nil {
		view.SupersedesConnectionID = v.SupersedesConnectionID.String()
	}
	for _, choice := range v.Choices {
		view.Choices = append(view.Choices, deviceConnectChoiceView{OrgID: choice.OrgID.String(), Scope: choice.Scope, ConfirmationHash: choice.ConfirmationHash})
	}
	c.renderConnect(w, http.StatusOK, view)
}

func (c *consoleConnectRoutes) validSnapshot(v identity.DeviceConnectView) bool {
	return v.RequestID != uuid.Nil && v.Client == "bb-plugin" && v.Profile == "bb-plugin" && v.ExpiresAt.After(c.now()) && (v.State == "pending" || v.State == "approved" || v.State == "denied")
}

func (c *consoleConnectRoutes) decide(w http.ResponseWriter, r *http.Request, s identity.Session) {
	if !c.connectSameOrigin(r) || !csrfOK(r, s) {
		c.unavailable(w, http.StatusForbidden)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" || !connectDecisionFields(r.PostForm) {
		c.unavailable(w, http.StatusBadRequest)
		return
	}
	p := r.PostForm
	requestID, requestOK := canonicalID(p.Get("request_id"))
	orgID, orgOK := canonicalID(p.Get("org_id"))
	decision := p.Get("decision")
	if !requestOK || !orgOK || !validConnectUserCode(p.Get("code")) || (decision != "approve" && decision != "deny") {
		c.unavailable(w, http.StatusBadRequest)
		return
	}
	v, err := c.service.DescribeConnect(r.Context(), s, p.Get("code"))
	if err != nil {
		c.serviceError(w, err)
		return
	}
	if !c.validSnapshot(v) || v.State != "pending" || v.RequestID != requestID {
		c.unavailable(w, http.StatusConflict)
		return
	}
	var supersedes uuid.UUID
	if raw := p.Get("supersedes_connection_id"); raw != "" {
		var ok bool
		supersedes, ok = canonicalID(raw)
		if !ok {
			c.unavailable(w, http.StatusBadRequest)
			return
		}
	}
	if v.SupersedesConnectionID == nil && supersedes != uuid.Nil ||
		v.SupersedesConnectionID != nil && *v.SupersedesConnectionID != supersedes {
		c.unavailable(w, http.StatusForbidden)
		return
	}
	choice := identity.DeviceConnectDecision{SupersedesConnectionID: supersedes, RequestID: requestID, UserCode: p.Get("code"), Decision: decision, OrgID: orgID, Scope: p.Get("scope"), ConfirmationHash: p.Get("confirmation_hash")}
	matched := false
	for _, server := range v.Choices {
		if server.OrgID == choice.OrgID && server.Scope == choice.Scope && len(server.ConfirmationHash) == 64 && subtle.ConstantTimeCompare([]byte(server.ConfirmationHash), []byte(choice.ConfirmationHash)) == 1 {
			matched = true
		}
	}
	if !matched {
		c.unavailable(w, http.StatusForbidden)
		return
	}
	// The service rechecks live roles and the immutable binding atomically;
	// the browser never supplies a principal, sponsor, profile or device code.
	if err := c.service.DecideConnect(r.Context(), s, choice); err != nil {
		c.serviceError(w, err)
		return
	}
	state := "approved"
	if decision == "deny" {
		state = "denied"
	}
	c.renderConnect(w, http.StatusOK, deviceConnectPageView{State: state})
}

func connectDecisionFields(p url.Values) bool {
	allowed := [...]string{"csrf", "code", "request_id", "org_id", "scope", "confirmation_hash", "decision"}
	fields := len(allowed)
	if value, ok := p["supersedes_connection_id"]; ok {
		if len(value) != 1 || value[0] == "" {
			return false
		}
		fields++
	}
	if len(p) != fields {
		return false
	}
	for _, name := range allowed {
		if len(p[name]) != 1 || p.Get(name) == "" {
			return false
		}
	}
	return true
}

func (c *consoleRoutes) connectSameOrigin(r *http.Request) bool {
	if !sameOrigin(r) || len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Sec-Fetch-Site")) > 1 {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return true // sameOrigin already required Sec-Fetch-Site: same-origin.
	}
	u, err := url.Parse(origin)
	scheme := "http"
	if c.secure {
		scheme = "https"
	}
	return err == nil && u.Scheme == scheme && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.Opaque == ""
}

func (c *consoleConnectRoutes) serviceError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	if errors.Is(err, identity.ErrDeviceDenied) {
		status = http.StatusForbidden
	} else if errors.Is(err, identity.ErrDeviceDecided) {
		status = http.StatusConflict
	} else if errors.Is(err, identity.ErrDeviceUnavailable) {
		status = http.StatusGone
	}
	c.unavailable(w, status)
}

func (c *consoleConnectRoutes) unavailable(w http.ResponseWriter, status int) {
	c.renderConnect(w, status, deviceConnectPageView{State: "unavailable"})
}

func (c *consoleConnectRoutes) renderConnect(w http.ResponseWriter, status int, view deviceConnectPageView) {
	var body bytes.Buffer
	if err := consoleConnectTemplates.ExecuteTemplate(&body, "connect", view); err != nil {
		status = http.StatusServiceUnavailable
		body.Reset()
		body.WriteString("Connection unavailable.")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}
