package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

const (
	consoleOIDCCallback = "/console/login/oidc/callback"
	consoleOIDCBinding  = "keep_oidc_binding"
)

func (c *consoleRoutes) renderLogin(w http.ResponseWriter, r *http.Request, status int, message string) {
	data := map[string]any{"Error": message, "TokenLogin": true, "OIDCEnabled": true}
	// The org comes from a bookmark or the same-origin form. Never derive it
	// from an unverified IdP response or echo its input before UUID parsing.
	orgText := r.FormValue("org")
	if orgText != "" {
		org, err := uuid.Parse(orgText)
		if err != nil || org == uuid.Nil {
			c.fail(w, r, http.StatusBadRequest, "Organization not available.")
			return
		}
		cfg, err := c.ir.ConsoleOIDC(r.Context(), org)
		if errors.Is(err, identity.ErrOrgNotFound) {
			c.fail(w, r, http.StatusBadRequest, "Organization not available.")
			return
		}
		if err != nil {
			c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
			return
		}
		data["Org"], data["TokenLogin"], data["OIDCEnabled"] = org.String(), cfg.TokenLogin, cfg.Enabled
	}
	c.render(w, status, "login", data)
}

func (c *consoleRoutes) oidcCookie(w http.ResponseWriter, value string, maxAge int) {
	//nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows the https public URL, which a plain-http dev server cannot have
	http.SetCookie(w, &http.Cookie{Name: consoleOIDCBinding, Value: value, Path: consoleOIDCCallback,
		HttpOnly: true, Secure: c.secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func (c *consoleRoutes) oidcStart(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	if len(r.URL.RawQuery) > 2048 || len(r.URL.Query()["org"]) != 1 {
		c.fail(w, r, http.StatusBadRequest, "Sign-in could not start.")
		return
	}
	org, err := uuid.Parse(r.URL.Query().Get("org"))
	if err != nil || org == uuid.Nil || c.oidc == nil {
		c.fail(w, r, http.StatusBadRequest, "Sign-in could not start.")
		return
	}
	start, err := c.oidc.Begin(r.Context(), org)
	if err != nil {
		c.fail(w, r, http.StatusUnauthorized, "Sign-in could not start.")
		return
	}
	c.oidcCookie(w, start.Binding, int((10 * time.Minute).Seconds()))
	// The protocol requires this Location; do not duplicate the authorization
	// URL (and its state/nonce) in a redirect page's HTML.
	w.Header().Set("Location", start.AuthURL)
	w.WriteHeader(http.StatusSeeOther)
}

func (c *consoleRoutes) oidcCallback(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	c.oidcCookie(w, "", -1)
	refuse := func() { c.fail(w, r, http.StatusUnauthorized, "Sign-in failed. Start again from the sign-in page.") }
	if len(r.URL.RawQuery) > 16384 || c.oidc == nil || c.oidcUsers == nil {
		refuse()
		return
	}
	query := r.URL.Query()
	ck, err := r.Cookie(consoleOIDCBinding)
	if err != nil || ck.Value == "" || len(ck.Value) > 128 {
		refuse()
		return
	}
	login, err := c.oidc.Login(r.Context(), c.oidcUsers, ck.Value, query)
	if err != nil {
		refuse()
		return
	}
	handle, session, err := login.OpenSession(r.Context(), c.ir)
	if err != nil {
		refuse()
		return
	}
	c.setSession(w, handle)
	c.bounce(w, c.afterFirstFactor(w, r, session))
}
