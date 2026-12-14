package api

import (
	"net/http"

	"github.com/entire-vc/evc-keep/internal/identity"
)

// showRecoveryCodes is the single response sink that displays a newly issued
// set to its owner. Keep recovery-code disclosure isolated from other handlers.
func (c *consoleRoutes) showRecoveryCodes(w http.ResponseWriter, r *http.Request, s identity.Session, reason string) {
	codes, err := c.ir.IssueRecoveryCodes(r.Context(), s.Principal.OrgID, s.Principal.ID)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable. Your recovery codes were not changed.")
		return
	}
	c.render(w, http.StatusOK, "codes", codesView{CSRF: s.CSRF, Codes: identity.RevealRecoveryCodes(codes), Reason: reason})
}
