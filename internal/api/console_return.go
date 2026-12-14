package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// An approval link (/console/approvals/<id>, as the API, the CLI and the chat
// notice print it, with no query) opened without a session goes to the
// sign-in page of the approval's organization, so the identity provider's
// button is there at once. The approval's id rides through sign-in in a
// cookie, and the sign-in, second step included, ends on that card instead
// of the list. The organization comes from the server's own lookup of the id,
// never from the request; an id that does not resolve changes nothing.

const (
	consoleReturnCookie = "keep_console_return"
	consoleReturnTTL    = 10 * time.Minute
	// consoleApprovalPage identifies the approval page view allowed as a
	// sign-in destination.
	consoleApprovalPage = "GET /console/approvals/{id}"
	consoleApprovalList = "/console/approvals"
	// consoleSecondStep is the second-factor form a sign-in goes to when
	// the second factor is required.
	consoleSecondStep = "/console/login/2fa"
)

// approvalOrgs resolves an approval id to its organization before any
// session; *deployment.Repo implements it (mergedApprovals forwards to it).
type approvalOrgs interface {
	ApprovalOrg(ctx context.Context, id uuid.UUID) (uuid.UUID, error)
}

// linkedApproval is the approval a page view of /console/approvals/{id}
// names, and its organization. ok is false for any other route, an id not in
// canonical form, an unknown id and a failed lookup: the caller then answers
// exactly as it did before approval links knew their organization.
func (c *consoleRoutes) linkedApproval(r *http.Request, e consoleRoute) (id, org uuid.UUID, ok bool) {
	if e.method+" "+e.pattern != consoleApprovalPage || c.orgs == nil {
		return uuid.Nil, uuid.Nil, false
	}
	if id, ok = canonicalID(r.PathValue("id")); !ok {
		return uuid.Nil, uuid.Nil, false
	}
	org, err := c.orgs.ApprovalOrg(r.Context(), id)
	if err != nil || org == uuid.Nil {
		return uuid.Nil, uuid.Nil, false
	}
	return id, org, true
}

// canonicalID accepts only the lower-case hyphenated form the server prints:
// uuid.Parse alone also takes urn:uuid:, braces, upper case and no hyphens.
func canonicalID(s string) (uuid.UUID, bool) {
	id, err := uuid.Parse(s)
	if err != nil || id == uuid.Nil || id.String() != s {
		return uuid.Nil, false
	}
	return id, true
}

// returnPath takes a finished sign-in to a connect request, a host mapping, an
// approval card, or the list. Each path is same-origin and built from validated
// identifiers.
func returnPath(value string) string {
	if path, ok := connectReturnPath(value); ok {
		return path
	}
	if path, ok := mappingReturnPath(value); ok {
		return path
	}
	id, ok := canonicalID(value)
	if !ok {
		return consoleApprovalList
	}
	return consoleApprovalList + "/" + id.String()
}

func (c *consoleRoutes) returnCookie(w http.ResponseWriter, value string, maxAge int) {
	//nolint:gosec // G124: HttpOnly and SameSite=Lax are set (Lax so the cookie reaches the callback the identity provider opens); Secure follows the https public URL, which a plain-http dev server cannot have
	http.SetCookie(w, &http.Cookie{Name: consoleReturnCookie, Value: value, Path: consolePath, HttpOnly: true, Secure: c.secure,
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

// rememberReturn keeps the approval's id for the end of sign-in.
func (c *consoleRoutes) rememberReturn(w http.ResponseWriter, id uuid.UUID) {
	c.returnCookie(w, id.String(), int(consoleReturnTTL/time.Second))
}

// landing spends the return cookie and resolves its same-origin destination.
func (c *consoleRoutes) landing(w http.ResponseWriter, r *http.Request) string {
	ck, err := r.Cookie(consoleReturnCookie)
	if err != nil {
		return consoleApprovalList
	}
	c.returnCookie(w, "", -1)
	return returnPath(ck.Value)
}
