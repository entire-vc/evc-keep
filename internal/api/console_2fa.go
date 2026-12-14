package api

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/boombuler/barcode/qr"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/google/uuid"
)

// ConsoleTOTP is what the console needs of the zone's TOTP vault. The seed
// never crosses it: Begin returns the otpauth URI once, for the enrollment
// page, and the rest answer with a bool. cmd/keep-server adapts the vault to
// it and maps the vault's refusals (locked, not enrolled, nothing pending,
// invalid request) to [ErrSecondFactorRefused]; any other error is an
// outage.
type ConsoleTOTP interface {
	// Begin starts an enrollment and returns its otpauth URI, exactly once.
	Begin(ctx context.Context, org, user uuid.UUID, account, issuer string) (otpauthURI string, err error)
	// Confirm checks the first code against the pending enrollment and, on
	// success, makes it the user's factor.
	Confirm(ctx context.Context, org, user uuid.UUID, code string, now time.Time) (bool, error)
	// Verify checks a code against the user's confirmed factor; an accepted
	// step is not accepted again.
	Verify(ctx context.Context, org, user uuid.UUID, code string, now time.Time) (bool, error)
	// Enrolled reports whether the user has a confirmed factor.
	Enrolled(ctx context.Context, org, user uuid.UUID) (bool, error)
}

// ErrSecondFactorRefused is a refusal of the TOTP vault that the console
// answers with 403: the factor is locked, not enrolled, has no enrollment in
// progress, or the request is invalid.
var ErrSecondFactorRefused = errors.New("api: second factor refused")

// secondFactorRequired is condition C of the design: the person has a
// confirmed TOTP, or the organization requires a second factor of everyone.
func (c *consoleRoutes) secondFactorRequired(ctx context.Context, p identity.Principal) (bool, error) {
	enrolled, require, err := c.factorState(ctx, p)
	return enrolled || require, err
}

// factorState reads whether the person has a confirmed TOTP and whether the
// organization requires a second factor.
func (c *consoleRoutes) factorState(ctx context.Context, p identity.Principal) (enrolled, require bool, err error) {
	if c.totp != nil {
		if enrolled, err = c.totp.Enrolled(ctx, p.OrgID, p.ID); err != nil {
			return false, false, err
		}
	}
	if require, err = c.ir.Require2FA(ctx, p.OrgID); err != nil {
		return false, false, err
	}
	return enrolled, require, nil
}

// secondFactorPassed is the gate of accessAAL2 routes. An AAL2 session
// passes; an AAL1 session passes only while the second factor is not
// required of the person. Otherwise a page view is sent to the second step
// and anything else (a decision) is refused with 403 before it reaches the
// approval service, so the request stays as it was. An approval link of the
// person's own organization is remembered for the end of the second step.
// required reports whether the second factor is required (and so was
// passed).
func (c *consoleRoutes) secondFactorPassed(w http.ResponseWriter, r *http.Request, s identity.Session, e consoleRoute) (required, ok bool) {
	required, err := c.secondFactorRequired(r.Context(), s.Principal)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return false, false
	}
	if s.AAL >= identity.AAL2 || !required {
		return required, true
	}
	if r.Method == http.MethodGet {
		if id, org, linked := c.linkedApproval(r, e); linked && org == s.Principal.OrgID {
			c.rememberReturn(w, id)
		}
		http.Redirect(w, r, "/console/login/2fa", http.StatusSeeOther)
		return required, false
	}
	c.fail(w, r, http.StatusForbidden, "A second factor is required. Sign in with your authenticator code first.")
	return required, false
}

// enrollAllowed applies R5. A person with a confirmed TOTP replaces it only
// from an AAL2 session. A person without one enrolls from AAL1 while the
// organization does not require a second factor, or while the host
// administrator's enrollment window is open.
func (c *consoleRoutes) enrollAllowed(ctx context.Context, s identity.Session) (bool, error) {
	enrolled, require, err := c.factorState(ctx, s.Principal)
	if err != nil {
		return false, err
	}
	if enrolled {
		return s.AAL >= identity.AAL2, nil
	}
	if !require {
		return true, nil
	}
	return c.ir.EnrollWindowOpen(ctx, s.Principal.OrgID, s.Principal.ID)
}

type secondStepView struct {
	CSRF      string
	HasTOTP   bool
	CanEnroll bool
	Error     string
}

func (c *consoleRoutes) secondStepPage(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	c.renderSecondStep(w, r, v.Session, http.StatusOK, "")
}

func (c *consoleRoutes) renderSecondStep(w http.ResponseWriter, r *http.Request, s identity.Session, status int, msg string) {
	if s.AAL >= identity.AAL2 {
		http.Redirect(w, r, c.landing(w, r), http.StatusSeeOther)
		return
	}
	enrolled, _, err := c.factorState(r.Context(), s.Principal)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	canEnroll, err := c.enrollAllowed(r.Context(), s)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	c.render(w, status, "second", secondStepView{CSRF: s.CSRF, HasTOTP: enrolled, CanEnroll: canEnroll && c.totp != nil, Error: msg})
}

// secondStep takes exactly one of a TOTP code or a recovery code. On
// success the session is raised to AAL2 under a new handle (the old one is
// closed) and the cookie is replaced. Any refusal (a wrong, replayed or
// malformed code, a used recovery code, a locked factor) is 403 and leaves
// the AAL1 session and its handle as they were. Neither code is echoed,
// logged or journaled here.
func (c *consoleRoutes) secondStep(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	if !sameOrigin(r) || !csrfOK(r, s) {
		c.fail(w, r, http.StatusForbidden, "Request refused.")
		return
	}
	if s.AAL >= identity.AAL2 {
		http.Redirect(w, r, c.landing(w, r), http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.PostForm.Get("code"))
	recovery := strings.TrimSpace(r.PostForm.Get("recovery"))
	if (code == "") == (recovery == "") {
		c.fail(w, r, http.StatusBadRequest, "Enter either an authenticator code or a recovery code.")
		return
	}
	ctx := r.Context()
	var (
		ok     bool
		err    error
		method string
	)
	if code != "" {
		method = identity.MethodTOTP
		if c.totp == nil {
			err = ErrSecondFactorRefused
		} else {
			ok, err = c.totp.Verify(ctx, s.Principal.OrgID, s.Principal.ID, code, c.now())
		}
	} else {
		method = identity.MethodRecovery
		ok, err = c.ir.UseRecoveryCode(ctx, s.Principal.OrgID, s.Principal.ID, recovery)
	}
	switch {
	case errors.Is(err, ErrSecondFactorRefused), errors.Is(err, identity.ErrRecoveryLocked), err == nil && !ok:
		c.renderSecondStep(w, r, s, http.StatusForbidden, "The code was not accepted. A code works once; after five wrong codes the factor is locked for 15 minutes.")
		return
	case err != nil:
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	ck, err := r.Cookie(consoleCookie)
	if err != nil {
		http.Redirect(w, r, "/console/login", http.StatusSeeOther)
		return
	}
	handle, _, err := c.ir.RaiseSession(ctx, ck.Value, method)
	switch {
	case errors.Is(err, identity.ErrUnauthenticated):
		http.Redirect(w, r, "/console/login", http.StatusSeeOther)
		return
	case err != nil:
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	c.setSession(w, handle)
	http.Redirect(w, r, c.landing(w, r), http.StatusSeeOther)
}

type twoFAView struct {
	CSRF          string
	Enrolled      bool
	AAL2          bool
	Required      bool
	CanEnroll     bool
	CanRegenerate bool
}

func (c *consoleRoutes) twoFAPage(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	enrolled, require, err := c.factorState(r.Context(), s.Principal)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	canEnroll, err := c.enrollAllowed(r.Context(), s)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	aal2 := s.AAL >= identity.AAL2
	c.render(w, http.StatusOK, "twofa", twoFAView{CSRF: s.CSRF, Enrolled: enrolled, AAL2: aal2, Required: enrolled || require,
		CanEnroll: canEnroll && c.totp != nil, CanRegenerate: enrolled && aal2})
}

// enrollGate answers a state-changing enrollment request that may not run:
// a foreign origin or bad form token, no TOTP vault, or R5 refusing it.
func (c *consoleRoutes) enrollGate(w http.ResponseWriter, r *http.Request, s identity.Session) bool {
	if !sameOrigin(r) || !csrfOK(r, s) {
		c.fail(w, r, http.StatusForbidden, "Request refused.")
		return false
	}
	if c.totp == nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Two-factor authentication is not available on this server.")
		return false
	}
	allowed, err := c.enrollAllowed(r.Context(), s)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return false
	}
	if !allowed {
		c.fail(w, r, http.StatusForbidden, "You cannot set up two-factor authentication from this session. Sign in with your current factor, or ask the server administrator to reset it.")
		return false
	}
	return true
}

type enrollView struct {
	CSRF string
	URI  string
	QR   template.HTML
}

// enrollBegin shows the otpauth URI and its QR code: the only response that
// ever carries the seed. It is not stored or logged here; the page is
// no-store like every console page.
func (c *consoleRoutes) enrollBegin(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	if !c.enrollGate(w, r, s) {
		return
	}
	uri, err := c.totp.Begin(r.Context(), s.Principal.OrgID, s.Principal.ID, s.Principal.ID.String(), c.issuer)
	switch {
	case errors.Is(err, ErrSecondFactorRefused):
		c.fail(w, r, http.StatusForbidden, "Two-factor authentication cannot be set up for this account.")
		return
	case err != nil:
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	qr, err := qrSVG(uri)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	c.render(w, http.StatusOK, "enroll", enrollView{CSRF: s.CSRF, URI: uri, QR: qr})
}

type codesView struct {
	CSRF   string
	Codes  []string
	Reason string
}

// enrollConfirm checks the first code against the pending enrollment. On
// success the factor is the person's, the enrollment window closes, the
// event is journaled and a new set of recovery codes is shown, once.
func (c *consoleRoutes) enrollConfirm(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	if !c.enrollGate(w, r, s) {
		return
	}
	ctx := r.Context()
	ok, err := c.totp.Confirm(ctx, s.Principal.OrgID, s.Principal.ID, strings.TrimSpace(r.PostForm.Get("code")), c.now())
	switch {
	case errors.Is(err, ErrSecondFactorRefused), err == nil && !ok:
		c.fail(w, r, http.StatusForbidden, "The code was not accepted. Start the setup again if the code keeps failing.")
		return
	case err != nil:
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	if err := c.ir.RecordTOTPEnrolled(ctx, s.Principal); err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	c.showRecoveryCodes(w, r, s, "Two-factor authentication is set up.")
}

// newRecoveryCodes replaces the person's recovery codes; only from AAL2 and
// only with a confirmed TOTP (R4).
func (c *consoleRoutes) newRecoveryCodes(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	if !sameOrigin(r) || !csrfOK(r, s) {
		c.fail(w, r, http.StatusForbidden, "Request refused.")
		return
	}
	enrolled, _, err := c.factorState(r.Context(), s.Principal)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	if !enrolled || s.AAL < identity.AAL2 {
		c.fail(w, r, http.StatusForbidden, "New recovery codes need a session signed in with your second factor.")
		return
	}
	c.showRecoveryCodes(w, r, s, "Your previous recovery codes no longer work.")
}

// qrSVG draws the QR code of text as inline SVG: one path of unit squares,
// built from module coordinates only, so the markup carries no text of the
// input and needs neither a script nor an image request under the console
// CSP.
func qrSVG(text string) (template.HTML, error) {
	code, err := qr.Encode(text, qr.M, qr.Auto)
	if err != nil {
		return "", err
	}
	const quiet = 4
	b := code.Bounds()
	n := b.Dx() + 2*quiet
	var path strings.Builder
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if r, _, _, _ := code.At(x, y).RGBA(); r == 0 {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x-b.Min.X+quiet, y-b.Min.Y+quiet)
			}
		}
	}
	//nolint:gosec // G203: the markup is built from integers only, never from the encoded text
	return template.HTML(fmt.Sprintf(`<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" role="img" aria-label="QR code of the setup key" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="%s"/></svg>`,
		n, n, n, n, path.String())), nil
}
