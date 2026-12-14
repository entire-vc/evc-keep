package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/catalog"
	"github.com/entire-vc/evc-keep/internal/deployment"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/identity/oidc"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/entire-vc/evc-keep/internal/rotation"
	"github.com/entire-vc/evc-keep/internal/tenancy"
	"github.com/entire-vc/evc-keep/pkg/runnerproto"
	"github.com/google/uuid"
)

// ApprovalService is the durable approval boundary the console reads and
// decides through. It carries references and metadata only; *deployment.Repo
// implements it.
type ApprovalService interface {
	ListApprovals(ctx context.Context, org uuid.UUID, limit int) ([]deployment.Approval, error)
	GetApproval(ctx context.Context, org, id uuid.UUID) (deployment.Approval, error)
	Decide(ctx context.Context, in deployment.DecideInput) (deployment.DecideResult, error)
}

const (
	consoleCookie = "keep_console"
	consolePath   = "/console"
	// consoleCSP forbids every script, inline or not, every foreign origin and
	// every embedding. Styles and brand assets (favicons and CSS mask) come
	// strictly from this origin.
	consoleCSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	// networkWarning is shown verbatim whenever a request carries network destinations.
	networkWarning = "Pinning restricts where the value can go, not what is done with it. If the token can write to an approved API (a gist, an issue), that is a channel too."
)

// consoleRoutes serves Keep's script-free web console.
type consoleRoutes struct {
	ir          *identity.Repo
	svc         ApprovalService
	policies    *deployment.Repo
	credentials consoleCredentials
	orgs        approvalOrgs
	totp        ConsoleTOTP
	oidc        *oidc.RP
	oidcUsers   *oidc.Users
	alerts      ConsoleAlertChannels
	incidents   *rotation.IncidentRepo
	alertTests  *limiter
	secure      bool
	issuer      string
	now         func() time.Time
}

// consoleAccess is what a console route asks of the visitor before its
// handler runs. The dispatcher enforces it; a handler never re-derives it.
type consoleAccess int

const (
	// accessPublic: no session (the sign-in form, the stylesheet).
	accessPublic consoleAccess = iota
	// accessAnySession: any signed-in principal at any level (sign-out).
	accessAnySession
	// accessAAL1: a person at any level: the second sign-in step and
	// enrollment, whose own rules (R5) the handler applies.
	accessAAL1
	// accessAAL2: a person who passed the second factor whenever it is
	// required of them (a confirmed TOTP or the organization's setting).
	accessAAL2
	// accessOrgAdmin requires AAL2 independently of the organization policy.
	accessOrgAdmin
	// accessOrgAdminRead applies the usual second-factor policy to an org admin.
	accessOrgAdminRead
)

type consoleRoute struct {
	method, pattern string
	access          consoleAccess
	h               func(http.ResponseWriter, *http.Request, consoleVisit)
}

// consoleVisit is the resolved visitor of a session route. SecondFactor is
// set on accessAAL2 routes: true when the second factor is required of this
// person (and so was passed, since the route ran).
type consoleVisit struct {
	identity.Session
	SecondFactor bool
}

func newConsoleRoutes(ir *identity.Repo, svc ApprovalService, totp ConsoleTOTP, publicURL string) *consoleRoutes {
	issuer := "Keep"
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		issuer = "Keep " + u.Hostname()
	}
	orgs, _ := svc.(approvalOrgs)
	return &consoleRoutes{ir: ir, svc: svc, orgs: orgs, totp: totp, secure: strings.HasPrefix(publicURL, "https://"), issuer: issuer, now: time.Now}
}

// table is every console route with the access it requires.
func (c *consoleRoutes) table() []consoleRoute {
	return []consoleRoute{
		{"GET", "/console", accessPublic, c.root},
		{"GET", "/console/login", accessPublic, c.loginPage},
		{"POST", "/console/login", accessPublic, c.login},
		{"GET", "/console/login/oidc", accessPublic, c.oidcStart},
		{"GET", "/console/login/oidc/callback", accessPublic, c.oidcCallback},
		{"GET", "/console/console.css", accessPublic, c.css},
		{"GET", "/favicon.ico", accessPublic, c.faviconICO},
		{"GET", "/favicon.svg", accessPublic, c.faviconSVG},
		{"GET", "/apple-touch-icon.png", accessPublic, c.appleTouchIcon},
		{"POST", "/console/logout", accessAnySession, c.logout},
		{"GET", "/console/login/2fa", accessAAL1, c.secondStepPage},
		{"POST", "/console/login/2fa", accessAAL1, c.secondStep},
		{"GET", "/console/2fa", accessAAL1, c.twoFAPage},
		{"POST", "/console/2fa/begin", accessAAL1, c.enrollBegin},
		{"POST", "/console/2fa/confirm", accessAAL1, c.enrollConfirm},
		{"POST", "/console/2fa/recovery-codes", accessAAL1, c.newRecoveryCodes},
		{"GET", consoleOrgMembersPath, accessOrgAdmin, c.orgMembers},
		{"POST", consoleOrgMembersPath, accessOrgAdmin, c.saveOrgMember},
		{"GET", consoleOrgAuthPath, accessOrgAdmin, c.orgAuth},
		{"POST", consoleOrgAuthPath + "/oidc", accessOrgAdmin, c.saveOrgOIDC},
		{"POST", consoleOrgAuthPath + "/2fa", accessOrgAdmin, c.saveOrg2FA},
		{"GET", consolePoliciesPath, accessOrgAdmin, c.getPolicies},
		{"POST", consolePoliciesPath, accessOrgAdmin, c.savePolicies},
		{"POST", consolePoliciesPath + "/preview", accessOrgAdmin, c.previewPolicies},
		{"GET", consoleAgentsPath, accessOrgAdmin, c.listAgents},
		{"POST", consoleAgentsPath, accessOrgAdmin, c.createAgent},
		{"GET", consoleAgentsPath + "/{agent_id}", accessOrgAdmin, c.agentPage},
		{"POST", consoleAgentsPath + "/{agent_id}/grants", accessOrgAdmin, c.changeAgentGrant},
		{"POST", consoleAgentsPath + "/{agent_id}/tokens", accessOrgAdmin, c.issueAgentBearer},
		{"POST", consoleAgentsPath + "/{agent_id}/tokens/{token_id}/revoke", accessOrgAdmin, c.revokeAgentBearer},
		{"GET", consoleRunnersPath, accessOrgAdmin, c.runnersPage},
		{"POST", consoleRunnersPath, accessOrgAdmin, c.issueRunnerEnroll},
		{"GET", "/console/approvals", accessAAL2, c.list},
		{"GET", "/console/approvals/{id}", accessAAL2, c.card},
		{"POST", "/console/approvals/{id}/decision", accessAAL2, c.decide},
		{"GET", "/console/alerts", accessOrgAdmin, c.alertsPage},
		{"GET", consoleAlertChannelsPath, accessOrgAdmin, c.alertsJSON},
		{"POST", consoleAlertChannelsPath + "/{kind}/{action}", accessOrgAdmin, c.changeAlert},
		{"GET", "/console/incidents", accessOrgAdminRead, c.incidentsPage},
		{"POST", "/console/incidents/{id}/{action}", accessOrgAdmin, c.decideIncident},
	}
}

func registerConsoleWithLimits(mux *http.ServeMux, logger *slog.Logger, ir *identity.Repo, svc ApprovalService, policies *deployment.Repo, totp ConsoleTOTP, publicURL string, users *oidc.Users, rp *oidc.RP, trusted []netip.Prefix, authCfg CatalogLimit, alerts ConsoleAlertChannels, incidents *rotation.IncidentRepo, credentials consoleCredentials) {
	c := newConsoleRoutes(ir, svc, totp, publicURL)
	c.policies, c.credentials = policies, credentials
	if rp == nil {
		rp = oidc.New(oidc.Options{Providers: oidc.ConfiguredProviders{Repo: ir}, CallbackURL: strings.TrimRight(publicURL, "/") + consoleOIDCCallback})
	}
	c.oidc, c.oidcUsers = rp, users
	c.alerts, c.incidents = alerts, incidents
	c.alertTests = newLimiter(CatalogLimit{PerMinute: 6, Burst: 2})
	authLimiter := newLimiter(limitWithDefaults(authCfg, defaultAuthPerMinute, defaultAuthBurst))
	for _, e := range c.table() {
		h := c.serve(e)
		if e.method == http.MethodPost && (e.pattern == "/console/login" || e.pattern == "/console/login/2fa") {
			h = ipRateLimit(authLimiter, trusted, func(w http.ResponseWriter, r *http.Request) {
				c.fail(w, r, http.StatusTooManyRequests, "Too many attempts; retry later.")
			}, h)
		}
		mux.Handle(e.method+" "+e.pattern, logged(e.pattern, logger, h))
	}
}

// serve applies the route's access before its handler: a session for every
// non-public route, a person for every route but sign-out, and the second
// factor on accessAAL2 routes whenever it is required.
func (c *consoleRoutes) serve(e consoleRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		consoleHeaders(w)
		if e.access == accessPublic {
			e.h(w, r, consoleVisit{})
			return
		}
		if e.access == accessOrgAdmin {
			c.serveOrgAdmin(w, r, e)
			return
		}
		s, ok := c.authed(w, r, e)
		if !ok {
			return
		}
		v := consoleVisit{Session: s}
		if e.access != accessAnySession && !c.humanOnly(w, r, s) {
			return
		}
		if e.access == accessOrgAdminRead && !c.orgAdmin(w, r, s) {
			return
		}
		if e.access == accessAAL2 || e.access == accessOrgAdminRead {
			if v.SecondFactor, ok = c.secondFactorPassed(w, r, s, e); !ok {
				return
			}
		}
		e.h(w, r, v)
	}
}

func consoleHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", consoleCSP)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
}

// sameOrigin is the first CSRF barrier: a state-changing request must come
// from this very origin. With neither header present the client is unknown
// and is refused. The pages send Referrer-Policy: no-referrer, under which a
// browser writes "Origin: null" even on a same-origin form post; that one
// spelling is accepted only when Sec-Fetch-Site vouches for it.
func sameOrigin(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return site == "same-origin"
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && u.Host == r.Host
}

func (c *consoleRoutes) session(r *http.Request) (identity.Session, bool, error) {
	ck, err := r.Cookie(consoleCookie)
	if err != nil || ck.Value == "" {
		return identity.Session{}, false, nil
	}
	s, err := c.ir.LookupSession(r.Context(), ck.Value)
	if err != nil {
		if errors.Is(err, identity.ErrUnauthenticated) {
			return identity.Session{}, false, nil
		}
		return identity.Session{}, false, err
	}
	return s, true, nil
}

// authed resolves the session or answers the request itself (redirect to the
// login page, or 503 when the backend is down) and reports false. An approval
// link goes to the sign-in page of its organization and is remembered for
// the end of sign-in.
func (c *consoleRoutes) authed(w http.ResponseWriter, r *http.Request, e consoleRoute) (identity.Session, bool) {
	consoleHeaders(w)
	s, ok, err := c.session(r)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return identity.Session{}, false
	}
	if !ok {
		login := "/console/login"
		if id, org, linked := c.linkedApproval(r, e); linked {
			c.rememberReturn(w, id)
			login += "?org=" + org.String()
		}
		http.Redirect(w, r, login, http.StatusSeeOther)
		return identity.Session{}, false
	}
	return s, true
}

func (c *consoleRoutes) canApprove(ctx context.Context, p identity.Principal, scope tenancy.Scope) (bool, error) {
	if p.Kind != identity.KindUser {
		return false, nil
	}
	// A token narrower than the secret's scope does not reach it.
	if p.Scope != "" && p.Scope != scope.String() && p.Scope != tenancy.Org(p.OrgID).String() {
		return false, nil
	}
	perms, err := catalog.PermissionsAt(ctx, c.ir, tenancy.Context{Org: p.OrgID, Principal: principalToTenancy(p)}, scope)
	if err != nil {
		return false, err
	}
	return perms[identity.PermApprove], nil
}

func isRequester(a deployment.Approval, p identity.Principal) bool {
	return a.Requester.Type == "user" && a.Requester.ID == p.ID.String()
}

// --- views: the only data the templates see; names, ids and closed enums.

type targetRow struct{ Name, Value string }

type cardView struct {
	CSRF         string
	ID           string
	Status       string
	StatusText   string
	Requested    string
	Expires      string
	Decided      string
	Reason       string
	Hash         string
	TargetKey    string
	Requester    string
	Sponsor      string
	RequestID    string
	Secret       string
	Class        string
	Scope        string
	Runner       string
	Target       []targetRow
	NetAllowlist []string
	NetWarning   string
	CanDecide    bool
	Note         string
	// NoSecondFactor warns that the decision is made on one factor only:
	// the person has no TOTP and the organization does not require one.
	NoSecondFactor bool
	Operation      string
	ApproveLabel   string
}

type listRow struct {
	ID, Secret, Class, Target, Requester, Status, StatusText, Expires string
}

var statusText = map[string]string{"requested": "awaiting decision", "approved": "approved", "rejected": "rejected", "expired": "expired"}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}

func rows(t runnerproto.Target) []targetRow {
	out := []targetRow{{"Type", string(t.Kind)}, {"Path", t.Path}}
	add := func(name, v string) {
		if v != "" {
			out = append(out, targetRow{name, v})
		}
	}
	add("Field", t.Field)
	add("Unit", t.Unit)
	add("Consumer", t.Consumer)
	return append(out, targetRow{"Mode", fmt.Sprintf("%04o", t.Mode)}, targetRow{"uid / gid", fmt.Sprintf("%d / %d", t.UID, t.GID)})
}

func toCard(a deployment.Approval, csrf string) cardView {
	v := cardView{CSRF: csrf, ID: a.ID.String(), Status: a.Status, StatusText: statusText[a.Status], Requested: when(a.RequestedAt), Expires: when(a.ExpiresAt),
		Decided: when(a.DecidedAt), Reason: a.Reason, Hash: a.BindingHash, TargetKey: a.TargetKey, Requester: string(a.Requester.Type) + " " + a.Requester.ID, Sponsor: a.Requester.SponsorID,
		RequestID: a.RequestID, Secret: a.SecretName, Class: a.SecretClass, Scope: a.Scope.String(), Runner: a.RunnerID.String(), NetAllowlist: a.NetAllowlist}
	v.Target = rows(a.Target)
	v.ApproveLabel = "Approve"
	if a.Adopt {
		v.Operation = "Read-only YAML adoption"
		v.ApproveLabel = "Approve adoption"
		v.Target = []targetRow{{"Version", a.VersionID.String()}, {"Type", string(a.Target.Kind)}, {"Path", a.Target.Path}, {"Field", a.Target.Field}}
	}
	if e := a.Exec; e != nil {
		d := e.Digest
		if len(d) > 16 {
			d = d[:16]
		}
		v.Target = []targetRow{{"Type", "exec"}, {"Template", e.TemplateID}, {"Template digest", d}, {"Network", e.Mode}}
		if e.ReplacementVersionID != "" {
			v.Target = append(v.Target, targetRow{"Expected version", a.VersionID.String()}, targetRow{"Replacement version", e.ReplacementVersionID})
		} else {
			v.Target = append(v.Target, targetRow{"Parameters", strings.Join(e.ParamNames, ", ")})
		}
	}
	if len(a.NetAllowlist) > 0 {
		v.NetWarning = networkWarning
	}
	if a.Retire {
		v.Operation = "Retire a carrier"
		v.ApproveLabel = "Approve retirement"
		v.Runner = "none: no job is sent"
		v.Target = []targetRow{{"Action", "retire"}, {"Carrier", a.CarrierID.String()}, {"Host", a.Host}, {"Type", string(a.Target.Kind)}, {"Path", a.Target.Path}}
		if a.Target.Field != "" {
			v.Target = append(v.Target, targetRow{"Field", a.Target.Field})
		}
		v.Target = append(v.Target, targetRow{"Plan", "the place stops being managed: no verify, rotation or deployment; history stays"})
	}
	if a.Rotate {
		v.Runner = "every registered carrier of the secret"
		v.Target = []targetRow{{"Action", "rotate"}, {"Plan", "new version on every carrier, old version revoked only after all confirm it"}}
	}
	return v
}

// --- handlers

func (c *consoleRoutes) root(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	http.Redirect(w, r, "/console/approvals", http.StatusSeeOther)
}

func (c *consoleRoutes) css(w http.ResponseWriter, _ *http.Request, _ consoleVisit) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(consoleStyle))
}

func (c *consoleRoutes) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = consoleTemplates.ExecuteTemplate(w, name, data)
}

func (c *consoleRoutes) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	consoleHeaders(w)
	c.render(w, status, "error", map[string]any{"Message": msg, "RequestID": reqid.FromContext(r.Context())})
}

func (c *consoleRoutes) loginPage(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	c.renderLogin(w, r, http.StatusOK, "")
}

func (c *consoleRoutes) login(w http.ResponseWriter, r *http.Request, _ consoleVisit) {
	if !sameOrigin(r) {
		c.fail(w, r, http.StatusForbidden, "Request refused: foreign origin.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		c.fail(w, r, http.StatusBadRequest, "Malformed request.")
		return
	}
	handle, s, err := c.ir.OpenConsoleTokenSession(r.Context(), identity.NewToken(strings.TrimSpace(r.PostForm.Get("token"))))
	switch {
	case errors.Is(err, identity.ErrUnauthenticated):
		c.renderLogin(w, r, http.StatusUnauthorized, "Sign-in failed.")
		return
	case err != nil:
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	c.setSession(w, handle)
	// A same-origin form post: the redirect stays same-site.
	http.Redirect(w, r, c.afterFirstFactor(w, r, s), http.StatusSeeOther)
}

// afterFirstFactor is where a sign-in goes once its first factor opened the
// session: a fixed console path, never one taken from the request.
func (c *consoleRoutes) afterFirstFactor(w http.ResponseWriter, r *http.Request, s identity.Session) string {
	// The session is AAL1. When the second factor is required of this person
	// the next stop is its form, and an approval link's return cookie waits
	// for it; otherwise the linked card or the requests. A failed check sends
	// the visitor on as well: the requests' gate fails closed on its own.
	if s.Principal.Kind == identity.KindUser {
		if required, err := c.secondFactorRequired(r.Context(), s.Principal); err == nil && required {
			return consoleSecondStep
		}
	}
	return c.landing(w, r)
}

// bounce ends a sign-in that an identity provider's redirect brought in: a
// 200 page whose refresh (and, for a browser that ignores it, visible link)
// goes on to next. A redirect would continue the provider's chain, which a
// browser treats as cross-site when the provider is on another site, and
// the SameSite=Strict session cookie would be held back on the next page; a
// navigation a Keep page starts is same-site. next is a fixed console path.
// The page's own address is the callback URL with its spent code and state:
// a replay of it is refused, and no-referrer keeps it off the next request.
func (c *consoleRoutes) bounce(w http.ResponseWriter, next string) {
	consoleHeaders(w)
	c.render(w, http.StatusOK, "bounce", map[string]any{"Next": next})
}

// setSession puts a session handle into the console cookie.
func (c *consoleRoutes) setSession(w http.ResponseWriter, handle string) {
	//nolint:gosec // G124: HttpOnly and SameSite=Strict are set; Secure follows the https public URL, which a plain-http dev server cannot have
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: handle, Path: consolePath, HttpOnly: true, Secure: c.secure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(identity.SessionTTL / time.Second)})
}

func (c *consoleRoutes) logout(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	if !sameOrigin(r) || !csrfOK(r, v.Session) {
		c.fail(w, r, http.StatusForbidden, "Request refused.")
		return
	}
	if ck, err := r.Cookie(consoleCookie); err == nil {
		_ = c.ir.CloseSession(r.Context(), ck.Value)
	}
	//nolint:gosec // G124: expiring cookie; same attributes as the one it replaces
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: "", Path: consolePath, HttpOnly: true, Secure: c.secure, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	c.returnCookie(w, "", -1)
	http.Redirect(w, r, "/console/login", http.StatusSeeOther)
}

func csrfOK(r *http.Request, s identity.Session) bool {
	r.Body = http.MaxBytesReader(nil, r.Body, 16384)
	if r.ParseForm() != nil {
		return false
	}
	return validConsoleCSRF(r.PostForm.Get("csrf"), s)
}

func validConsoleCSRF(got string, s identity.Session) bool {
	return got != "" && len(got) == len(s.CSRF) && subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) == 1
}

func (c *consoleRoutes) humanOnly(w http.ResponseWriter, r *http.Request, s identity.Session) bool {
	if s.Principal.Kind != identity.KindUser {
		c.fail(w, r, http.StatusForbidden, "Only a human approves. An agent never approves a request.")
		return false
	}
	return true
}

func (c *consoleRoutes) list(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	if c.svc == nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Approval service unavailable.")
		return
	}
	all, err := c.svc.ListApprovals(r.Context(), s.Principal.OrgID, 100)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	var out []listRow
	allowed := map[string]bool{}
	for _, a := range all {
		key := a.Scope.String()
		yes, seen := allowed[key]
		if !seen {
			if yes, err = c.canApprove(r.Context(), s.Principal, a.Scope); err != nil {
				c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
				return
			}
			allowed[key] = yes
		}
		if yes {
			out = append(out, listRow{ID: a.ID.String(), Secret: a.SecretName, Class: a.SecretClass, Target: listTarget(a),
				Requester: string(a.Requester.Type), Status: a.Status, StatusText: statusText[a.Status], Expires: when(a.ExpiresAt)})
		}
	}
	admin, err := requireOrgAdmin(c.ir, r, s.Principal)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	c.render(w, http.StatusOK, "list", map[string]any{
		"Rows": out, "CSRF": s.CSRF, "OrgAdmin": admin,
		"ShowAlerts": admin && c.alerts != nil, "ShowIncidents": admin && c.incidents != nil,
	})
}

// load fetches the card an approver may see; anything else is a plain 404, so
// the page is not an oracle for ids of other scopes or organizations.
func (c *consoleRoutes) load(w http.ResponseWriter, r *http.Request, s identity.Session) (deployment.Approval, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || c.svc == nil {
		c.fail(w, r, http.StatusNotFound, "Request not found.")
		return deployment.Approval{}, false
	}
	a, err := c.svc.GetApproval(r.Context(), s.Principal.OrgID, id)
	switch {
	case errors.Is(err, deployment.ErrNotFound):
		c.fail(w, r, http.StatusNotFound, "Request not found.")
		return deployment.Approval{}, false
	case err != nil:
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return deployment.Approval{}, false
	}
	yes, err := c.canApprove(r.Context(), s.Principal, a.Scope)
	if err != nil {
		c.fail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return deployment.Approval{}, false
	}
	if !yes {
		c.fail(w, r, http.StatusNotFound, "Request not found.")
		return deployment.Approval{}, false
	}
	return a, true
}

func (c *consoleRoutes) card(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	a, ok := c.load(w, r, s)
	if !ok {
		return
	}
	cv := toCard(a, s.CSRF)
	switch {
	case isRequester(a, s.Principal):
		cv.Note = "This is your own request: another person must decide it."
	case a.Status == "requested" && a.TargetKey != "" && s.AAL != identity.AAL2:
		cv.Note = "Sign out, then sign in with a second factor to decide this request."
	case a.Status == "requested":
		cv.CanDecide = true
	}
	cv.NoSecondFactor = a.TargetKey == "" && !v.SecondFactor
	c.render(w, http.StatusOK, "card", cv)
}

func (c *consoleRoutes) decide(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	s := v.Session
	if !sameOrigin(r) || !csrfOK(r, s) {
		c.fail(w, r, http.StatusForbidden, "Request refused: invalid form token. Reopen the card.")
		return
	}
	a, ok := c.load(w, r, s)
	if !ok {
		return
	}
	if isRequester(a, s.Principal) {
		c.fail(w, r, http.StatusForbidden, "You cannot approve your own request.")
		return
	}
	decision := r.PostForm.Get("decision")
	reason := strings.TrimSpace(r.PostForm.Get("reason"))
	if (decision != "approve" && decision != "reject") || utf8.RuneCountInString(reason) > 200 || (decision == "reject" && reason == "") || !utf8.ValidString(reason) {
		c.fail(w, r, http.StatusBadRequest, "Choose a decision and a reason (a reason is required to reject, up to 200 characters).")
		return
	}
	_, err := c.svc.Decide(r.Context(), deployment.DecideInput{OrgID: s.Principal.OrgID, ApprovalID: a.ID, ApproverID: s.Principal.ID, ApproverIsUser: true,
		DecisionVia: audit.ViaConsole, ApproverAAL: s.AAL,
		Approve: decision == "approve", Reason: reason, BindingHash: r.PostForm.Get("binding"), TargetKey: r.PostForm.Get("target_key")})
	status, msg := http.StatusSeeOther, ""
	switch {
	case err == nil:
	case errors.Is(err, deployment.ErrExpired):
		status, msg = http.StatusConflict, "The request has expired and can no longer be approved."
	case errors.Is(err, deployment.ErrAlreadyDecided):
		status, msg = http.StatusConflict, "This request has already been decided."
	case errors.Is(err, deployment.ErrBindingMismatch):
		status, msg = http.StatusConflict, "The request content differs from what was shown. Reopen the card."
	case errors.Is(err, deployment.ErrSelfApproval), errors.Is(err, deployment.ErrNotHuman), errors.Is(err, deployment.ErrDecisionChannel), errors.Is(err, deployment.ErrDecisionAAL):
		status, msg = http.StatusForbidden, "You may not make this decision."
	case errors.Is(err, deployment.ErrRefused):
		status, msg = http.StatusConflict, "The request can no longer be executed (policy, host, provider or limit). Nothing was created."
	case errors.Is(err, deployment.ErrNotFound):
		status, msg = http.StatusNotFound, "Request not found."
	default:
		status, msg = http.StatusServiceUnavailable, "Service temporarily unavailable."
	}
	if status != http.StatusSeeOther {
		c.fail(w, r, status, msg)
		return
	}
	http.Redirect(w, r, "/console/approvals/"+a.ID.String(), http.StatusSeeOther)
}

func listTarget(a deployment.Approval) string {
	if a.Adopt {
		return "Read-only adoption · " + a.Target.Path + " · " + a.Target.Field
	}
	if a.Rotate {
		return "rotate"
	}
	if a.Retire {
		return "retire · " + a.Host + " · " + a.Target.Path
	}
	return string(a.Target.Kind) + " " + a.Target.Path
}
