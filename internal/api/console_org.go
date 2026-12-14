package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
)

const (
	consoleOrgMembersPath = "/console/org/members"
	consoleOrgAuthPath    = "/console/org/auth"
	orgMembersPageSize    = 30
)

func (c *consoleRoutes) serveOrgAdmin(w http.ResponseWriter, r *http.Request, route consoleRoute) {
	w.Header().Add("Vary", "Accept")
	s, ok, err := c.session(r)
	if err != nil {
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	if !ok {
		if r.Method == http.MethodGet && !orgJSON(r) {
			http.Redirect(w, r, "/console/login", http.StatusSeeOther)
			return
		}
		c.orgFail(w, r, http.StatusForbidden, "Sign in as an organization administrator.")
		return
	}
	if !c.orgAdmin(w, r, s) {
		return
	}
	if s.AAL != identity.AAL2 {
		if r.Method == http.MethodGet && !orgJSON(r) {
			http.Redirect(w, r, "/console/login/2fa", http.StatusSeeOther)
			return
		}
		c.orgFail(w, r, http.StatusForbidden, "Sign in with your second factor before administering the organization.")
		return
	}
	if r.Method == http.MethodPost && !c.connectSameOrigin(r) {
		c.orgFail(w, r, http.StatusForbidden, "Request refused: foreign origin.")
		return
	}
	route.h(w, r, consoleVisit{Session: s, SecondFactor: true})
}

func (c *consoleRoutes) orgAdmin(w http.ResponseWriter, r *http.Request, s identity.Session) bool {
	admin, err := requireOrgAdmin(c.ir, r, s.Principal)
	if err != nil {
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
	} else if !admin {
		c.orgFail(w, r, http.StatusForbidden, "Organization administrator access is required.")
	}
	return admin && err == nil
}

func orgJSON(r *http.Request) bool {
	if r.Method == http.MethodGet && r.URL.Path == consoleAlertChannelsPath {
		return true
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media == "application/json" {
		return true
	}
	for raw := range strings.SplitSeq(r.Header.Get("Accept"), ",") {
		media, params, _ := mime.ParseMediaType(strings.TrimSpace(raw))
		if media == "application/json" && params["q"] != "0" {
			return true
		}
	}
	return false
}

// orgInput enforces one bounded body, a CSRF token and a closed field set.
func (c *consoleRoutes) orgInput(w http.ResponseWriter, r *http.Request, s identity.Session, dst any, fields ...string) (url.Values, bool) {
	return c.orgInputLimited(w, r, s, 16<<10, dst, fields...)
}

func (c *consoleRoutes) orgInputLimited(w http.ResponseWriter, r *http.Request, s identity.Session, limit int64, dst any, fields ...string) (url.Values, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	bad := func() (url.Values, bool) {
		c.orgFail(w, r, http.StatusBadRequest, "Malformed request.")
		return nil, false
	}
	if r.URL.RawQuery != "" {
		return bad()
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media == "application/json" {
		token := r.Header.Get("X-CSRF-Token")
		if len(r.Header.Values("X-CSRF-Token")) != 1 || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) != 1 {
			c.orgFail(w, r, http.StatusForbidden, "Request refused: invalid CSRF token.")
			return nil, false
		}
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if err := d.Decode(dst); err != nil || d.Decode(new(json.RawMessage)) != io.EOF {
			return bad()
		}
		return nil, true
	}
	if media != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		return bad()
	}
	if len(r.PostForm["csrf"]) != 1 || !csrfOK(r, s) {
		c.orgFail(w, r, http.StatusForbidden, "Request refused: invalid CSRF token.")
		return nil, false
	}
	if len(r.PostForm) != len(fields)+1 {
		return bad()
	}
	for _, field := range fields {
		if len(r.PostForm[field]) != 1 {
			return bad()
		}
	}
	return r.PostForm, true
}

func (c *consoleRoutes) orgFail(w http.ResponseWriter, r *http.Request, status int, message string) {
	if orgJSON(r) {
		class := apperr.ClassInvalidArgument
		switch status {
		case http.StatusForbidden:
			class = apperr.ClassPermissionDenied
		case http.StatusNotFound:
			class = apperr.ClassNotFound
		case http.StatusInternalServerError:
			class = apperr.ClassInternal
		case http.StatusServiceUnavailable:
			class = apperr.ClassNotReady
		}
		writeError(w, status, class, message, reqid.FromContext(r.Context()))
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, consoleOrgMembersPath):
		c.render(w, status, "org-error", map[string]any{"Message": message, "Back": consoleOrgMembersPath})
	case strings.HasPrefix(r.URL.Path, consoleOrgAuthPath):
		c.render(w, status, "org-error", map[string]any{"Message": message, "Back": consoleOrgAuthPath})
	case strings.HasPrefix(r.URL.Path, consolePoliciesPath):
		c.render(w, status, "org-error", map[string]any{"Message": message, "Back": consolePoliciesPath})
	case strings.HasPrefix(r.URL.Path, consoleAgentsPath):
		c.render(w, status, "org-error", map[string]any{"Message": message, "Back": consoleAgentsPath})
	case strings.HasPrefix(r.URL.Path, consoleRunnersPath):
		c.render(w, status, "org-error", map[string]any{"Message": message, "Back": consoleRunnersPath})
	default:
		c.fail(w, r, status, message)
	}
}

func (c *consoleRoutes) orgWriteResult(w http.ResponseWriter, r *http.Request, path string, err error) {
	switch {
	case err == nil:
		if orgJSON(r) {
			w.WriteHeader(http.StatusNoContent)
		} else {
			http.Redirect(w, r, path+"?saved=1", http.StatusSeeOther)
		}
	case errors.Is(err, identity.ErrInvalidOrgMember), errors.Is(err, identity.ErrInvalidConsoleOIDC):
		c.orgFail(w, r, http.StatusBadRequest, "Check the organization settings and try again.")
	case errors.Is(err, identity.ErrPrincipalNotFound):
		c.orgFail(w, r, http.StatusNotFound, "Member not found.")
	case errors.Is(err, identity.ErrConsoleOrgAdmin):
		c.orgFail(w, r, http.StatusForbidden, "Organization administrator access is required.")
	case errors.Is(err, identity.ErrSubjectRefInUse):
		c.orgFail(w, r, http.StatusConflict, "That subject reference already belongs to a member.")
	case errors.Is(err, identity.ErrLastOrgAdmin):
		c.orgFail(w, r, http.StatusConflict, "At least one active organization administrator must remain.")
	case errors.Is(err, identity.ErrNoEnrolledOrgAdmin):
		c.orgFail(w, r, http.StatusConflict, "An active organization administrator must have a confirmed authenticator.")
	default:
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
	}
}

type orgMembersView struct {
	Members                  []identity.OrgMember `json:"members"`
	Page                     int                  `json:"page"`
	HasMore                  bool                 `json:"has_more"`
	CSRF, Search, Prev, Next string               `json:"-"`
	Saved                    bool                 `json:"-"`
}

func (c *consoleRoutes) orgMembers(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	query := r.URL.Query()
	search := strings.TrimSpace(query.Get("q"))
	page := 1
	var err error
	if raw := query.Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
	}
	if err != nil || len(search) > 255 || page < 1 || page > 1000000 {
		c.orgFail(w, r, http.StatusBadRequest, "Invalid member search.")
		return
	}
	members, err := c.ir.ConsoleOrgMembers(r.Context(), v.Principal.OrgID, search, orgMembersPageSize+1, (page-1)*orgMembersPageSize)
	if err != nil {
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	view := orgMembersView{Members: members, CSRF: v.CSRF, Search: search, Page: page, Saved: query.Get("saved") == "1"}
	pageLink := func(n int) string {
		return consoleOrgMembersPath + "?" + url.Values{"page": {strconv.Itoa(n)}, "q": {search}}.Encode()
	}
	if page > 1 {
		view.Prev = pageLink(page - 1)
	}
	if len(members) > orgMembersPageSize {
		view.Members, view.HasMore, view.Next = members[:orgMembersPageSize], true, pageLink(page+1)
	}
	if orgJSON(r) {
		writeJSON(w, http.StatusOK, view)
		return
	}
	c.render(w, http.StatusOK, "org-members", view)
}

func (c *consoleRoutes) saveOrgMember(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	var in identity.OrgMemberSettings
	form, ok := c.orgInput(w, r, v.Session, &in, "user_id", "role", "external_ref", "status")
	if !ok {
		return
	}
	if form != nil {
		id, err := uuid.Parse(form.Get("user_id"))
		if err != nil {
			c.orgFail(w, r, http.StatusBadRequest, "Invalid member ID.")
			return
		}
		ref := form.Get("external_ref")
		in = identity.OrgMemberSettings{UserID: id, Role: identity.Role(form.Get("role")), ExternalRef: &ref, Status: form.Get("status")}
	}
	err := c.ir.SetConsoleOrgMember(r.Context(), v.Principal, in, c.orgEnrollment(v.Session))
	c.orgWriteResult(w, r, consoleOrgMembersPath, err)
}

type orgAuthView struct {
	Issuer        string `json:"issuer"`
	ClientID      string `json:"client_id"`
	SubjectScheme string `json:"subject_scheme"`
	Enabled       bool   `json:"enabled"`
	TokenLogin    bool   `json:"token_login"`
	Require2FA    bool   `json:"require_2fa"`
	RedirectURI   string `json:"redirect_uri"`
	CSRF          string `json:"-"`
	Saved         bool   `json:"-"`
}

func (c *consoleRoutes) orgAuth(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	org := v.Principal.OrgID
	cfg, err := c.ir.ConsoleOIDC(r.Context(), org)
	if err != nil {
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	required, err := c.ir.Require2FA(r.Context(), org)
	if err != nil {
		c.orgFail(w, r, http.StatusServiceUnavailable, "Service temporarily unavailable.")
		return
	}
	redirect, _ := c.oidc.RedirectURI(org)
	view := orgAuthView{
		Issuer: cfg.Issuer, ClientID: cfg.ClientID, SubjectScheme: cfg.SubjectScheme,
		Enabled: cfg.Enabled, TokenLogin: cfg.TokenLogin, Require2FA: required, RedirectURI: redirect,
		CSRF: v.CSRF, Saved: r.URL.Query().Get("saved") == "1",
	}
	if orgJSON(r) {
		writeJSON(w, http.StatusOK, view)
		return
	}
	c.render(w, http.StatusOK, "org-auth", view)
}

type orgOIDCInput struct {
	Issuer        string `json:"issuer"`
	ClientID      string `json:"client_id"`
	SubjectScheme string `json:"subject_scheme"`
	Enabled       *bool  `json:"enabled"`
	TokenLogin    *bool  `json:"token_login"`
}

func (c *consoleRoutes) saveOrgOIDC(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	var in orgOIDCInput
	form, ok := c.orgInput(w, r, v.Session, &in, "issuer", "client_id", "subject_scheme", "enabled", "token_login")
	if !ok {
		return
	}
	if form != nil {
		in = orgOIDCInput{
			Issuer: form.Get("issuer"), ClientID: form.Get("client_id"), SubjectScheme: form.Get("subject_scheme"),
			Enabled: orgFormBool(form.Get("enabled")), TokenLogin: orgFormBool(form.Get("token_login")),
		}
	}
	if in.Enabled == nil || in.TokenLogin == nil {
		c.orgWriteResult(w, r, consoleOrgAuthPath, identity.ErrInvalidConsoleOIDC)
		return
	}
	cfg := identity.ConsoleOIDC{
		Issuer: in.Issuer, ClientID: in.ClientID, SubjectScheme: in.SubjectScheme,
		Enabled: *in.Enabled, TokenLogin: *in.TokenLogin,
	}
	if err := cfg.Validate(); err != nil {
		c.orgWriteResult(w, r, consoleOrgAuthPath, err)
		return
	}
	if cfg.Enabled {
		if _, err := c.oidc.RedirectURI(v.Principal.OrgID); err != nil {
			c.orgFail(w, r, http.StatusBadRequest, "Set a valid public Console URL before enabling OIDC.")
			return
		}
	}
	if err := c.oidc.CheckIssuer(r.Context(), cfg.Issuer, cfg.Enabled); err != nil {
		c.orgFail(w, r, http.StatusBadRequest, "Use a public HTTPS issuer with valid OIDC discovery.")
		return
	}
	err := c.ir.SetConsoleOIDCAsAdmin(r.Context(), v.Principal, cfg)
	c.orgWriteResult(w, r, consoleOrgAuthPath, err)
}

func (c *consoleRoutes) saveOrg2FA(w http.ResponseWriter, r *http.Request, v consoleVisit) {
	var in struct {
		Required *bool `json:"required"`
	}
	form, ok := c.orgInput(w, r, v.Session, &in, "required")
	if !ok {
		return
	}
	if form != nil {
		in.Required = orgFormBool(form.Get("required"))
	}
	if in.Required == nil {
		c.orgFail(w, r, http.StatusBadRequest, "Select a two-factor policy.")
		return
	}
	err := c.ir.SetConsoleRequire2FA(r.Context(), v.Principal, *in.Required, c.orgEnrollment(v.Session))
	c.orgWriteResult(w, r, consoleOrgAuthPath, err)
}

func orgFormBool(value string) *bool {
	switch value {
	case "true", "false":
		on := value == "true"
		return &on
	default:
		return nil
	}
}

func (c *consoleRoutes) orgEnrollment(s identity.Session) func(context.Context, uuid.UUID) (bool, error) {
	return func(ctx context.Context, user uuid.UUID) (bool, error) {
		if c.totp == nil {
			return false, nil
		}
		return c.totp.Enrolled(ctx, s.Principal.OrgID, user)
	}
}
