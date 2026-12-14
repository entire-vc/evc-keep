package api

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/entire-vc/evc-keep/internal/apperr"
	"github.com/entire-vc/evc-keep/internal/identity"
	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
)

const (
	consoleMappingPath  = "/console/connections/{connection_id}/mappings"
	readMappingPath     = "/orgs/{org_id}/connections/{connection_id}/mappings"
	mappingReturnPrefix = "mapping."
)

// Apply the headers before bearer/poller gates, including their denials.
func integrationMappingHeaders(mux *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		switch pattern {
		case "GET " + consoleMappingPath, "POST " + consoleMappingPath:
			consoleHeaders(w)
			w.Header().Set("Pragma", "no-cache")
		case "GET " + readMappingPath:
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

func registerIntegrationMappingConsole(mux *http.ServeMux, logger *slog.Logger, ir *identity.Repo, publicURL string) {
	c := &consoleMappingRoutes{newConsoleRoutes(ir, nil, nil, publicURL)}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		mux.Handle(method+" "+consoleMappingPath, logged(consoleMappingPath, logger, c.serve))
	}
}

type consoleMappingRoutes struct{ *consoleRoutes }

// A host-only URL opens the mapping overview. It cannot request a confirmation
// challenge because a runner must be selected by the administrator in Keep.
type mappingHostLink struct {
	connection uuid.UUID
	host       string
}

func mappingLinkFrom(r *http.Request) mappingHostLink {
	if r.Method != http.MethodGet {
		return mappingHostLink{}
	}
	connection, ok := canonicalID(r.PathValue("connection_id"))
	q, err := url.ParseQuery(r.URL.RawQuery)
	host := q.Get("host_id")
	if !ok || err != nil || !exactFormFields(q, "host_id") || !identity.ValidIntegrationHostID(host) {
		return mappingHostLink{}
	}
	return mappingHostLink{connection: connection, host: host}
}

func (l mappingHostLink) path() string {
	return "/console/connections/" + l.connection.String() + "/mappings?host_id=" + url.QueryEscape(l.host)
}

func mappingReturnPath(value string) (string, bool) {
	key, ok := strings.CutPrefix(value, mappingReturnPrefix)
	if !ok {
		return "", false
	}
	id, hostKey, separated := strings.Cut(key, ".")
	connection, canonical := canonicalID(id)
	// The host validator accepts up to 128 Unicode code points.
	if !separated || !canonical || len(hostKey) > base64.RawURLEncoding.EncodedLen(128*4) {
		return "", false
	}
	host, err := base64.RawURLEncoding.Strict().DecodeString(hostKey)
	if err != nil || !identity.ValidIntegrationHostID(string(host)) {
		return "", false
	}
	return (mappingHostLink{connection: connection, host: string(host)}).path(), true
}

func (c *consoleMappingRoutes) serve(w http.ResponseWriter, r *http.Request) {
	// A console cookie never upgrades a request carrying a bearer credential.
	if len(r.Header.Values("Authorization")) != 0 {
		c.failMapping(w, http.StatusForbidden)
		return
	}
	link := mappingLinkFrom(r)
	fromKeep := c.connectSameOrigin(r)
	if link.host != "" && !fromKeep &&
		r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document" {
		// A Keep-origin navigation can carry the SameSite=Strict session. The
		// first page only gives the browser a relative link. It has no session,
		// mapping or runner data and cannot mint a confirmation challenge.
		c.renderMapping(w, http.StatusOK, mappingPage{Continue: link.path()})
		return
	}
	s, ok, err := c.session(r)
	if err != nil {
		c.failMapping(w, http.StatusServiceUnavailable)
		return
	}
	if link.host != "" && fromKeep && (!ok || s.Principal.Kind == identity.KindUser && s.AAL == identity.AAL1) {
		key := mappingReturnPrefix + link.connection.String() + "." + base64.RawURLEncoding.EncodeToString([]byte(link.host))
		c.returnCookie(w, key, int(consoleReturnTTL/time.Second))
		if ok {
			http.Redirect(w, r, consoleSecondStep, http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/console/login", http.StatusSeeOther)
		return
	}
	if !ok || s.AAL != identity.AAL2 || s.Principal.Kind != identity.KindUser {
		c.failMapping(w, http.StatusForbidden)
		return
	}
	// Browser Fetch Metadata or a validated Origin protects the GET preview
	// from CSRF. The confirmation POST also requires the session's form token.
	if !fromKeep {
		c.failMapping(w, http.StatusForbidden)
		return
	}
	connection, ok := canonicalID(r.PathValue("connection_id"))
	if !ok {
		c.failMapping(w, http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet {
		c.previewMapping(w, r, s, connection, link.host)
		return
	}
	// ServeMux also dispatches HEAD to GET routes; HEAD must never mint.
	if r.Method != http.MethodPost {
		c.failMapping(w, http.StatusMethodNotAllowed)
		return
	}
	c.confirmMapping(w, r, s, connection)
}

func (c *consoleMappingRoutes) previewMapping(w http.ResponseWriter, r *http.Request, s identity.Session, connection uuid.UUID, hostHint string) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		c.failMapping(w, http.StatusBadRequest)
		return
	}
	var host string
	var runner uuid.UUID
	if len(q) != 0 && hostHint == "" {
		var ok bool
		host = q.Get("host_id")
		runner, ok = canonicalID(q.Get("runner_id"))
		if !ok || !identity.ValidIntegrationHostID(host) || !exactFormFields(q, "host_id", "runner_id") {
			c.failMapping(w, http.StatusBadRequest)
			return
		}
	}
	v, err := c.ir.PreviewIntegrationMapping(r.Context(), s, connection, host, runner)
	if err != nil {
		status, _, _ := mappingError(err)
		c.failMapping(w, status)
		return
	}
	c.renderMapping(w, http.StatusOK, mappingPage{Preview: v, CSRF: s.CSRF, HostHint: hostHint})
}

func (c *consoleMappingRoutes) confirmMapping(w http.ResponseWriter, r *http.Request, s identity.Session, connection uuid.UUID) {
	if !csrfOK(r, s) {
		c.failMapping(w, http.StatusForbidden)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	p := r.PostForm
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" ||
		!exactFormFields(p, "confirmation_id", "csrf", "org_id", "connection_id", "revision", "host_id", "runner_id", "confirmation_hash") {
		c.failMapping(w, http.StatusBadRequest)
		return
	}
	id, idOK := canonicalID(p.Get("confirmation_id"))
	org, orgOK := canonicalID(p.Get("org_id"))
	formConnection, connOK := canonicalID(p.Get("connection_id"))
	revision, revOK := canonicalID(p.Get("revision"))
	runner, runnerOK := canonicalID(p.Get("runner_id"))
	host, hash := p.Get("host_id"), p.Get("confirmation_hash")
	if !idOK || !orgOK || !connOK || !revOK || !runnerOK || !identity.ValidIntegrationHostID(host) || !lowerHex64(hash) {
		c.failMapping(w, http.StatusBadRequest)
		return
	}
	d := identity.IntegrationMappingDecision{ID: id, Hash: hash, IntegrationMappingChoice: identity.IntegrationMappingChoice{
		OrgID: org, ConnectionID: formConnection, Revision: revision, HostID: host, RunnerID: runner,
	}}
	if err := c.ir.ConfirmIntegrationMapping(r.Context(), s, connection, d); err != nil {
		status, _, _ := mappingError(err)
		c.failMapping(w, status)
		return
	}
	c.renderMapping(w, http.StatusOK, mappingPage{Confirmed: true})
}

func exactFormFields(form url.Values, names ...string) bool {
	if len(form) != len(names) {
		return false
	}
	for _, name := range names {
		if len(form[name]) != 1 || form.Get(name) == "" {
			return false
		}
	}
	return true
}

func lowerHex64(s string) bool {
	return len(s) == 64 && strings.IndexFunc(s, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'f')
	}) < 0
}

type mappingPage struct {
	Preview   identity.IntegrationMappingPreview
	CSRF      string
	Continue  string
	HostHint  string
	Confirmed bool
	Error     bool
}

var mappingTemplate = template.Must(template.Must(consoleTemplates.Clone()).Parse(`
{{define "mappings"}}{{template "head" .}}<section class="card narrow-card">
<h1>Host mappings</h1>
{{if .Error}}<p role="alert">Mapping unavailable.</p>
{{else if .Continue}}<p class="section-action"><a class="button" href="{{.Continue}}">Continue</a></p>
{{else if .Confirmed}}<p role="status">Mapping confirmed.</p>
{{else}}{{with .Preview}}
<dl><dt>Organization</dt><dd>{{.OrgID}}</dd><dt>Connection</dt><dd>{{.ConnectionID}}</dd><dt>Revision</dt><dd>{{.Revision}}</dd></dl>
{{if .Mappings}}<h2>Current mappings</h2><dl>{{range .Mappings}}<dt>{{.HostID}}</dt><dd>{{.RunnerID}}</dd>{{end}}</dl>{{end}}
{{if .Decision}}{{with .Decision}}<h2>Confirm host mapping</h2>
<dl><dt>Host</dt><dd>{{.HostID}}</dd><dt>Runner</dt><dd>{{.RunnerID}}</dd></dl>
<form method="post" action="/console/connections/{{.ConnectionID}}/mappings">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="confirmation_id" value="{{.ID}}">
<input type="hidden" name="org_id" value="{{.OrgID}}">
<input type="hidden" name="connection_id" value="{{.ConnectionID}}">
<input type="hidden" name="revision" value="{{.Revision}}">
<input type="hidden" name="host_id" value="{{.HostID}}">
<input type="hidden" name="runner_id" value="{{.RunnerID}}">
<input type="hidden" name="confirmation_hash" value="{{.Hash}}">
<button type="submit">Confirm mapping</button>
</form>
{{end}}{{else if .Runners}}
<form class="section-action mapping-form" method="get" action="/console/connections/{{.ConnectionID}}/mappings">
<label for="host_id">Host identifier<input type="text" id="host_id" name="host_id" value="{{$.HostHint}}" maxlength="128" required></label>
<label for="runner_id">Runner<select id="runner_id" name="runner_id" required>
{{range .Runners}}<option value="{{.ID}}">{{.Host}} ({{.ID}})</option>{{end}}</select></label>
<button type="submit">Review mapping</button>
</form>
{{else}}<p>No active runners in this organization.</p>{{end}}
{{end}}{{end}}</section>{{template "foot" .}}{{end}}
`))

func (c *consoleMappingRoutes) failMapping(w http.ResponseWriter, status int) {
	c.renderMapping(w, status, mappingPage{Error: true})
}

func (c *consoleMappingRoutes) renderMapping(w http.ResponseWriter, status int, page mappingPage) {
	var body bytes.Buffer
	if err := mappingTemplate.ExecuteTemplate(&body, "mappings", page); err != nil {
		status = http.StatusServiceUnavailable
		body.Reset()
		body.WriteString("Mapping unavailable.")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

func readIntegrationMapping(ir *identity.Repo) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requestID := reqid.FromContext(r.Context())
		p, ok := identity.FromContext(r.Context())
		if !ok || isPollerScope(p) {
			writeError(w, http.StatusForbidden, apperr.ClassPermissionDenied, "permission denied", requestID)
			return
		}
		connection, connOK := canonicalID(r.PathValue("connection_id"))
		q, err := url.ParseQuery(r.URL.RawQuery)
		revision, revOK := canonicalID(q.Get("revision"))
		host := q.Get("host_id")
		if err != nil || !connOK || !revOK || !identity.ValidIntegrationHostID(host) || !exactFormFields(q, "revision", "host_id") {
			writeError(w, http.StatusBadRequest, apperr.ClassInvalidArgument, "invalid mapping request", requestID)
			return
		}
		out, err := ir.ReadIntegrationMapping(r.Context(), p, identity.IntegrationMappingChoice{
			OrgID: p.OrgID, ConnectionID: connection, Revision: revision, HostID: host,
		})
		if err != nil {
			status, class, message := mappingError(err)
			writeError(w, status, class, message, requestID)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func mappingError(err error) (int, apperr.Class, string) {
	switch {
	case errors.Is(err, identity.ErrDeviceDenied):
		return http.StatusForbidden, apperr.ClassPermissionDenied, "permission denied"
	case errors.Is(err, identity.ErrTokenRevoked), errors.Is(err, identity.ErrConnectionGone), errors.Is(err, identity.ErrMappingGone):
		return http.StatusGone, apperr.ClassNotFound, "mapping unavailable"
	case errors.Is(err, identity.ErrUnauthenticated):
		return http.StatusUnauthorized, apperr.ClassUnauthenticated, "authentication failed"
	case errors.Is(err, identity.ErrConnectionNotFound):
		return http.StatusNotFound, apperr.ClassNotFound, "mapping unavailable"
	case errors.Is(err, identity.ErrMappingConflict):
		return http.StatusConflict, apperr.ClassInvalidArgument, "mapping state changed"
	default:
		return http.StatusServiceUnavailable, apperr.ClassNotReady, "mapping unavailable"
	}
}
