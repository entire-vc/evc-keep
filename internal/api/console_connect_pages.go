package api

import "html/template"

// Presentation types are deliberately separate from the service DTOs: only
// human-readable metadata, the public user code and the confirmation hash
// cross the HTML boundary. No device code, principal or credential belongs here.
type deviceConnectPageView struct {
	CSRF, UserCode, RequestID, Client, Label, State string
	Profile, Sponsor, ExpiresAt                     string
	SupersedesConnectionID                          string
	Choices                                         []deviceConnectChoiceView
}

type deviceConnectChoiceView struct {
	OrgID, Scope, ConfirmationHash string
}

var consoleConnectTemplates = template.Must(template.Must(consoleTemplates.Clone()).Parse(`
{{define "connect"}}{{template "head" .}}<section class="card narrow-card">
<div class="card-head"><div><h1>Connect this installation</h1><p class="muted">Review the request before you allow access to Keep.</p></div><span class="badge">{{.State}}</span></div>
{{if eq .State "pending"}}
<p>Continue only if you started this connection in BB. The installation label below is supplied by the client.</p>
<dl><dt>Request</dt><dd>{{.RequestID}}</dd><dt>Code</dt><dd>{{.UserCode}}</dd><dt>Client</dt><dd>{{.Client}}</dd><dt>Installation label</dt><dd>{{.Label}}</dd><dt>Profile</dt><dd>{{.Profile}}</dd><dt>Confirmed by</dt><dd>{{.Sponsor}}</dd><dt>Expires</dt><dd>{{.ExpiresAt}}</dd></dl>
{{if .SupersedesConnectionID}}<p>After issuance, this connection replaces <code>{{.SupersedesConnectionID}}</code> and revokes its previous token.</p>{{end}}
<div class="section-action"><h2>Choose an organization and scope</h2><p class="muted">Access is limited to metadata and delivery requests in the selected scope. This connection cannot approve requests, rotate secrets or run commands.</p></div>
{{range .Choices}}<form method="post" action="/console/connect" class="section-action">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="code" value="{{$.UserCode}}"><input type="hidden" name="request_id" value="{{$.RequestID}}"><input type="hidden" name="org_id" value="{{.OrgID}}"><input type="hidden" name="scope" value="{{.Scope}}"><input type="hidden" name="confirmation_hash" value="{{.ConfirmationHash}}">
{{if $.SupersedesConnectionID}}<input type="hidden" name="supersedes_connection_id" value="{{$.SupersedesConnectionID}}">{{end}}
<dl><dt>Organization</dt><dd>{{.OrgID}}</dd><dt>Scope</dt><dd>{{.Scope}}</dd></dl>
<div class="actions"><button type="submit" name="decision" value="approve">Approve connection</button><button type="submit" name="decision" value="deny" class="danger">Deny connection</button></div>
</form>{{else}}<p class="warn" role="alert">No scope is available to confirm. Check your organization roles before starting a new connection.</p>{{end}}
{{else if eq .State "reauth"}}<p role="alert">Verify your identity before connecting this installation. A second factor is required even if your organization does not require one for other console actions.</p><p class="section-action"><a class="button" href="/console/login/2fa">Verify identity</a></p>
{{else if eq .State "approved"}}<p role="status">Connection approved. Return to BB to finish connecting. You can close this tab.</p>
{{else if eq .State "denied"}}<p role="status">Connection denied. This request cannot issue a credential. You can close this tab.</p>
{{else if eq .State "expired"}}<p role="status">Connection expired. Start a new connection in BB.</p>
{{else}}<p role="alert">Connection unavailable. Return to BB and start a new connection.</p>{{end}}
</section>{{template "foot" .}}{{end}}
`))
