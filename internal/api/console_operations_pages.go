package api

const consoleOperationsTemplates = `
{{define "alerts"}}{{template "head" .}}
<div class="page-head"><div><h1>Alert channels</h1><p class="muted">Send rotation incident notifications for this organization.</p></div><a href="/console/incidents">Rotation incidents</a></div>
{{if .Message}}<p class="{{if .Error}}err{{else}}note{{end}}" role="{{if .Error}}alert{{else}}status{{end}}">{{.Message}}</p>{{end}}
{{if not .Managed}}<p class="muted">Server defaults apply until you configure an organization channel.</p>
<form method="post" action="/console/alerts/channels/webhook/disable"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="secondary">Turn off inherited alerts</button></form>{{end}}
<div class="alert-channel-grid">
<section class="card" aria-labelledby="webhook-title">
  <div class="card-head"><h2 id="webhook-title">HTTPS webhook</h2>{{template "channel-status" .Webhook}}</div>
  <form method="post" action="/console/alerts/channels/webhook/save">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>HTTPS URL<input type="url" name="destination" placeholder="https://receiver.example/hook" autocomplete="off" maxlength="2048" required></label>
    <label>Bearer credential<input type="password" name="token" autocomplete="new-password" maxlength="1024" required></label>
    <button type="submit">Save webhook</button>
  </form>
  <div class="actions">
    {{if .Webhook}}<form method="post" action="/console/alerts/channels/webhook/test"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="secondary">Send test</button></form>{{end}}
    {{if .Webhook}}<form method="post" action="/console/alerts/channels/webhook/disable"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="secondary">Disable</button></form>{{end}}
  </div>
</section>
<section class="card" aria-labelledby="telegram-title">
  <div class="card-head"><h2 id="telegram-title">Telegram</h2>{{template "channel-status" .Telegram}}</div>
  <form method="post" action="/console/alerts/channels/telegram/save">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label>Chat ID or channel username<input type="text" name="destination" autocomplete="off" maxlength="64" required></label>
    <label>Bot token<input type="password" name="token" autocomplete="new-password" maxlength="256" required></label>
    <button type="submit">Save Telegram</button>
  </form>
  {{if .Telegram}}<div class="actions">
    <form method="post" action="/console/alerts/channels/telegram/test"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="secondary">Send test</button></form>
    <form method="post" action="/console/alerts/channels/telegram/disable"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="secondary">Disable</button></form>
  </div>{{end}}
</section>
</div>{{template "foot" .}}{{end}}

{{define "channel-status"}}<span class="badge {{if .}}badge-ok{{else}}badge-muted{{end}}">{{if .}}Enabled{{else}}Disabled{{end}}</span>{{end}}

{{define "incidents"}}{{template "head" .}}
<div class="page-head"><div><h1>Rotation incidents</h1><p class="muted">Review active incidents and check which carriers need attention.</p></div>{{if .ShowAlerts}}<a href="/console/alerts">Alert channels</a>{{end}}</div>
{{if not .CanDecide}}<p class="note"><a href="/console/login/2fa">Verify your second factor</a> to acknowledge or close an incident.</p>{{end}}
<form method="get" action="/console/incidents" class="incident-filter">
  <label>Find by rotation run ID<input type="text" name="run" maxlength="36" value="{{if .Run}}{{.Run}}{{end}}"></label>
  <button type="submit" class="secondary">Find</button>{{if .Run}}<a href="/console/incidents">Clear</a>{{end}}
</form>
{{range .Rows}}<section class="card incident-card">
  <div class="card-head"><div><h2>{{.Kind | incidentLabel}}</h2><p class="muted mono incident-id">{{.RunID}}</p><p class="muted">{{.OpenedAt.UTC.Format "2006-01-02 15:04 UTC"}}</p></div>
  <span class="badge {{if .Acknowledged}}badge-muted{{else}}badge-warn{{end}}">{{if .Acknowledged}}Acknowledged{{else}}Open{{end}}</span></div>
  {{if .Carriers}}<details><summary>Carrier details ({{len .Carriers}})</summary><div class="scroll"><table><thead><tr><th scope="col">ID</th><th scope="col">Host</th><th scope="col">Status</th></tr></thead>
  <tbody>{{range .Carriers}}<tr><td class="mono incident-id">{{.ID}}</td><td class="incident-id">{{if .Host}}{{.Host}}{{else}}Unavailable{{end}}</td><td>{{.Status}}</td></tr>{{end}}</tbody></table></div></details>
  {{else}}<p class="muted">No carrier details recorded.</p>{{end}}
  {{if $.CanDecide}}<div class="actions">
    {{if not .Acknowledged}}<form method="post" action="/console/incidents/{{.ID}}/acknowledge"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button type="submit">Acknowledge</button></form>{{end}}
    <form method="post" action="/console/incidents/{{.ID}}/close"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button type="submit" class="secondary">Close incident</button></form>
  </div>{{end}}
</section>{{else}}<div class="card empty"><p>No active incidents{{if .Run}} for this rotation run{{end}}.</p></div>{{end}}
{{if or .Previous .Next}}<nav class="actions" aria-label="Incident pages">
  {{if .Previous}}<a href="?page={{.Previous}}{{if .Run}}&amp;run={{.Run}}{{end}}">Previous</a>{{end}}
  {{if .Next}}<a href="?page={{.Next}}{{if .Run}}&amp;run={{.Run}}{{end}}">Next</a>{{end}}
</nav>{{end}}
{{template "foot" .}}{{end}}
`

const consoleOperationsStyle = `
.console-section-links { display: flex; flex-wrap: wrap; gap: 12px; }
.alert-channel-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 315px), 1fr)); gap: 16px; }
.incident-card { margin-bottom: 12px; }
.incident-id { overflow-wrap: anywhere; }
.incident-filter { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; margin-bottom: 16px; }
.incident-filter label { flex: 1 1 240px; margin: 0; }
.incident-filter a { align-self: center; }
.incident-card summary { cursor: pointer; margin-bottom: 8px; }
`
