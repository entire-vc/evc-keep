package api

const consoleAgentRunnerTemplates = `
{{define "agents"}}{{template "head" .}}{{template "org-nav" .}}
<div class="page-head"><div><h1>Agents</h1><p class="muted">Manage grants and credentials for automation in this organization.</p></div></div>
<section class="card">
<h2>Create an agent</h2>
<form method="post" action="/console/agents" class="org-search">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Agent name<input name="name" maxlength="128" required></label>
<button type="submit">Create agent</button>
</form>
</section>
<section class="card">
<h2>Organization agents</h2>
<form method="get" action="/console/agents" class="org-search">
<label>Name or agent ID<input name="q" value="{{.Search}}" maxlength="128"></label>
<button type="submit" class="secondary">Search</button>
{{if .Search}}<a href="/console/agents">Clear</a>{{end}}
</form>
{{if .Agents}}<ul class="credential-list">{{range .Agents}}
<li><a href="/console/agents/{{.ID}}">{{.Name}}</a><span class="muted">{{.Status}}</span><code>{{.ID}}</code></li>
{{end}}</ul>{{else}}<p class="muted">{{if .Search}}No agents match your search.{{else}}No agents on this page.{{end}}</p>{{end}}
{{if or .Prev .Next}}<nav class="org-nav org-pages" aria-label="Agent pages">
{{if .Prev}}<a href="{{.Prev}}">Previous</a>{{end}}{{if .Next}}<a href="{{.Next}}">Next</a>{{end}}
</nav>{{end}}
</section>{{template "foot" .}}{{end}}

{{define "agent"}}{{template "head" .}}{{template "org-nav" .}}
<p><a href="/console/agents">All agents</a></p>
<div class="page-head"><div><h1>{{.Agent.Name}}</h1><p class="muted">{{.Agent.Status}} · <code class="credential-text">{{.Agent.ID}}</code></p></div></div>
<section class="card">
<h2>Grants</h2>
{{if .CanManageGrants}}<p class="muted">Effective permissions also depend on the sponsor's access.</p>
<ul class="credential-list">{{range .Grants}}<li>
<code>{{.Permission}}</code><span>{{if .Enabled}}Granted{{else}}Off{{end}}</span>
<form method="post" action="/console/agents/{{$.Agent.ID}}/grants">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="permission" value="{{.Permission}}">
<input type="hidden" name="enabled" value="{{if .Enabled}}false{{else}}true{{end}}">
<button type="submit" class="secondary" aria-label="{{if .Enabled}}Remove{{else}}Grant{{end}} {{.Permission}}">{{if .Enabled}}Remove{{else}}Grant{{end}}</button>
</form></li>{{end}}</ul>
{{else}}<p class="muted">The integration profile manages grants for this agent.</p>{{end}}
</section>
<section class="card">
<h2>Bearer tokens</h2>
{{if .CanIssue}}<form method="post" action="/console/agents/{{.Agent.ID}}/tokens" class="org-search">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Lifetime in hours<input type="number" name="ttl_hours" min="1" max="720" value="24" required></label>
<button type="submit">Issue bearer token</button></form>
{{else}}<p class="muted">Only the sponsor of an active agent can issue its Console tokens. Connected integrations issue credentials through their own connection flow.</p>{{end}}
{{if .Tokens}}<ul class="credential-list">{{range .Tokens}}<li>
<div><code>{{.ID}}</code>{{if .ExpiresAt}}<div class="muted">Expires {{.ExpiresAt.UTC.Format "2006-01-02 15:04 MST"}}</div>{{end}}</div>
{{if .RevokedAt}}<span class="muted">Revoked</span>{{else}}
<form method="post" action="/console/agents/{{$.Agent.ID}}/tokens/{{.ID}}/revoke">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><button type="submit" class="danger" aria-label="Revoke token {{.ID}}">Revoke</button>
</form>{{end}}</li>{{end}}</ul>{{else}}<p class="muted">No bearer tokens have been issued.</p>{{end}}
</section>{{template "foot" .}}{{end}}

{{define "runners-enroll"}}{{template "head" .}}{{template "org-nav" .}}
<div class="page-head"><div><h1>Enroll a runner</h1><p class="muted">Bind a single-use token to a machine and its host policy. The token expires after 15 minutes.</p></div></div>
<section class="card">
<form method="post" action="/console/runners">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<h2>Machine</h2>
<div class="credential-fields">
<label>Host name<input name="host" maxlength="255" autocomplete="off" required></label>
<label>Unix user mode<select name="uid_shared" required>
<option value="">Choose a mode</option><option value="false">Dedicated user (server)</option><option value="true">Shared user (laptop)</option>
</select></label>
<label>Environment<select name="environment" required>
<option value="">Choose an environment</option><option value="development">Development</option><option value="staging">Staging</option><option value="production">Production</option>
</select></label>
<label>Platform<select name="platform" required>
<option value="">Choose a platform</option><option value="linux">Linux</option><option value="darwin">macOS</option>
</select></label></div>
<h2>Policy and connection</h2>
<label>Policy SHA-256<input class="mono-input" name="policy_sha256" minlength="64" maxlength="64" pattern="[a-f0-9]{64}" autocomplete="off" spellcheck="false" required></label>
<div class="credential-fields">
<label>Policy file on runner<input name="policy_path" maxlength="1024" value="./policy.json"></label>
<label>Runner listener URL<input type="url" name="server" maxlength="1024" placeholder="https://runner.example.com"></label>
</div>
<p class="muted">Leave the listener URL blank to use KEEP_SERVER on the runner.</p>
<button type="submit">Issue enrollment token</button>
</form></section>{{template "foot" .}}{{end}}

{{define "credential-prefix"}}{{template "head" .}}
<section class="card narrow-card"><h1>{{.Title}}</h1>
<p class="warn">Copy the token before leaving this page. This is the only time it is displayed.</p>
<p class="muted">Expires {{.Expires}}</p>
<details class="section-action"><summary>Show token</summary>
<label for="issued-credential">Token</label>{{end}}

{{define "credential-suffix"}}</details>
{{if .Command}}<h2>Run on the new machine</h2>
<p>Save the token as <code>keep-enroll.token</code> in your working directory with permissions <code>0600</code>. Run this command, then remove the token file.</p>
<pre class="credential-text"><code>{{.Command}}</code></pre>{{end}}
<p><a class="button secondary" href="{{.Back}}">Finish</a></p>
</section>{{template "foot" .}}{{end}}
`

const consoleAgentRunnerStyle = `
.credential-list { list-style: none; padding: 0; margin: 12px 0 0; }
.credential-list li { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; padding: 12px 0; border-top: 1px solid hsl(var(--border)); overflow-wrap: anywhere; }
.credential-list li form { margin-left: auto; }
.credential-list li code, .credential-text { white-space: pre-wrap; overflow-wrap: anywhere; }
.credential-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr)); gap: 0 16px; }
#issued-credential { display: block; box-sizing: border-box; width: 100%; margin-top: 6px; padding: 9px 10px; border: 1px solid hsl(var(--input)); border-radius: 6px; background: hsl(var(--card)); color: inherit; overflow-wrap: anywhere; }
`
