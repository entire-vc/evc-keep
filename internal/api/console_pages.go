package api

import (
	"html/template"
	"strings"

	"github.com/entire-vc/evc-keep/internal/rotation"
)

// consoleTemplates is the whole UI. html/template escapes every field by
// context; there is no script, no inline style and no foreign URL.
var consoleTemplates = template.Must(template.New("console").Funcs(template.FuncMap{
	"incidentLabel": func(kind rotation.Class) string { return strings.ReplaceAll(string(kind), "_", " ") },
}).Parse(consoleOperationsTemplates + consoleAgentRunnerTemplates + `
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Keep — approvals</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="icon" type="image/x-icon" href="/favicon.ico" sizes="any">
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<link rel="stylesheet" href="/console/console.css"></head><body>
{{if .CSRF}}<header><div class="header-inner"><a class="brand" href="/console/approvals"><span class="brand-mark" aria-hidden="true"></span><span class="brand-name">Keep</span></a><nav aria-label="Console"><a href="/console/approvals">Requests</a><a href="/console/2fa">Two-factor</a><form method="post" action="/console/logout" class="inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="link">Sign out</button></form></nav></div></header>{{end}}<main>{{end}}
{{define "foot"}}</main></body></html>{{end}}

{{define "login"}}{{template "head" .}}<div class="auth-shell"><section class="card auth-card">
<div class="auth-head"><span class="brand-mark brand-mark-lg" aria-hidden="true"></span><h1>Sign in</h1><p class="muted">Keep approval console</p></div>
{{if .Error}}<p class="err" role="alert">{{.Error}}</p>{{end}}
{{if .OIDCEnabled}}{{if .Org}}<p><a class="button" href="/console/login/oidc?org={{.Org}}">Sign in with your identity provider</a></p>
{{else}}<form method="get" action="/console/login">
<label>Organization ID<input type="text" name="org" maxlength="36" autocomplete="off" placeholder="00000000-0000-0000-0000-000000000000" required></label>
<button type="submit" class="btn-full">Continue</button></form>{{end}}{{end}}
{{if .TokenLogin}}{{if .OIDCEnabled}}<div class="divider"><span>Or sign in with a token</span></div>{{end}}
<form method="post" action="/console/login"><label>Human token
<input type="password" name="token" autocomplete="off" required></label>
{{if .Org}}<input type="hidden" name="org" value="{{.Org}}">{{end}}
<button type="submit" class="btn-full{{if .OIDCEnabled}} secondary{{end}}">Sign in</button></form>{{end}}
</section></div>{{template "foot" .}}{{end}}

{{define "second"}}{{template "head" .}}<div class="auth-shell auth-shell-nav"><section class="card auth-card">
<div class="auth-head"><h1>Second step</h1><p class="muted">Verify your sign-in with your second factor.</p></div>
{{if .Error}}<p class="err" role="alert">{{.Error}}</p>{{end}}
{{if .HasTOTP}}<form method="post" action="/console/login/2fa"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Authenticator code<input type="text" name="code" class="code-input" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" placeholder="000000" required></label>
<button type="submit" class="btn-full">Continue</button></form>
<div class="divider"><span>Or use a recovery code</span></div>
<form method="post" action="/console/login/2fa"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Or a recovery code<input type="text" name="recovery" class="mono-input" maxlength="64" autocomplete="off" placeholder="xxxx-xxxx-xxxx-xxxx" required></label>
<button type="submit" class="secondary btn-full">Use recovery code</button></form>
{{else}}<p class="warn">Two-factor authentication is required to decide requests, and it is not set up for your account.</p>{{end}}
{{if .CanEnroll}}<p class="auth-action"><a class="button btn-full" href="/console/2fa">Set up two-factor authentication</a></p>{{else if not .HasTOTP}}<p class="muted">Ask the server administrator to reset your second factor; that opens a one-hour window to set it up.</p>{{end}}
</section></div>{{template "foot" .}}{{end}}

{{define "twofa"}}{{template "head" .}}<section class="card narrow-card">
<div class="card-head"><div><h1>Two-factor authentication</h1><p class="muted">Protect approval decisions with an authenticator app.</p></div>{{if .Enrolled}}<span class="badge badge-ok">Enabled</span>{{else}}<span class="badge badge-warn">Not set up</span>{{end}}</div>
{{if .Enrolled}}<p>An authenticator app is set up for your account.</p>{{else}}<p class="warn">Two-factor authentication is not set up for your account.</p>{{end}}
{{if .Required}}<p class="muted">Deciding requests needs a session signed in with your second factor{{if .AAL2}}; this one is{{end}}.</p>{{end}}
{{if .CanEnroll}}<form method="post" action="/console/2fa/begin" class="section-action"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">{{if .Enrolled}}Replace the authenticator{{else}}Set up an authenticator app{{end}}</button></form>
{{else if .Enrolled}}{{if not .AAL2}}<p class="muted">To replace it, sign in with your current authenticator first.</p>{{end}}
{{else}}<p class="muted">Ask the server administrator to reset your second factor; that opens a one-hour window to set it up.</p>{{end}}
{{if .CanRegenerate}}<div class="danger-zone"><h2>Recovery codes</h2><p class="muted">Generating new codes immediately invalidates all previous recovery codes.</p><form method="post" action="/console/2fa/recovery-codes"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit" class="danger">New recovery codes</button></form></div>{{end}}
</section>{{template "foot" .}}{{end}}

{{define "enroll"}}{{template "head" .}}<section class="card narrow-card">
<div class="card-head"><div><h1>Scan with your authenticator app</h1><p class="muted">This key is shown once. Scan the code or enter the link in the app, then type the six-digit code it shows.</p></div></div>
<figure class="qr-box">{{.QR}}</figure>
<details class="setup-uri"><summary>Cannot scan?</summary><p class="mono">{{.URI}}</p></details>
<form method="post" action="/console/2fa/confirm"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Code from the app<input type="text" name="code" class="code-input" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" placeholder="000000" required></label>
<button type="submit">Confirm</button></form>
</section>{{template "foot" .}}{{end}}

{{define "codes"}}{{template "head" .}}<section class="card narrow-card">
<div class="card-head"><div><h1>Recovery codes</h1></div><span class="badge badge-warn">Shown once</span></div>
<p class="warn">{{.Reason}} Save these codes now: they are shown once. Each one signs you in once if you lose the authenticator.</p>
<ul class="codes">{{range .Codes}}<li><code>{{.}}</code></li>{{end}}</ul>
<div class="actions"><a class="button" href="/console/approvals">Continue</a></div>
</section>{{template "foot" .}}{{end}}

{{define "bounce"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url={{.Next}}">
<title>Keep — signing in</title>
<link rel="stylesheet" href="/console/console.css"></head><body><main><div class="auth-shell"><section class="card auth-card">
<p>Signed in.</p>
<div class="actions"><a class="button btn-full" href="{{.Next}}">Continue</a></div>
</section></div></main></body></html>{{end}}

{{define "error"}}{{template "head" .}}<div class="auth-shell"><section class="card auth-card">
<div class="auth-head"><span class="brand-mark brand-mark-lg" aria-hidden="true"></span><h1>Something went wrong</h1></div>
<p class="err" role="alert">{{.Message}}</p>
{{if .RequestID}}<p class="muted mono">request_id: {{.RequestID}}</p>{{end}}
<div class="actions"><a class="button btn-full" href="/console/approvals">Back to requests</a></div>
</section></div>{{template "foot" .}}{{end}}

{{define "org-nav"}}<nav class="org-nav" aria-label="Organization administration"><a href="/console/org/members">Members</a><a href="/console/org/auth">Authentication</a><a href="/console/policies">Deployment policies</a><a href="/console/agents">Agents</a><a href="/console/runners">Runners</a></nav>{{end}}

{{define "policies"}}{{template "head" .}}{{template "org-nav" .}}
<div class="page-head"><div><h1>Deployment policies</h1><p class="muted">Revision {{.Revision}}</p></div></div>
{{if .Saved}}<p role="status">Deployment policy saved.</p>{{end}}
<section class="card policy-card">
<form method="post" action="/console/policies/preview">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="expect_revision" value="{{.Revision}}">
<label>Maximum deployments per hour
<input class="policy-limit" type="number" name="max_deploys_per_hour" min="1" max="1000" required value="{{.MaxPerHour}}">
</label>
<label for="policy-json">Rules (JSON)</label>
<textarea id="policy-json" name="policy" rows="18" spellcheck="false" autocapitalize="off" autocomplete="off" required>{{.PolicyJSON}}</textarea>
<details>
<summary>Rule fields</summary>
<dl>
<dt><code>rules</code></dt><dd><code>secret_id</code>, <code>runner_id</code> or <code>labels</code>, <code>kind</code>, <code>path_prefix</code></dd>
<dt><code>exec_rules</code></dt><dd><code>secret_id</code>, <code>runner_id</code> or <code>labels</code>, <code>template_id</code></dd>
<dt><code>adoption_rules</code></dt><dd><code>secret_id</code>, <code>runner_id</code>, <code>kind</code> (<code>yaml-scalar</code>), <code>path</code>, <code>field</code></dd>
</dl>
<p>Use an exact UUID for each secret. To clear a rule list, use <code>[]</code>.</p>
</details>
<div class="actions"><button type="submit">Preview changes</button></div>
</form></section>{{template "foot" .}}{{end}}

{{define "policies-preview"}}{{template "head" .}}{{template "org-nav" .}}
<div class="page-head"><div><h1>Review policy changes</h1><p class="muted">Revision {{.PrevRevision}} to {{.Revision}}</p></div></div>
<section class="card policy-card">
<h2>Deployments per hour</h2>
<p>{{if eq .PrevMaxPerHour .MaxPerHour}}{{.MaxPerHour}} (unchanged){{else}}{{.PrevMaxPerHour}} to {{.MaxPerHour}}{{end}}</p>
{{if .Added}}<h2>Rules added</h2><ul>{{range .Added}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
{{if .Removed}}<h2>Rules removed</h2><ul>{{range .Removed}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
{{if not (or .Added .Removed)}}<p>No rule changes.</p>{{end}}
<form method="post" action="/console/policies">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="expect_revision" value="{{.PrevRevision}}">
<input type="hidden" name="max_deploys_per_hour" value="{{.MaxPerHour}}">
<input type="hidden" name="policy" value="{{.PolicyJSON}}">
<div class="actions"><button type="submit">Save changes</button><a href="/console/policies">Discard draft</a></div>
</form></section>{{template "foot" .}}{{end}}

{{define "org-members"}}{{template "head" .}}{{template "org-nav" .}}
<div class="page-head"><div><h1>Organization members</h1></div></div>
{{if .Saved}}<p class="note" role="status">Member settings saved.</p>{{end}}
<form method="get" action="/console/org/members" class="org-search">
<label>Find a member<input type="text" name="q" value="{{.Search}}" placeholder="Email, subject reference, or user ID" maxlength="255"></label>
<button type="submit" class="secondary">Search</button>
{{if .Search}}<a href="/console/org/members">Clear search</a>{{end}}
</form>
{{range .Members}}<section class="card org-member">
<h2>{{.Email}}</h2>
<form method="post" action="/console/org/members" class="org-form">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="user_id" value="{{.UserID}}">
<div class="org-fields">
<label>Organization role<select name="role">
{{if not .Role}}<option value="">No organization role</option>{{end}}
<option value="viewer"{{if eq .Role "viewer"}} selected{{end}}>Viewer</option>
<option value="member"{{if eq .Role "member"}} selected{{end}}>Member</option>
<option value="admin"{{if eq .Role "admin"}} selected{{end}}>Administrator</option>
</select></label>
<label>Status<select name="status"><option value="active"{{if eq .Status "active"}} selected{{end}}>Active</option>
<option value="blocked"{{if eq .Status "blocked"}} selected{{end}}>Blocked</option></select></label>
</div>
<label>External subject reference<input type="text" name="external_ref" value="{{.ExternalRef}}" autocomplete="off" spellcheck="false" maxlength="2320" aria-describedby="subject-ref-{{.UserID}}"></label>
<p class="muted" id="subject-ref-{{.UserID}}"><code>oidc:issuer#subject</code> or <code>mesh:issuer:user-uuid</code></p>
<button type="submit">Save member</button>
</form>
</section>{{else}}<section class="card empty"><p>{{if .Search}}No members match this search.{{else}}No members on this page.{{end}}</p></section>{{end}}
{{if or .Prev .Next}}<nav class="org-nav org-pages" aria-label="Member pages">
{{if .Prev}}<a href="{{.Prev}}">Previous page</a>{{end}}{{if .Next}}<a href="{{.Next}}">Next page</a>{{end}}
</nav>{{end}}
{{template "foot" .}}{{end}}

{{define "org-auth"}}{{template "head" .}}{{template "org-nav" .}}
<div class="page-head"><div><h1>Organization authentication</h1></div></div>
{{if .Saved}}<p class="note" role="status">Authentication settings saved.</p>{{end}}
<section class="card">
<h2>OIDC sign-in</h2>
{{if .RedirectURI}}<p>Redirect URI <code class="org-redirect">{{.RedirectURI}}</code></p>
{{else}}<p class="warn">Set a valid public Console URL to get a redirect URI.</p>{{end}}
<form method="post" action="/console/org/auth/oidc" class="org-form">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Issuer URL<input type="text" name="issuer" value="{{.Issuer}}" required maxlength="2048" placeholder="https://accounts.example.com" autocomplete="off"></label>
<label>Public client ID<input type="text" name="client_id" value="{{.ClientID}}" required maxlength="255" autocomplete="off"></label>
<div class="org-fields">
<label>Subject scheme<select name="subject_scheme">
<option value="oidc"{{if eq .SubjectScheme "oidc"}} selected{{end}}>OIDC</option>
<option value="mesh"{{if eq .SubjectScheme "mesh"}} selected{{end}}>Mesh</option>
</select></label>
<label>OIDC sign-in<select name="enabled">
<option value="false"{{if not .Enabled}} selected{{end}}>Disabled</option><option value="true"{{if .Enabled}} selected{{end}}>Enabled</option>
</select></label>
<label>Token sign-in<select name="token_login">
<option value="true"{{if .TokenLogin}} selected{{end}}>Allowed</option><option value="false"{{if not .TokenLogin}} selected{{end}}>Disabled</option>
</select></label>
</div>
<button type="submit">Save OIDC settings</button>
</form></section>
<section class="card">
<h2>Two-factor policy</h2>
<form method="post" action="/console/org/auth/2fa" class="org-form">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Require two-factor authentication<select name="required">
<option value="false"{{if not .Require2FA}} selected{{end}}>Optional for organization members</option>
<option value="true"{{if .Require2FA}} selected{{end}}>Required for organization members</option>
</select></label>
<button type="submit">Save two-factor policy</button>
</form></section>
{{template "foot" .}}{{end}}

{{define "org-error"}}{{template "head" .}}<div class="auth-shell"><section class="card auth-card">
<p class="err" role="alert">{{.Message}}</p><a href="{{.Back}}">Back to organization settings</a>
</section></div>{{template "foot" .}}{{end}}

{{define "list"}}{{template "head" .}}{{if .OrgAdmin}}{{template "org-nav" .}}{{end}}<div class="page-head"><div><h1>Approval requests</h1><p class="muted">Review and decide pending secret access requests.</p></div>{{if or .ShowIncidents .ShowAlerts}}<nav aria-label="Organization operations" class="console-section-links">{{if .ShowIncidents}}<a href="/console/incidents">Rotation incidents</a>{{end}}{{if .ShowAlerts}}<a href="/console/alerts">Alert channels</a>{{end}}</nav>{{end}}</div>
<section class="card table-card">{{if .Rows}}<div class="scroll"><table><thead><tr><th>Secret</th><th>Class</th><th>Target</th><th>Requested by</th><th>Status</th><th>Expires</th></tr></thead><tbody>
{{range .Rows}}<tr><td><a class="row-link" href="/console/approvals/{{.ID}}">{{.Secret}}</a></td><td><span class="badge badge-muted">{{.Class}}</span></td><td class="cell-wrap">{{.Target}}</td><td>{{.Requester}}</td><td><span class="badge st-{{.Status}}">{{.StatusText}}</span></td><td class="cell-nowrap">{{.Expires}}</td></tr>
{{end}}</tbody></table></div>{{else}}<div class="empty"><p>No requests.</p><p class="muted">New approval requests will appear here.</p></div>{{end}}</section>{{template "foot" .}}{{end}}

{{define "card"}}{{template "head" .}}<div class="page-head"><div><a class="crumb" href="/console/approvals">&larr; Back to requests</a><h1>Request: {{.Secret}}</h1></div><p class="status-line">Status: <strong class="badge st-{{.Status}}">{{.StatusText}}</strong></p></div>
{{if .Note}}<p class="note">{{.Note}}</p>{{end}}
{{if .NoSecondFactor}}<p class="warn">Two-factor authentication is not set up: anyone holding your token can decide requests. <a href="/console/2fa">Set it up</a></p>{{end}}
{{if .NetAllowlist}}<section class="warn"><h2>Network destinations</h2><ul>{{range .NetAllowlist}}<li><code>{{.}}</code></li>{{end}}</ul><p>{{.NetWarning}}</p></section>{{end}}
<section class="card details-card"><dl>
{{if .Operation}}<dt>Operation</dt><dd>{{.Operation}}</dd>{{end}}
<dt>Requested by</dt><dd>{{.Requester}}</dd>
{{if .Sponsor}}<dt>Agent's sponsor</dt><dd>{{.Sponsor}}</dd>{{end}}
<dt>Secret</dt><dd>{{.Secret}} ({{.Class}})</dd>
<dt>Scope</dt><dd>{{.Scope}}</dd>
<dt>Host (runner)</dt><dd>{{.Runner}}</dd>
{{range .Target}}<dt>{{.Name}}</dt><dd>{{.Value}}</dd>
{{end}}
<dt>Requested</dt><dd>{{.Requested}}</dd>
<dt>Valid until</dt><dd>{{.Expires}}</dd>
{{if .Decided}}<dt>Decided at</dt><dd>{{.Decided}}</dd>{{end}}
{{if .Reason}}<dt>Reason</dt><dd>{{.Reason}}</dd>{{end}}
{{if .TargetKey}}<dt>Target key</dt><dd class="mono">{{.TargetKey}}</dd>{{end}}
<dt>Content hash</dt><dd class="mono">{{.Hash}}</dd>
<dt>request_id</dt><dd class="mono">{{.RequestID}}</dd>
</dl>
<p class="muted card-footnote">The secret value is never shown here.</p></section>
{{if .CanDecide}}<section class="card decision-card"><h2>Decision</h2><form method="post" action="/console/approvals/{{.ID}}/decision">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="binding" value="{{.Hash}}">
{{if .TargetKey}}<input type="hidden" name="target_key" value="{{.TargetKey}}">{{end}}
<label>Reason (required to reject)<input type="text" name="reason" maxlength="200" placeholder="Optional for approval, required to reject"></label>
<div class="actions"><button type="submit" name="decision" value="approve">{{.ApproveLabel}}</button>
<button type="submit" name="decision" value="reject" class="danger">Reject</button></div></form></section>{{end}}
{{template "foot" .}}{{end}}
`))

const consoleStyle = consoleOperationsStyle + consoleAgentRunnerStyle + `:root {
  --font-sans: "Inter", ui-sans-serif, system-ui, -apple-system, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  --background: 0 0% 100%;
  --page-bg: 180 20% 98%;
  --foreground: 180 23% 8%;
  --card: 0 0% 100%;
  --card-foreground: 180 23% 8%;
  --primary: 180 100% 21%;
  --primary-hover: 180 100% 18%;
  --primary-foreground: 0 0% 100%;
  --secondary: 180 30% 95%;
  --secondary-hover: 180 28% 90%;
  --secondary-foreground: 180 23% 8%;
  --muted: 180 20% 96%;
  --muted-foreground: 180 10% 40%;
  --border: 180 28% 90%;
  --input: 180 28% 90%;
  --ring: 180 100% 21%;
  --sidebar-background: 180 26% 96%;
  --sidebar-foreground: 180 15% 27%;
  --sidebar-border: 180 28% 90%;
  --destructive: 0 84% 60%;
  --destructive-bg: 0 72% 45%;
  --destructive-hover: 0 74% 39%;
  --destructive-foreground: 0 0% 100%;
  --success: 142 76% 36%;
  --warning: 38 92% 50%;
  --danger-bg: 0 86% 96%;
  --danger-border: 0 74% 85%;
  --danger-fg: 0 74% 38%;
  --warn-bg: 42 96% 94%;
  --warn-border: 38 78% 72%;
  --warn-fg: 30 85% 24%;
  --ok-bg: 142 60% 94%;
  --ok-border: 142 48% 78%;
  --ok-fg: 142 76% 24%;
  --info-bg: 180 45% 95%;
  --info-border: 180 42% 80%;
  --info-fg: 180 68% 20%;
  --radius: 0.5rem;
  --radius-card: 0.75rem;
  --radius-badge: 0.375rem;
  color-scheme: light;
}

@media (prefers-color-scheme: dark) {
  :root {
    --background: 180 29% 6%;
    --page-bg: 180 29% 6%;
    --foreground: 180 67% 94%;
    --card: 180 35% 9%;
    --card-foreground: 180 67% 94%;
    --primary: 172 66% 50%;
    --primary-hover: 172 70% 44%;
    --primary-foreground: 180 45% 4%;
    --secondary: 180 32% 17%;
    --secondary-hover: 180 32% 22%;
    --secondary-foreground: 180 67% 94%;
    --muted: 180 36% 12%;
    --muted-foreground: 180 10% 55%;
    --border: 180 30% 20%;
    --input: 180 30% 20%;
    --ring: 172 66% 50%;
    --sidebar-background: 180 45% 4%;
    --sidebar-foreground: 180 10% 55%;
    --sidebar-border: 180 30% 20%;
    --destructive: 0 91% 71%;
    --destructive-bg: 0 72% 48%;
    --destructive-hover: 0 72% 42%;
    --destructive-foreground: 0 0% 100%;
    --success: 142 71% 45%;
    --warning: 38 92% 55%;
    --danger-bg: 0 42% 15%;
    --danger-border: 0 55% 34%;
    --danger-fg: 0 91% 80%;
    --warn-bg: 38 42% 14%;
    --warn-border: 38 55% 32%;
    --warn-fg: 42 92% 76%;
    --ok-bg: 142 38% 14%;
    --ok-border: 142 48% 30%;
    --ok-fg: 142 72% 72%;
    --info-bg: 180 38% 14%;
    --info-border: 172 48% 30%;
    --info-fg: 172 70% 74%;
    color-scheme: dark;
  }
}

*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  min-height: 100vh;
  font: 400 0.9375rem/1.5 var(--font-sans);
  color: hsl(var(--foreground));
  background: hsl(var(--page-bg));
  -webkit-font-smoothing: antialiased;
}
a { color: hsl(var(--primary)); text-underline-offset: 3px; }
a:hover { text-decoration: underline; }
code, .mono { font-family: var(--font-mono); font-size: 0.8125rem; overflow-wrap: anywhere; }
h1 { margin: 0; font-size: 1.5rem; line-height: 1.3; font-weight: 600; letter-spacing: -0.02em; }
h2 { margin: 0 0 8px; font-size: 1rem; line-height: 1.4; font-weight: 600; }
p { margin: 0 0 12px; }
p:last-child { margin-bottom: 0; }
.muted { color: hsl(var(--muted-foreground)); font-size: 0.875rem; }

header {
  background: hsl(var(--sidebar-background));
  color: hsl(var(--sidebar-foreground));
  border-bottom: 1px solid hsl(var(--sidebar-border));
}
.header-inner {
  max-width: 960px;
  margin: 0 auto;
  padding: 10px 20px;
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  justify-content: space-between;
  align-items: center;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  text-decoration: none;
  color: hsl(var(--foreground));
  font-weight: 600;
  font-size: 0.9375rem;
}
.brand:hover { text-decoration: none; }
.brand-mark {
  display: inline-block;
  width: 28px;
  height: 28px;
  background-color: hsl(var(--primary));
  -webkit-mask: url("/favicon.svg") center / contain no-repeat;
  mask: url("/favicon.svg") center / contain no-repeat;
  flex: none;
}
.brand-mark-lg {
  display: block;
  width: 48px;
  height: 48px;
  margin: 0 auto 12px;
}
header nav {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
}
header nav a, header nav .link {
  display: inline-flex;
  align-items: center;
  min-height: 36px;
  padding: 0 10px;
  border-radius: var(--radius);
  color: hsl(var(--sidebar-foreground));
  background: transparent;
  border: 0;
  font: 500 0.875rem/1 var(--font-sans);
  text-decoration: none;
  cursor: pointer;
}
header nav a:hover, header nav .link:hover {
  color: hsl(var(--foreground));
  background: hsl(var(--secondary-hover));
  text-decoration: none;
}
.inline { display: inline-flex; margin: 0; }

main { max-width: 960px; margin: 0 auto; padding: 24px 20px 40px; }

.card {
  background: hsl(var(--card));
  color: hsl(var(--card-foreground));
  border: 1px solid hsl(var(--border));
  border-radius: var(--radius-card);
  box-shadow: 0 1px 2px rgba(0, 0, 0, .05);
  padding: 24px;
}
.card + .card { margin-top: 16px; }

.auth-shell {
  min-height: calc(100vh - 64px);
  display: flex;
  align-items: center;
  justify-content: center;
}
.auth-shell-nav { min-height: auto; padding-top: 24px; }
.auth-card { width: 100%; max-width: 28rem; }
.auth-head { text-align: center; margin-bottom: 20px; }
.auth-head h1 { margin-bottom: 4px; }
.auth-card p > a.button { width: 100%; }
.auth-action { margin-top: 16px; }
.narrow-card { max-width: 40rem; margin: 0 auto; }

.card-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}
.card-head h1 { margin-bottom: 4px; }

.page-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 20px;
}
.page-head h1 { margin-top: 4px; }
.crumb {
  display: inline-block;
  font-size: 0.875rem;
  font-weight: 500;
  color: hsl(var(--muted-foreground));
  text-decoration: none;
  margin-bottom: 4px;
}
.crumb:hover { color: hsl(var(--foreground)); text-decoration: none; }
.status-line {
  margin: 0;
  font-size: 0.875rem;
  color: hsl(var(--muted-foreground));
}
.status-line .badge {
  margin-left: 6px;
  vertical-align: middle;
}

.divider {
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 20px 0;
  color: hsl(var(--muted-foreground));
  font-size: 0.8125rem;
}
.divider::before, .divider::after {
  content: "";
  flex: 1;
  height: 1px;
  background: hsl(var(--border));
}

label {
  display: block;
  font-size: 0.875rem;
  font-weight: 500;
  color: hsl(var(--foreground));
  margin-bottom: 14px;
}
input[type=text], input[type=password], .mapping-form select, .org-form select {
  display: block;
  width: 100%;
  min-height: 38px;
  padding: 8px 12px;
  margin-top: 6px;
  font: 400 0.9375rem/1.4 var(--font-sans);
  color: hsl(var(--foreground));
  background: hsl(var(--background));
  border: 1px solid hsl(var(--input));
  border-radius: var(--radius);
  box-shadow: 0 1px 2px rgba(0, 0, 0, .05);
}
.org-nav { display: flex; flex-wrap: wrap; gap: 8px 20px; margin-bottom: 12px; }
.policy-limit, .policy-card textarea { display: block; padding: 9px 10px; border: 1px solid hsl(var(--input)); border-radius: 6px; background: hsl(var(--card)); color: inherit; }
.policy-limit:focus-visible, .policy-card textarea:focus-visible { outline: 2px solid hsl(var(--ring)); outline-offset: 2px; }
.policy-limit { width: 10em; margin-bottom: 16px; }
.policy-card textarea { box-sizing: border-box; width: 100%; margin-top: 6px; font-family: monospace; font-size: 1rem; resize: vertical; }
.policy-card details { margin-top: 12px; }
.policy-card dd { margin: 0 0 8px; }
.policy-card code { overflow-wrap: anywhere; }
.policy-card .actions a { align-self: center; }
.org-pages { margin-top: 20px; }
.org-nav a, .org-search a { align-content: center; min-height: 36px; }
.org-search { display: flex; flex-wrap: wrap; align-items: end; gap: 10px; margin: 0 0 18px; }
.org-search label { flex: 1 1 250px; margin: 0; }
.org-member h2 { overflow-wrap: anywhere; }
.org-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(160px, 100%), 1fr)); gap: 0 12px; }
.org-redirect { display: block; overflow-wrap: anywhere; margin-top: 4px; padding: 8px 12px; background: hsl(var(--muted)); }
input::placeholder { color: hsl(var(--muted-foreground)); }
.code-input {
  font-family: var(--font-mono);
  font-size: 1.125rem;
  letter-spacing: 0.25em;
  text-align: center;
}
.mono-input { font-family: var(--font-mono); font-size: 0.875rem; }

button, a.button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 36px;
  padding: 8px 16px;
  font: 500 0.875rem/1.2 var(--font-sans);
  border: 1px solid transparent;
  border-radius: var(--radius);
  background: hsl(var(--primary));
  color: hsl(var(--primary-foreground));
  text-decoration: none;
  cursor: pointer;
}
button:hover, a.button:hover {
  background: hsl(var(--primary-hover));
  text-decoration: none;
}
button.secondary, a.button.secondary {
  background: hsl(var(--secondary));
  color: hsl(var(--secondary-foreground));
  border-color: hsl(var(--border));
}
button.secondary:hover, a.button.secondary:hover {
  background: hsl(var(--secondary-hover));
}
button.danger {
  background: hsl(var(--destructive-bg));
  color: hsl(var(--destructive-foreground));
}
button.danger:hover {
  background: hsl(var(--destructive-hover));
}
.btn-full { width: 100%; }

button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible {
  outline: none;
  box-shadow: 0 0 0 2px hsl(var(--card)), 0 0 0 4px hsl(var(--ring));
}
input:focus-visible, select:focus-visible { border-color: hsl(var(--ring)); }

.actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.section-action { margin-top: 16px; }
.danger-zone {
  margin-top: 24px;
  padding-top: 20px;
  border-top: 1px solid hsl(var(--border));
}
.danger-zone form { margin-top: 12px; }

.err, .warn, .note {
  padding: 12px 14px;
  border-radius: var(--radius);
  border: 1px solid transparent;
  margin: 0 0 16px;
  font-size: 0.875rem;
}
.err {
  background: hsl(var(--danger-bg));
  border-color: hsl(var(--danger-border));
  color: hsl(var(--danger-fg));
}
.warn {
  background: hsl(var(--warn-bg));
  border-color: hsl(var(--warn-border));
  color: hsl(var(--warn-fg));
}
.warn h2 { color: inherit; font-size: 0.9375rem; }
.warn ul { margin: 8px 0 10px; padding-left: 20px; }
.warn li { margin-bottom: 4px; }
.warn a { color: inherit; font-weight: 600; text-decoration: underline; }
.note {
  background: hsl(var(--info-bg));
  border-color: hsl(var(--info-border));
  color: hsl(var(--info-fg));
}

.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: var(--radius-badge);
  border: 1px solid transparent;
  font-size: 0.75rem;
  line-height: 1.4;
  font-weight: 500;
  white-space: nowrap;
}
.badge-muted {
  background: hsl(var(--secondary));
  border-color: hsl(var(--border));
  color: hsl(var(--secondary-foreground));
}
.badge-ok, .st-approved {
  background: hsl(var(--ok-bg));
  border-color: hsl(var(--ok-border));
  color: hsl(var(--ok-fg));
}
.badge-warn, .st-requested {
  background: hsl(var(--warn-bg));
  border-color: hsl(var(--warn-border));
  color: hsl(var(--warn-fg));
}
.st-rejected, .st-expired {
  background: hsl(var(--danger-bg));
  border-color: hsl(var(--danger-border));
  color: hsl(var(--danger-fg));
}

.table-card { padding: 0; overflow: hidden; }
.scroll { overflow-x: auto; max-width: 100%; }
table { border-collapse: collapse; width: 100%; font-size: 0.875rem; }
th {
  padding: 10px 16px;
  text-align: left;
  font-size: 0.75rem;
  font-weight: 500;
  color: hsl(var(--muted-foreground));
  background: hsl(var(--muted));
  border-bottom: 1px solid hsl(var(--border));
  white-space: nowrap;
}
td {
  padding: 12px 16px;
  border-bottom: 1px solid hsl(var(--border));
  vertical-align: middle;
}
tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover { background: hsl(var(--muted)); }
.row-link { font-weight: 500; color: hsl(var(--foreground)); text-decoration: none; }
.row-link:hover { color: hsl(var(--primary)); text-decoration: underline; }
.cell-wrap { overflow-wrap: anywhere; min-width: 160px; }
.cell-nowrap { white-space: nowrap; color: hsl(var(--muted-foreground)); }
.empty { text-align: center; padding: 48px 20px; }
.empty p:first-child { font-weight: 500; margin-bottom: 4px; }

.details-card { margin-bottom: 16px; }
dl {
  display: grid;
  grid-template-columns: minmax(140px, max-content) minmax(0, 1fr);
  gap: 10px 20px;
  margin: 0;
}
dt { color: hsl(var(--muted-foreground)); font-size: 0.875rem; font-weight: 500; }
dd { margin: 0; font-size: 0.9375rem; overflow-wrap: anywhere; min-width: 0; }
.card-footnote {
  margin-top: 18px;
  padding-top: 14px;
  border-top: 1px solid hsl(var(--border));
}
.decision-card h2 { margin-bottom: 14px; }

.qr-box {
  margin: 20px auto;
  padding: 16px;
  width: fit-content;
  max-width: 100%;
  background: #fff;
  border: 1px solid hsl(var(--border));
  border-radius: var(--radius-card);
}
.qr { display: block; width: 220px; max-width: 100%; height: auto; }
.setup-uri {
  margin: 0 0 20px;
  padding: 10px 14px;
  border: 1px solid hsl(var(--border));
  border-radius: var(--radius);
  background: hsl(var(--muted));
}
.setup-uri summary { cursor: pointer; font-size: 0.875rem; font-weight: 500; }
.setup-uri p { margin-top: 8px; }

.codes {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  list-style: none;
  margin: 16px 0 20px;
  padding: 0;
}
.codes li {
  padding: 10px 12px;
  border: 1px solid hsl(var(--border));
  border-radius: var(--radius);
  background: hsl(var(--muted));
  text-align: center;
}
.codes code { font-size: 0.9rem; letter-spacing: 0.04em; color: hsl(var(--foreground)); }

@media (max-width: 767px) {
  .header-inner { padding: 8px 16px; }
  header nav a, header nav .link { min-height: 44px; padding: 0 8px; }
  main { padding: 16px 14px 32px; }
  .card { padding: 18px 16px; }
  .table-card { padding: 0; }
  button, a.button { min-height: 44px; }
  input[type=text], input[type=password], .mapping-form select, .org-form select { min-height: 44px; }
  .actions button, .actions a.button { width: 100%; }
  .section-action button, .section-action a.button, .danger-zone button { width: 100%; }
  .codes { grid-template-columns: 1fr; }
  dl { grid-template-columns: 1fr; gap: 4px; }
  dt { margin-top: 10px; }
  dt:first-child { margin-top: 0; }
}
`
