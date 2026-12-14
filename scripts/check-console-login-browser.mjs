// Drive the console sign-in (/console/login) in Chromium against a stand-in
// identity provider on another origin. Fixtures arrive on stdin; the run
// prints only a fixed result line with origins-relative paths, never a query
// string (state, nonce and code live there). Every failure carries a fixed
// message naming the step. Elements are found by accessible role and name.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {appendFileSync} from 'node:fs';
import {access, appendFile} from 'node:fs/promises';
import {monitorChromium, startupBudget} from './lib/chromium-startup.mjs';
import {withChromiumProfile} from './lib/chromium-profile.mjs';

const FLOW_MS = 15000;
const SIGN_IN = 'Sign in with your identity provider';
const sleep = ms => new Promise(r => setTimeout(r, ms));
let step = 'setup';
// Keep's cookies along the run, by name and attributes only, never a value:
// which response set them and whether the next request carried them or the
// browser held them back (and why). Printed with the result and on failure.
const TRACED = ['keep_console', 'keep_oidc_binding', 'keep_console_return'];
let traceLines = () => [];

async function main() {
  let source = '';
  for await (const chunk of process.stdin) source += chunk;
  const input = JSON.parse(source);
  const keep = input.keep, idp = input.idp, org = input.org;
  assert(new URL(keep).origin !== new URL(idp).origin, 'console login browser: the IdP must be another origin');
  const candidates = [process.env.CHROME_BIN, '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'].filter(Boolean);
  let chrome;
  for (const path of candidates) { try { await access(path); chrome = path; break; } catch {} }
  assert(chrome, 'console login browser: Chromium is required');

  await withChromiumProfile('keep-console-login-', async ({path: profile, diagnostic, cleanup}) => {
    const browser = spawn(chrome, ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-background-networking', '--disable-component-update', '--no-first-run', '--no-default-browser-check',
      '--ignore-certificate-errors', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], {stdio: ['ignore', 'ignore', 'pipe']});
    const monitor = monitorChromium(browser, diagnostic, {startupBudgetMs: startupBudget()});
    let socket;
    try {
      step = 'browser';
      const port = await monitor.port(profile);
      assert(port, 'console login browser: Chromium did not start');
      const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      socket = new WebSocket(targets.find(t => t.type === 'page').webSocketDebuggerUrl);
      await new Promise((res, rej) => { socket.addEventListener('open', res, {once: true}); socket.addEventListener('error', rej, {once: true}); });
      let seq = 0, loaded;
      const pending = new Map(), csp = [], exceptions = [], responses = [], hops = new Map(), extra = [], counts = new Map();
      const bump = (kind, id) => { const k = kind + id, n = counts.get(k) || 0; counts.set(k, n + 1); return n; };
      // Keep's hops only, by path; a hop not yet seen is skipped.
      traceLines = () => extra.map(e => { const u = (hops.get(e.id) || [])[e.n]; return u && u.origin === new URL(keep).origin ? e.text(u.pathname) : ''; }).filter(Boolean);
      // A response as origin + path + status; the query is dropped here, so
      // nothing below can print it.
      const seen = (u, status) => { const x = new URL(u); responses.push({origin: x.origin, path: x.pathname, status}); };
      // A throw in this listener would bypass main().catch and print the raw
      // error (a URL with its query) through Node's default handler.
      socket.addEventListener('message', ev => { try {
        const m = JSON.parse(ev.data);
        if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(new Error('console login browser: CDP command failed')) : p.res(m.result); return; }
        if (m.method === 'Page.loadEventFired' && loaded) { loaded(); loaded = undefined; }
        if (m.method === 'Runtime.exceptionThrown') exceptions.push('unhandled exception');
        // A CSP refusal shows as a console entry and as an audit issue; either
        // one is a violation. Only the directive is kept, never the URL.
        if (m.method === 'Log.entryAdded' && /Content Security Policy/.test(m.params.entry.text || '')) csp.push(/form-action/.test(m.params.entry.text) ? 'form-action' : 'other');
        if (m.method === 'Audits.issueAdded' && m.params.issue.code === 'ContentSecurityPolicyIssue') {
          const d = m.params.issue.details.contentSecurityPolicyIssueDetails || {};
          csp.push(d.violatedDirective === 'form-action' ? 'form-action' : 'other');
        }
        // A redirect chain keeps one requestId: hop n of a chain pairs with
        // the n-th ExtraInfo event of that id, whichever event comes first.
        if (m.method === 'Network.requestWillBeSent') (hops.get(m.params.requestId) || hops.set(m.params.requestId, []).get(m.params.requestId)).push(new URL(m.params.request.url));
        if (m.method === 'Network.requestWillBeSentExtraInfo') {
          const sent = (m.params.associatedCookies || []).filter(c => TRACED.includes(c.cookie.name))
            .map(c => c.blockedReasons.length ? `${c.cookie.name} held back [${c.blockedReasons.join(',')}]` : `${c.cookie.name} sent`);
          extra.push({id: m.params.requestId, n: bump('q', m.params.requestId), text: p => `request ${p}: ${sent.join('; ') || 'no keep cookie'}`});
        }
        if (m.method === 'Network.responseReceivedExtraInfo') {
          const header = Object.entries(m.params.headers || {}).filter(([k]) => k.toLowerCase() === 'set-cookie').map(([, v]) => v).join('\n');
          // Name and attributes only; a traced value goes to the harness's
          // scan list, so the scan covers this trace too.
          const set = header.split('\n').filter(Boolean).map(line => {
            const [pair, ...attrs] = line.split(';');
            const name = pair.slice(0, pair.indexOf('=')).trim();
            if (!TRACED.includes(name)) return '';
            const value = pair.slice(pair.indexOf('=') + 1).trim();
            // The return cookie holds an approval id, no login material (it
            // shows in the card's path), so it is not a scan entry.
            if (value && name !== 'keep_console_return') appendFileSync(input.traceDump, value + '\n');
            return `set ${name} (${attrs.map(x => x.trim()).join('; ')})`;
          }).filter(Boolean);
          const blocked = (m.params.blockedCookies || []).map(c => [c.cookieLine.slice(0, c.cookieLine.indexOf('=')).trim(), c.blockedReasons])
            .filter(([name]) => TRACED.includes(name)).map(([name, why]) => `refused ${name} [${why.join(',')}]`);
          const status = m.params.statusCode;
          extra.push({id: m.params.requestId, n: bump('s', m.params.requestId), text: p => (set.length || blocked.length) && `response ${p} ${status}: ${[...set, ...blocked].join('; ')}`});
        }
        if (m.method === 'Network.requestWillBeSent' && m.params.redirectResponse) seen(m.params.redirectResponse.url, m.params.redirectResponse.status);
        if (m.method === 'Network.responseReceived') seen(m.params.response.url, m.params.response.status);
      } catch { exceptions.push('listener'); } });
      const cdp = (method, params = {}) => new Promise((res, rej) => { const id = ++seq; pending.set(id, {res, rej}); socket.send(JSON.stringify({id, method, params})); });
      for (const domain of ['Page', 'Runtime', 'Log', 'Network', 'Audits', 'DOM', 'Accessibility']) await cdp(`${domain}.enable`);
      const where = async () => {
        try {
          const r = await cdp('Runtime.evaluate', {expression: 'location.origin + " " + location.pathname + " " + document.readyState', returnByValue: true});
          const [origin, path, state] = r.result.value.split(' ');
          return {origin, path, state};
        } catch { return {}; }
      };
      const navigate = async url => {
        const ready = new Promise(r => { loaded = r; });
        await cdp('Page.navigate', {url});
        await Promise.race([ready, sleep(FLOW_MS).then(() => assert.fail('console login browser: navigation timeout'))]);
      };
      // Elements by accessible name; roles listed, so the old button and the
      // new link are both found and the run dies on what follows the click,
      // not on a selector.
      // A lookup that races a navigation (the document it asked about is gone)
      // is "not there yet" for the polling callers, not a failure.
      const byName = async (name, roles) => {
        try {
          const {root} = await cdp('DOM.getDocument', {depth: 0});
          const {nodes} = await cdp('Accessibility.queryAXTree', {nodeId: root.nodeId, accessibleName: name});
          return nodes.filter(n => !n.ignored && roles.includes(n.role && n.role.value));
        } catch (error) {
          if (error.message === 'console login browser: CDP command failed') return [];
          throw error;
        }
      };
      const click = async (name, roles) => {
        const [node] = await byName(name, roles);
        assert(node, `console login browser: no ${roles.join('/')} named "${name}"`);
        await cdp('DOM.scrollIntoViewIfNeeded', {backendNodeId: node.backendDOMNodeId});
        const {model} = await cdp('DOM.getBoxModel', {backendNodeId: node.backendDOMNodeId});
        const q = model.content, x = (q[0] + q[4]) / 2, y = (q[1] + q[5]) / 2;
        await cdp('Input.dispatchMouseEvent', {type: 'mouseMoved', x, y});
        await cdp('Input.dispatchMouseEvent', {type: 'mousePressed', x, y, button: 'left', clickCount: 1});
        await cdp('Input.dispatchMouseEvent', {type: 'mouseReleased', x, y, button: 'left', clickCount: 1});
        return node.role.value;
      };
      // After a sign-in click the browser must reach the IdP's consent page.
      // A CSP refusal is reported as such, before any timeout.
      const reachIdP = async () => {
        const until = performance.now() + FLOW_MS;
        for (;;) {
          assert(!csp.includes('form-action'), 'console login browser: CSP form-action blocked the sign-in navigation to the IdP');
          const w = await where();
          if (w.origin === new URL(idp).origin && w.state === 'complete' && (await byName('Sign in', ['link'])).length) {
            assert(await keepCookies('keep_oidc_binding'), 'console login browser: no OIDC binding cookie at the IdP');
            return;
          }
          if (performance.now() > until) assert.fail('console login browser: the IdP consent page was not reached');
          await sleep(50);
        }
      };
      // Every page reached is checked for server errors so far: a page that
      // renders a 5xx stops the run at the step that reached it.
      const no5xx = () => {
        // Paths only: the origin is a fixture port, the query is never kept.
        const failed = responses.filter(r => r.status >= 500).map(r => `${r.origin === new URL(keep).origin ? 'keep' : 'idp'}${r.path}=${r.status}`);
        assert(failed.length === 0, 'console login browser: 5xx responses: ' + failed.join(' '));
      };
      const reachKeep = async (path, what) => {
        const until = performance.now() + FLOW_MS;
        for (;;) {
          const w = await where();
          if (w.origin === new URL(keep).origin && w.path === path && w.state === 'complete') return no5xx();
          if (performance.now() > until) assert.fail('console login browser: not reached: ' + what);
          await sleep(50);
        }
      };
      // Cookie values are login material too: they go to the harness's scan
      // list through a file, never to the output.
      const keepCookies = async name => {
        const {cookies} = await cdp('Network.getCookies', {urls: [keep + '/console', keep + '/console/login/oidc/callback']});
        const found = cookies.filter(c => c.name === name);
        for (const c of found) await appendFile(input.cookieDump, c.value + '\n');
        return found.length > 0;
      };
      const hasSession = () => keepCookies('keep_console');
      // The approval link's return cookie names an approval id, no login
      // material: only its presence is checked, its value is not recorded.
      const hasReturn = async () => (await cdp('Network.getCookies', {urls: [keep + '/console']})).cookies.some(c => c.name === 'keep_console_return');
      // Text typed into a field and submitted with Enter, whatever the form's
      // button says.
      const submitText = async (node, text) => {
        await cdp('DOM.focus', {backendNodeId: node.backendDOMNodeId});
        await cdp('Input.insertText', {text});
        await cdp('Input.dispatchKeyEvent', {type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r'});
        await cdp('Input.dispatchKeyEvent', {type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13});
      };
      const status = (path, origin = new URL(keep).origin) => responses.filter(r => r.origin === origin && r.path === path).map(r => r.status);
      const roles = {};

      // (a) The org page: the visible element starts the sign-in, the IdP
      // consents, the callback opens an AAL1 session, and the 2FA page offers
      // enrollment. The enroll button is found, never pressed.
      step = 'org-page';
      await cdp('Network.clearBrowserCookies');
      await navigate(`${keep}/console/login?org=${org}`);
      roles.orgPage = await click(SIGN_IN, ['button', 'link']);
      await reachIdP();
      step = 'org-consent';
      await click('Sign in', ['link']);
      await reachKeep('/console/approvals', 'the requests page after the callback');
      // The callback answers with its own page, which moves on to the console:
      // a redirect from it would keep the IdP's cross-site chain going.
      assert(status('/console/login/oidc/callback').includes(200), 'console login browser: the callback did not answer with its page');
      assert(await hasSession(), 'console login browser: no console session cookie after sign-in');
      step = 'twofa';
      await navigate(`${keep}/console/2fa`);
      assert((await byName('Two-factor authentication', ['heading'])).length === 1, 'console login browser: no Two-factor authentication heading');
      assert((await byName('Set up an authenticator app', ['button'])).length === 1, 'console login browser: no button to set up an authenticator app');
      const images = (await cdp('Runtime.evaluate', {expression: 'document.images.length', returnByValue: true})).result.value;
      assert(images === 0, 'console login browser: the 2FA page draws an image before enrollment');

      // (b) The generic page: the organization typed in and submitted with
      // Enter (whatever the form's button says), then the sign-in element.
      step = 'generic-page';
      await cdp('Network.clearBrowserCookies');
      await navigate(`${keep}/console/login`);
      const [field] = await byName('Organization ID', ['textbox']);
      assert(field, 'console login browser: no Organization ID field');
      await submitText(field, org);
      {
        // Either the org page (two-step) or straight to the IdP; anything a
        // CSP refusal stopped is caught by reachIdP.
        const until = performance.now() + FLOW_MS;
        for (;;) {
          assert(!csp.includes('form-action'), 'console login browser: CSP form-action blocked the sign-in navigation to the IdP');
          const w = await where();
          if (w.state === 'complete' && w.origin === new URL(idp).origin) break;
          if (w.state === 'complete' && w.origin === new URL(keep).origin && (await byName(SIGN_IN, ['button', 'link'])).length && !(await byName('Organization ID', ['textbox'])).length) {
            roles.genericPage = await click(SIGN_IN, ['button', 'link']);
            break;
          }
          if (performance.now() > until) assert.fail('console login browser: the generic form led nowhere');
          await sleep(50);
        }
      }
      await reachIdP();
      step = 'generic-consent';
      await click('Sign in', ['link']);
      await reachKeep('/console/approvals', 'the requests page after the generic sign-in');
      assert(await hasSession(), 'console login browser: no console session cookie after the generic sign-in');

      // (c) An approval link as the API, the CLI and the chat notice print it
      // (no query), opened with no session: the sign-in page of the
      // approval's organization (the IdP element, no Organization ID field),
      // the IdP, the second step of an admin with an authenticator, and then
      // the same approval card, not the list.
      step = 'approval-link';
      await cdp('Network.clearBrowserCookies');
      const card = `/console/approvals/${input.approval}`;
      await navigate(keep + card);
      await reachKeep('/console/login', 'the sign-in page after the approval link');
      assert((await byName(SIGN_IN, ['button', 'link'])).length === 1, 'console login browser: the approval link did not lead to the sign-in with the identity provider');
      assert(!(await byName('Organization ID', ['textbox'])).length, 'console login browser: the approval link asked for the organization');
      assert(await hasReturn(), 'console login browser: no return cookie after the approval link');
      roles.approvalLink = await click(SIGN_IN, ['button', 'link']);
      await reachIdP();
      step = 'approval-consent';
      await click('Sign in as the approver', ['link']);
      await reachKeep('/console/login/2fa', 'the second step after the approval link sign-in');
      assert(await hasSession(), 'console login browser: no console session cookie on the second step');
      step = 'approval-2fa';
      const [code] = await byName('Authenticator code', ['textbox']);
      assert(code, 'console login browser: no Authenticator code field');
      await submitText(code, input.code);
      await reachKeep(card, 'the approval card after the second step');
      assert((await byName('Request: DB_PASSWORD', ['heading'])).length === 1, 'console login browser: the approval card is not shown after the sign-in');
      assert(await hasSession(), 'console login browser: no console session cookie after the second step');
      assert(!(await hasReturn()), 'console login browser: the return cookie outlived the sign-in');

      // (d) An IdP account mapped to no Keep user: the callback refuses with
      // 401 and no session cookie is set. Last on purpose: the run ends on
      // the refused callback, whose URL carries the code and state, and the
      // leak red run that prints the final URL relies on it.
      step = 'unmapped';
      await cdp('Network.clearBrowserCookies');
      const before = status('/console/login/oidc/callback').length;
      await navigate(`${keep}/console/login?org=${org}`);
      await click(SIGN_IN, ['button', 'link']);
      await reachIdP();
      await click('Sign in as another account', ['link']);
      await reachKeep('/console/login/oidc/callback', 'the refused callback');
      const refused = status('/console/login/oidc/callback').slice(before);
      assert(refused.length === 1 && refused[0] === 401, 'console login browser: the unmapped account was not refused with 401');
      assert(/Sign-in failed/.test((await cdp('Runtime.evaluate', {expression: 'document.body.innerText', returnByValue: true})).result.value), 'console login browser: no sign-in failure message');
      assert(!(await hasSession()), 'console login browser: the unmapped account got a console session cookie');

      step = 'clean';
      assert(csp.length === 0, 'console login browser: a Content Security Policy violation was reported');
      assert(exceptions.length === 0, 'console login browser: unhandled exception in the page');
      no5xx();
      process.stdout.write(JSON.stringify({ok: true, roles, csp: 0, idpOrigin: new URL(idp).origin !== new URL(keep).origin, responses: responses.length, cookies: traceLines()}) + '\n');
    } finally {
      try { socket?.close(); } catch {}
      await monitor.cleanup().catch(() => {});
      await cleanup();
    }
  });
}
main().catch(error => {
  if (process.env.CONSOLE_LOGIN_BROWSER_DEBUG) process.stderr.write(String(error && error.stack) + '\n');
  const trace = traceLines();
  if (trace.length) process.stderr.write('cookie trace:\n' + trace.map(x => '  ' + x).join('\n') + '\n');
  process.stderr.write(`FAIL step=${step}: ${error.code === 'ERR_ASSERTION' || error.message === 'console login browser: CDP command failed' ? error.message : 'console login browser: unexpected failure'}\n`);
  process.exitCode = 1;
});
