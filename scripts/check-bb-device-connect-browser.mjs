// Browser fixture input stays on stdin. Failures print step names only;
// neither CDP errors nor URLs, form data, cookies or credentials are printed.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {access, mkdir, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {monitorChromium, startupBudget} from './lib/chromium-startup.mjs';
import {withChromiumProfile} from './lib/chromium-profile.mjs';

let step = 'setup';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function main() {
  let source = '';
  for await (const chunk of process.stdin) source += chunk;
  const input = JSON.parse(source);
  const candidates = [process.env.CHROME_BIN, '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'].filter(Boolean);
  let chrome;
  for (const path of candidates) { try { await access(path); chrome = path; break; } catch {} }
  assert(chrome);
  await mkdir(input.screens, {recursive: true});
  const raw = input.device;
  const encodings = [raw, Buffer.from(raw).toString('hex'), Buffer.from(raw).toString('base64'), Buffer.from(raw).toString('base64url'), encodeURIComponent(raw), [...raw].reverse().join('')];
  const noLeak = value => assert(!encodings.some(code => value.includes(code)));
  await withChromiumProfile('keep-console-login-', async ({path: profile, diagnostic, cleanup}) => {
    const browser = spawn(chrome, ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-background-networking', '--disable-component-update', '--no-first-run', '--no-default-browser-check', '--ignore-certificate-errors', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], {stdio: ['ignore', 'ignore', 'pipe']});
    const monitor = monitorChromium(browser, diagnostic, {startupBudgetMs: startupBudget()});
    let socket;
    try {
      const port = await monitor.port(profile);
      const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      socket = new WebSocket(targets.find(t => t.type === 'page').webSocketDebuggerUrl);
      await new Promise((resolve, reject) => { socket.addEventListener('open', resolve, {once: true}); socket.addEventListener('error', reject, {once: true}); });
      let seq = 0, unsafe = false, exceptions = false, connectResponses = 0, connectStatus;
      const pending = new Map();
      socket.addEventListener('message', event => { try {
        const m = JSON.parse(event.data);
        if (m.id && pending.has(m.id)) {
          const p = pending.get(m.id); pending.delete(m.id);
          m.error ? p.reject(new Error('CDP refused')) : p.resolve(m.result);
        }
        if (m.method === 'Runtime.exceptionThrown') exceptions = true;
        if (m.method === 'Audits.issueAdded' && m.params.issue.code === 'ContentSecurityPolicyIssue') unsafe = true;
        if (m.method === 'Network.responseReceived' && new URL(m.params.response.url).pathname === '/console/connect') {
          connectResponses++;
          connectStatus = m.params.response.status;
          const h = Object.fromEntries(Object.entries(m.params.response.headers).map(([k,v]) => [k.toLowerCase(), String(v)]));
          noLeak(JSON.stringify(h));
          assert.equal(h['cache-control'], 'no-store');
          assert.equal(h['pragma'], 'no-cache');
          assert.equal(h['x-frame-options'], 'DENY');
          assert.equal(h['referrer-policy'], 'no-referrer');
          assert(h['content-security-policy'].includes("frame-ancestors 'none'"));
          assert(m.params.response.status < 500);
        }
      } catch { unsafe = true; } });
      const cdp = (method, params = {}) => new Promise((resolve, reject) => {
        const id = ++seq; pending.set(id, {resolve, reject}); socket.send(JSON.stringify({id, method, params}));
      });
      for (const domain of ['Page', 'Runtime', 'Network', 'Audits']) await cdp(`${domain}.enable`);
      const evaluate = async expression => {
        const r = await cdp('Runtime.evaluate', {expression, returnByValue: true, awaitPromise: true});
        assert(!r.exceptionDetails); return r.result.value;
      };
      const wait = async expression => {
        const deadline = performance.now() + 15000;
        while (performance.now() < deadline) {
          assert(!unsafe && !exceptions);
          try { if (await evaluate(expression)) return; } catch {}
          await sleep(40);
        }
        assert.fail('step timed out');
      };
      const navigate = async path => { await cdp('Page.navigate', {url: input.keep + path}); };
      const click = selector => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
      const fill = (selector, value) => evaluate(`document.querySelector(${JSON.stringify(selector)}).value=${JSON.stringify(value)}`);
      const page = async () => {
        await wait('document.readyState === "complete"');
        noLeak(await evaluate('document.documentElement.outerHTML'));
        assert(!unsafe && !exceptions);
      };
      const screenshots = async state => {
        await page();
        for (const width of [1440, 393]) for (const theme of ['light', 'dark']) {
          await cdp('Emulation.setDeviceMetricsOverride', {width, height: width === 393 ? 852 : 1000, deviceScaleFactor: 1, mobile: false});
          await cdp('Emulation.setEmulatedMedia', {features: [{name: 'prefers-color-scheme', value: theme}]});
          await evaluate('document.fonts.ready.then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))))');
          assert(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'));
          const {cssContentSize} = await cdp('Page.getLayoutMetrics');
          const {data} = await cdp('Page.captureScreenshot', {format: 'png', captureBeyondViewport: true, clip: {x: 0, y: 0, width, height: Math.ceil(cssContentSize.height), scale: 1}});
          await writeFile(join(input.screens, `${state}-${width}-${theme}.png`), Buffer.from(data, 'base64'));
        }
      };
      const connect = code => '/console/connect?code=' + encodeURIComponent(code);
      step = 'anonymous connect return';
      await navigate(connect(input.approvedCode));
      await wait('location.pathname === "/console/login" && !!document.querySelector("input[name=token]")');
      step = 'token sign-in';
      await fill('input[name=token]', input.token);
      await click('form[method="post"][action="/console/login"] button');
      await wait('location.pathname === "/console/connect" && document.body.innerText.includes("Verify your identity")');
      assert.equal(await evaluate('document.querySelectorAll("button[name=decision]").length'), 0);
      step = 'new user enrollment';
      await click('a[href="/console/login/2fa"]');
      await wait('location.pathname === "/console/login/2fa" && !!document.querySelector("a[href=\\"/console/2fa\\"]")');
      await click('a[href="/console/2fa"]');
      await wait('!!document.querySelector("form[action=\\"/console/2fa/begin\\"] button")');
      await click('form[action="/console/2fa/begin"] button');
      await wait('!!document.querySelector("form[action=\\"/console/2fa/confirm\\"] input[name=code]")');
      await fill('input[name=code]', input.totp);
      await click('form[action="/console/2fa/confirm"] button');
      await wait('document.querySelectorAll(".codes code").length === 10');
      const recovery = await evaluate('document.querySelector(".codes code").textContent');
      step = 'real recovery reauthentication';
      await navigate('/console/login/2fa');
      await wait('!!document.querySelector("input[name=recovery]")');
      await fill('input[name=recovery]', recovery);
      await click('form:has(input[name=recovery]) button');
      step = 'snapshot and label';
      await wait('location.pathname === "/console/connect" && document.querySelectorAll("button[name=decision]").length > 0');
      assert.equal(await evaluate('!!window.connectLabelExecuted || !!document.querySelector("main img")'), false);
      assert(await evaluate('document.body.innerText.includes("<img src=x onerror=")'));
      const selector = `form:has(input[name=scope][value="org:${input.org}"])`;
      assert(await evaluate(`!!document.querySelector(${JSON.stringify(selector)})`));
      assert(await evaluate('document.body.innerText.includes("Profile") && document.body.innerText.includes("Confirmed by") && document.body.innerText.includes("Expires")'));
      await screenshots('pending');
      step = 'approve';
      const replay = await evaluate(`new URLSearchParams(new FormData(document.querySelector(${JSON.stringify(selector)}))).toString()`);
      await click(selector + ' button[value=approve]');
      await wait('document.body.innerText.includes("Connection approved.")');
      await screenshots('approved');
      step = 'repeat approved form';
      // Console CSP permits ordinary forms and deliberately forbids fetch.
      // Replay through the same browser navigation path as the first decision.
      await evaluate(`(() => {
        const form = document.createElement('form');
        form.method = 'POST'; form.action = '/console/connect';
        for (const [name, value] of new URLSearchParams(${JSON.stringify(replay + '&decision=approve')})) {
          const field = document.createElement('input');
          field.type = 'hidden'; field.name = name; field.value = value; form.append(field);
        }
        document.body.append(form); form.submit();
      })()`);
      await wait('document.body.innerText.includes("Connection unavailable.")');
      assert.equal(connectStatus, 409);
      await page();
      step = 'deny';
      await navigate(connect(input.deniedCode));
      await wait(`!!document.querySelector(${JSON.stringify(selector + ' button[value=deny]')})`);
      await click(selector + ' button[value=deny]');
      await wait('document.body.innerText.includes("Connection denied.")');
      await screenshots('denied');
      step = 'expiry';
      await navigate(connect(input.expiredCode));
      await wait('location.pathname === "/console/connect" && document.body.innerText.includes("Connection unavailable.")');
      assert.equal(await evaluate('document.querySelectorAll("button[name=decision]").length'), 0);
      await screenshots('expired');
      step = 'console session cookie';
      const {cookies} = await cdp('Network.getCookies', {urls: [input.keep + '/console/connect']});
      const session = cookies.find(c => c.name === 'keep_console');
      assert(session && session.httpOnly && session.secure && session.sameSite === 'Strict');
      await writeFile(input.cookieDump, session.value, {mode: 0o600});
      step = 'browser response guards';
      assert(connectResponses >= 7 && !unsafe && !exceptions);
      process.stdout.write('PASS device connect browser\n');
    } finally {
      try { socket?.close(); } catch {}
      await monitor.cleanup().catch(() => {});
      await cleanup();
    }
  });
}
main().catch(() => { process.stderr.write('FAIL device connect browser: ' + step + '\n'); process.exitCode = 1; });
