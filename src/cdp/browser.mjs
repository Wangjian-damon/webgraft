import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { extractPrincipalFromPayload, mergePrincipals } from '../runtime/capability-graph.mjs';

export async function discoverBrowserExecutable() {
  const candidates = [
    process.env.WEBGRAFT_CHROME_PATH,
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    '/Applications/Arc.app/Contents/MacOS/Arc',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser'
  ].filter(Boolean);

  for (const exe of candidates) {
    try {
      await fs.access(exe);
      return exe;
    } catch {
      // continue
    }
  }

  const cacheDirs = [
    path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright'),
    path.join(os.homedir(), '.cache', 'ms-playwright')
  ];
  for (const dir of cacheDirs) {
    try {
      const entries = await fs.readdir(dir);
      const chromiumDirs = entries.filter((e) => e.startsWith('chromium-')).sort().reverse();
      for (const cd of chromiumDirs) {
        const possible = [
          path.join(dir, cd, 'chrome-mac', 'Chromium.app', 'Contents', 'MacOS', 'Chromium'),
          path.join(dir, cd, 'chrome-linux', 'chrome')
        ];
        for (const p of possible) {
          try {
            await fs.access(p);
            return p;
          } catch {
            // next
          }
        }
      }
    } catch {
      // ignore
    }
  }
  return null;
}

class CdpConnection {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();

    ws.addEventListener('message', (event) => {
      let msg;
      try {
        msg = JSON.parse(String(event.data));
      } catch {
        return;
      }
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      } else if (msg.method) {
        const list = this.listeners.get(msg.method);
        if (list) {
          for (const fn of list) fn(msg.params, msg.sessionId);
        }
      }
    });
  }

  send(method, params = {}, sessionId = undefined) {
    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify(payload));
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  close() {
    for (const { reject } of this.pending.values()) {
      reject(new Error('CDP connection closed'));
    }
    this.pending.clear();
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function connectWebSocket(wsUrl) {
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', (err) => reject(new Error(`CDP WS error: ${err.message || err}`)), { once: true });
  });
  return new CdpConnection(ws);
}

/**
 * Attach to an already-running Chrome instance launched with --remote-debugging-port=<port>.
 * Never closes or kills the user's browser on close().
 */
export async function attachCdpBrowser({ port = 9222, targetUrlMatch = '' } = {}) {
  const res = await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(4000) });
  if (!res.ok) {
    throw new Error(`Could not query Chrome debugging endpoint on port ${port} (${res.status})`);
  }
  const targets = await res.json();
  const pages = targets.filter((t) => t.type === 'page' && t.webSocketDebuggerUrl);
  const chosen =
    (targetUrlMatch ? pages.find((t) => String(t.url || '').includes(targetUrlMatch)) : null) || pages[0];
  if (!chosen) {
    throw new Error(`No debuggable Chrome page tab found on port ${port}`);
  }

  const cdp = await connectWebSocket(chosen.webSocketDebuggerUrl);
  await cdp.send('Page.enable');
  await cdp.send('Network.enable');
  await cdp.send('Runtime.enable');

  return {
    cdp,
    sessionId: undefined,
    attached: true,
    pageUrl: chosen.url,
    async navigate(url) {
      await cdp.send('Page.navigate', { url });
      await new Promise((r) => setTimeout(r, 800));
    },
    async evaluate(expression) {
      const evalRes = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      if (evalRes.exceptionDetails) throw new Error(`Browser eval error: ${evalRes.exceptionDetails.text}`);
      return evalRes.result?.value;
    },
    async getCookies(urls) {
      const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {});
      return cookies || [];
    },
    async close() {
      cdp.close();
    }
  };
}

export async function launchCdpBrowser(options = {}) {
  const executablePath = options.executablePath || (await discoverBrowserExecutable());
  if (!executablePath) {
    throw new Error('No local Chromium/Chrome/Edge browser found. Set WEBGRAFT_CHROME_PATH.');
  }

  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-chrome-'));
  const needsLinuxCiNoSandbox =
    process.platform === 'linux' && (process.env.CI === 'true' || process.env.WEBGRAFT_NO_SANDBOX === '1' || process.getuid?.() === 0);
  const args = [
    ...(options.headed ? [] : ['--headless=new']),
    ...(needsLinuxCiNoSandbox ? ['--no-sandbox', '--disable-setuid-sandbox'] : []),
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-background-networking',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    'about:blank'
  ];

  const proc = spawn(executablePath, args, { stdio: ['ignore', 'pipe', 'pipe'] });

  const wsUrl = await new Promise((resolve, reject) => {
    let stderrBuf = '';
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Chrome DevTools WS URL. stderr=${stderrBuf.slice(0, 300)}`));
    }, 10000);

    proc.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early (${code}). stderr=${stderrBuf.slice(0, 300)}`));
    });
  });

  const cdp = await connectWebSocket(wsUrl);
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });

  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Network.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);

  return {
    cdp,
    sessionId,
    targetId,
    proc,
    executablePath,
    attached: false,
    async navigate(url) {
      const loaded = new Promise((resolve) => {
        const handler = (_, sid) => {
          if (sid === sessionId) resolve();
        };
        cdp.on('Page.loadEventFired', handler);
      });
      await cdp.send('Page.navigate', { url }, sessionId);
      await Promise.race([loaded, new Promise((r) => setTimeout(r, 8000))]);
    },
    async evaluate(expression) {
      const res = await cdp.send(
        'Runtime.evaluate',
        { expression, awaitPromise: true, returnByValue: true },
        sessionId
      );
      if (res.exceptionDetails) {
        throw new Error(`Browser eval error: ${res.exceptionDetails.text}`);
      }
      return res.result?.value;
    },
    async setCookies(cookies, origin) {
      for (const c of cookies || []) {
        await cdp.send(
          'Network.setCookie',
          {
            name: c.name,
            value: c.value,
            url: origin,
            path: c.path || '/'
          },
          sessionId
        );
      }
    },
    async getCookies(urls) {
      const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {}, sessionId);
      return cookies || [];
    },
    async close() {
      cdp.close();
      try {
        proc.kill('SIGTERM');
      } catch {
        // ignore
      }
      await new Promise((r) => setTimeout(r, 100));
      await fs.rm(userDataDir, { recursive: true, force: true }).catch(() => {});
    }
  };
}

/**
 * Tier 2 execution fallback: executes an authenticated fetch() INSIDE a real browser page context
 * (handles SameSite/HttpOnly/CORS/proxy quirks with ZERO DOM clicks).
 */
export async function executePageFetchViaCdp({ origin, session, method, url, headers = {}, body = undefined }) {
  const browser = await launchCdpBrowser();
  try {
    if (session?.cookies?.length) {
      await browser.setCookies(session.cookies, origin);
    }
    await browser.navigate(origin);
    const safeHeaders = { ...headers };
    delete safeHeaders.cookie; // browser sends its own HttpOnly cookies via credentials: 'include'
    const payload = JSON.stringify({ url, method, headers: safeHeaders, body });
    const result = await browser.evaluate(`(async () => {
      const cfg = ${payload};
      const res = await fetch(cfg.url, {
        method: cfg.method,
        credentials: 'include',
        headers: cfg.headers,
        body: cfg.body
      });
      const text = await res.text();
      return { status: res.status, text };
    })()`);
    let data = result.text;
    try {
      data = JSON.parse(result.text);
    } catch {
      // keep raw text
    }
    return { status: result.status, data };
  } finally {
    await browser.close();
  }
}

function waitForEnter(promptText) {
  return new Promise((resolve) => {
    process.stderr.write(promptText);
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    rl.once('line', () => {
      rl.close();
      resolve();
    });
  });
}

const AUTH_COOKIE_HINT = /(sid|session|sess|token|auth|jwt|sso|login|access)/i;
const EXTRA_AUTH_HEADER_RE = /^(x-token|x-access-token|access-token|x-auth-token|token|satoken|x-tenant-id)$/i;

/**
 * Poll the open Chrome window until a new auth cookie, Bearer header, or CSRF token appears —
 * enabling zero-terminal-friction login directly from inside an AI Agent chat!
 */
async function waitForAutoAuth({ browser, origin, requests, initialCookieSig, timeoutMs = 90000, pollMs = 300 }) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const cookies = await browser.getCookies([origin]).catch(() => []);
    const currentSig = cookies.map((c) => `${c.name}=${c.value}`).sort().join(';');
    const hasNewAuthCookie =
      currentSig !== initialCookieSig &&
      cookies.some((c) => AUTH_COOKIE_HINT.test(c.name) || (c.value && c.value.length >= 12));

    let hasRuntimeAuthHeader = false;
    for (const item of requests.values()) {
      for (const [hk, hv] of Object.entries(item.headers || {})) {
        if ((/^(authorization|x-csrf-token|x-xsrf-token)$/i.test(hk) || EXTRA_AUTH_HEADER_RE.test(hk)) && hv) {
          hasRuntimeAuthHeader = true;
          break;
        }
      }
      if (hasRuntimeAuthHeader) break;
    }

    if (hasNewAuthCookie || hasRuntimeAuthHeader) {
      await new Promise((r) => setTimeout(r, 350)); // brief settle to capture follow-up init requests
      return true;
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  return false;
}

/**
 * Capture live XHR/Fetch network traffic + authenticated session cookies/CSRF via CDP.
 * Supports:
 * - Headless scripted capture (default)
 * - Interactive headed login (--headed: user logs in via SSO/MFA/QR, then presses Enter)
 * - Attach to existing logged-in Chrome (--attachPort 9222)
 */
export async function captureSessionViaCdp(targetUrl, options = {}) {
  const origin = new URL(targetUrl).origin;
  const browser = options.attachPort
    ? await attachCdpBrowser({ port: Number(options.attachPort), targetUrlMatch: origin })
    : await launchCdpBrowser({ headed: Boolean(options.headed), executablePath: options.executablePath });

  const requests = new Map();
  const pendingBodyFetches = [];

  browser.cdp.on('Network.requestWillBeSent', (params, sid) => {
    if (browser.sessionId && sid !== browser.sessionId) return;
    if (params.type !== 'Fetch' && params.type !== 'XHR') return;
    const req = params.request || {};
    requests.set(params.requestId, {
      requestId: params.requestId,
      url: req.url,
      method: (req.method || 'GET').toUpperCase(),
      headers: req.headers || {},
      postData: req.postData || ''
    });
  });

  browser.cdp.on('Network.responseReceived', (params, sid) => {
    if (browser.sessionId && sid !== browser.sessionId) return;
    const rec = requests.get(params.requestId);
    if (!rec) return;
    rec.status = params.response?.status;
    rec.responseHeaders = params.response?.headers || {};
  });

  browser.cdp.on('Network.loadingFinished', (params, sid) => {
    if (browser.sessionId && sid !== browser.sessionId) return;
    const rec = requests.get(params.requestId);
    if (!rec) return;
    const p = browser.cdp
      .send('Network.getResponseBody', { requestId: params.requestId }, browser.sessionId)
      .then((bodyRes) => {
        rec.responseBody = bodyRes.base64Encoded
          ? Buffer.from(bodyRes.body, 'base64').toString('utf8')
          : bodyRes.body;
      })
      .catch(() => {});
    pendingBodyFetches.push(p);
  });

  try {
    if (!options.attachPort) {
      await browser.navigate(targetUrl);
    }

    const initialCookies = await browser.getCookies([origin]).catch(() => []);
    const initialCookieSig = initialCookies.map((c) => `${c.name}=${c.value}`).sort().join(';');

    if (typeof options.interact === 'function') {
      if (options.autoDetectAuth) {
        // Run interaction concurrently with auto-auth detector (lets tests verify auto-detection cleanly!)
        await Promise.all([
          options.interact(browser),
          waitForAutoAuth({
            browser,
            origin,
            requests,
            initialCookieSig,
            timeoutMs: options.waitMs ?? 15000
          })
        ]);
      } else {
        await options.interact(browser);
      }
    } else if (options.autoDetectAuth) {
      await waitForAutoAuth({
        browser,
        origin,
        requests,
        initialCookieSig,
        timeoutMs: options.waitMs ?? 90000
      });
    } else if (options.headed) {
      if (process.stdin.isTTY) {
        await waitForEnter('\n[webgraft] Log in and click a few views in the Chrome window, then press ENTER to capture...\n');
      } else {
        await new Promise((r) => setTimeout(r, options.waitMs ?? 15000));
      }
    } else if (options.attachPort && options.waitMs) {
      await new Promise((r) => setTimeout(r, Number(options.waitMs)));
    }

    await new Promise((r) => setTimeout(r, options.settleMs ?? 300));
    await Promise.allSettled(pendingBodyFetches);

    const cookies = await browser.getCookies([origin]);
    const traffic = [...requests.values()];

    let csrfHeaderName = '';
    let csrfToken = '';
    let bearerToken = '';
    const extraHeaders = {};
    let principal = null;
    const runtimeCandidates = [];

    for (const item of traffic) {
      let parsedUrl;
      try {
        parsedUrl = new URL(item.url);
      } catch {
        continue;
      }
      if (!options.allowCrossOrigin && parsedUrl.origin !== origin) continue;

      for (const [hk, hv] of Object.entries(item.headers || {})) {
        const lower = hk.toLowerCase();
        if ((lower === 'x-csrf-token' || lower === 'x-xsrf-token') && hv) {
          csrfHeaderName = lower;
          csrfToken = String(hv);
        } else if (lower === 'authorization' && hv) {
          const val = String(hv).trim();
          if (/^Bearer\s+/i.test(val)) {
            bearerToken = val.replace(/^Bearer\s+/i, '').trim();
          } else {
            extraHeaders.authorization = val;
          }
        } else if (EXTRA_AUTH_HEADER_RE.test(lower) && hv) {
          extraHeaders[lower] = String(hv);
        }
      }

      let parsedResp = null;
      if (item.responseBody) {
        try {
          parsedResp = JSON.parse(item.responseBody);
          if (parsedResp?.csrfToken && !csrfToken) {
            csrfHeaderName = csrfHeaderName || 'x-csrf-token';
            csrfToken = String(parsedResp.csrfToken);
          }
          const foundPrincipal = extractPrincipalFromPayload(parsedUrl.pathname, parsedResp);
          if (foundPrincipal) {
            principal = mergePrincipals(principal, foundPrincipal);
          }
        } catch {
          // non-json
        }
      }

      const queryParams = {};
      for (const [k, v] of parsedUrl.searchParams.entries()) {
        queryParams[k] = { type: 'string', required: false, example: v };
      }

      let bodyParams = {};
      let operationName = '';
      let graphqlType = '';
      let graphqlQuery = '';
      if (item.postData) {
        try {
          const bodyObj = JSON.parse(item.postData);
          if (bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj)) {
            if (bodyObj.operationName || bodyObj.query) {
              operationName = String(bodyObj.operationName || '');
              graphqlQuery = String(bodyObj.query || '');
              graphqlType = /^\s*mutation\b/i.test(graphqlQuery) ? 'mutation' : 'query';
              if (bodyObj.variables && typeof bodyObj.variables === 'object') {
                for (const [vk, vv] of Object.entries(bodyObj.variables)) {
                  bodyParams[vk] = { type: typeof vv, required: false, example: vv };
                }
              }
            } else {
              for (const [bk, bv] of Object.entries(bodyObj)) {
                bodyParams[bk] = { type: typeof bv, required: false, example: bv };
              }
            }
          }
        } catch {
          // ignore non-JSON body
        }
      }

      const hasCsrfHeader = Object.keys(item.headers || {}).some((h) =>
        /^(x-csrf-token|x-xsrf-token)$/i.test(h)
      );

      runtimeCandidates.push({
        method: item.method,
        url: parsedUrl.pathname,
        operationName,
        graphqlType,
        graphqlQuery,
        queryParams,
        bodyParams,
        requiresCsrf: hasCsrfHeader,
        evidence: ['runtime'],
        sampleResponse:
          parsedResp && typeof parsedResp === 'object'
            ? { status: item.status, keys: Object.keys(parsedResp).slice(0, 8) }
            : undefined
      });
    }

    const session = {
      origin,
      cookies: cookies.map((c) => ({ name: c.name, value: c.value, domain: c.domain, path: c.path })),
      csrfHeaderName: csrfHeaderName || 'x-csrf-token',
      csrfToken,
      bearerToken,
      extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
      principal: principal || undefined,
      updatedAt: new Date().toISOString()
    };

    return {
      session,
      runtimeCandidates,
      trafficCount: traffic.length
    };
  } finally {
    await browser.close();
  }
}
