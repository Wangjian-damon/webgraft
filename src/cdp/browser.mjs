import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { extractPrincipalFromPayload, mergePrincipals } from '../runtime/capability-graph.mjs';
import { extractFromCode } from '../extract/ast-extractor.mjs';
import { isVendorFilename } from '../extract/bundle-loader.mjs';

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

async function initChildTargetSession(cdp, childSid, waitingForDebugger = false, targetType = 'iframe') {
  try {
    if (targetType === 'page' || targetType === 'iframe') {
      await cdp.send('Network.enable', {}, childSid).catch(() => {});
      await cdp
        .send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, childSid)
        .catch(() => {});
    }
  } finally {
    if (waitingForDebugger) {
      await cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid).catch(() => {});
    }
  }
}

/**
 * Attach to an already-running Chrome instance launched with --remote-debugging-port=<port>.
 * Prefers browser-level WebSocket so ALL open portal tabs, newly opened tabs, and nested
 * micro-frontend iframes are captured with zero Network.enable race window.
 * Never closes or kills the user's browser on close().
 */
export async function attachCdpBrowser({ port = 9222, targetUrlMatch = '' } = {}) {
  const [listRes, verRes] = await Promise.all([
    fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(4000) }),
    fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(3000) }).catch(() => null)
  ]);
  if (!listRes.ok) {
    throw new Error(`Could not query Chrome debugging endpoint on port ${port} (${listRes.status})`);
  }
  const targets = await listRes.json();
  const isDebuggableHttpTarget = (t) => {
    const u = String(t?.url || '');
    if (/^(devtools|chrome|chrome-extension|edge):\/\//i.test(u)) return false;
    return t.type === 'page' || t.type === 'iframe';
  };
  const pages = targets.filter((t) => t.type === 'page' && t.webSocketDebuggerUrl && isDebuggableHttpTarget(t));
  const chosen =
    (targetUrlMatch ? pages.find((t) => String(t.url || '').includes(targetUrlMatch)) : null) || pages[0];
  if (!chosen) {
    throw new Error(`No debuggable Chrome page tab found on port ${port}`);
  }

  let browserWsUrl = '';
  if (verRes?.ok) {
    try {
      const ver = await verRes.json();
      browserWsUrl = String(ver?.webSocketDebuggerUrl || '');
    } catch {
      // fall back to page-level WS
    }
  }

  if (browserWsUrl) {
    const cdp = await connectWebSocket(browserWsUrl);
    const attachedSessions = new Set();
    cdp.on('Target.attachedToTarget', (params) => {
      const childSid = params?.sessionId;
      if (!childSid) return;
      attachedSessions.add(childSid);
      initChildTargetSession(
        cdp,
        childSid,
        Boolean(params?.waitingForDebugger),
        String(params?.targetInfo?.type || 'iframe')
      ).catch(() => {});
    });

    // Attach primary page target first
    const { sessionId: primarySid } = await cdp.send('Target.attachToTarget', {
      targetId: chosen.id,
      flatten: true
    });
    attachedSessions.add(primarySid);
    await cdp.send('Page.enable', {}, primarySid).catch(() => {});
    await cdp.send('Network.enable', {}, primarySid).catch(() => {});
    await cdp.send('Runtime.enable', {}, primarySid).catch(() => {});
    await cdp
      .send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, primarySid)
      .catch(() => {});

    // Also attach all other open page/iframe targets (captures sibling portal tabs & existing iframes!)
    const siblingTargets = targets.filter((t) => t.id !== chosen.id && isDebuggableHttpTarget(t));
    await Promise.allSettled(
      siblingTargets.slice(0, 20).map(async (t) => {
        const attached = await cdp.send('Target.attachToTarget', { targetId: t.id, flatten: true });
        if (attached?.sessionId) {
          attachedSessions.add(attached.sessionId);
          await initChildTargetSession(cdp, attached.sessionId, false);
        }
      })
    );

    // Watch future tabs/iframes at browser level with zero-race waitForDebuggerOnStart
    await cdp
      .send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true })
      .catch(() => {});

    return {
      cdp,
      sessionId: primarySid,
      attachedSessions,
      attached: true,
      browserLevel: true,
      pageUrl: chosen.url,
      async navigate(url) {
        await cdp.send('Page.navigate', { url }, primarySid);
        await new Promise((r) => setTimeout(r, 800));
      },
      async evaluate(expression) {
        const evalRes = await cdp.send(
          'Runtime.evaluate',
          { expression, awaitPromise: true, returnByValue: true },
          primarySid
        );
        if (evalRes.exceptionDetails) throw new Error(`Browser eval error: ${evalRes.exceptionDetails.text}`);
        return evalRes.result?.value;
      },
      async getCookies(urls) {
        const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {}, primarySid);
        return cookies || [];
      },
      async close() {
        cdp.close();
      }
    };
  }

  // Fallback: page-level WS (still enables zero-race child iframe auto-attach)
  const cdp = await connectWebSocket(chosen.webSocketDebuggerUrl);
  const attachedSessions = new Set();
  cdp.on('Target.attachedToTarget', (params) => {
    const childSid = params?.sessionId;
    if (!childSid) return;
    attachedSessions.add(childSid);
    initChildTargetSession(
      cdp,
      childSid,
      Boolean(params?.waitingForDebugger),
      String(params?.targetInfo?.type || 'iframe')
    ).catch(() => {});
  });
  await cdp.send('Page.enable');
  await cdp.send('Network.enable');
  await cdp.send('Runtime.enable');
  await cdp
    .send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true })
    .catch(() => {});

  return {
    cdp,
    sessionId: undefined,
    attachedSessions,
    attached: true,
    browserLevel: false,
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
  const attachedSessions = new Set([sessionId]);
  cdp.on('Target.attachedToTarget', (params) => {
    const childSid = params?.sessionId;
    if (!childSid) return;
    attachedSessions.add(childSid);
    initChildTargetSession(
      cdp,
      childSid,
      Boolean(params?.waitingForDebugger),
      String(params?.targetInfo?.type || 'iframe')
    ).catch(() => {});
  });

  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Network.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  await cdp
    .send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sessionId)
    .catch(() => {});
  await cdp
    .send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true })
    .catch(() => {});

  return {
    cdp,
    sessionId,
    attachedSessions,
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

const BLOCKED_TELEMETRY_HOSTS =
  /(^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|sentry\.io|datadoghq\.com|segment\.io|mixpanel\.com|amplitude\.com|hotjar\.com|clarity\.ms|cdn\.jsdelivr\.net|unpkg\.com|fonts\.googleapis\.com|fonts\.gstatic\.com)$/i;

const MULTI_PART_TLD_RE = /\.(?:co|com|org|net|gov|edu)\.[a-z]{2}$/i;

function getRegistrableDomain(hostname = '') {
  const host = String(hostname || '').toLowerCase().trim();
  if (!host || host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) return '';
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return '';
  if (MULTI_PART_TLD_RE.test(host) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

const AUTH_TRANSITION_PATH_RE =
  /(^|\/|#\/)(login|signin|sign-in|sso|oauth|oauth2|authorize|auth\/callback|callback|cas\/login|mfa|2fa|otp|verify-code|captcha)(\/|$|\?|#)/i;

/**
 * Determine whether a browser URL is still on an external IdP, SSO redirect chain,
 * OAuth callback, MFA challenge, or login route — preventing premature auto-auth close.
 */
export function isAuthTransitionUrl(currentUrl, targetOrigin) {
  const raw = String(currentUrl || '').trim();
  if (!raw || raw === 'about:blank') return true;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return true;
  }
  if (targetOrigin && parsed.origin !== targetOrigin) return true;
  const pathAndHash = `${parsed.pathname}${parsed.hash || ''}`;
  return AUTH_TRANSITION_PATH_RE.test(pathAndHash);
}

/**
 * Decide whether a network request origin belongs to the target portal or its sibling API gateways
 * (e.g. admin.corp.example -> api.corp.example or declared apiBaseUrls), excluding telemetry noise.
 */
export function isAllowedApiOrigin(candidateOrigin, pageOrigin, { allowedApiOrigins = [], allowCrossOrigin = false } = {}) {
  if (!candidateOrigin) return false;
  if (candidateOrigin === pageOrigin) return true;

  let candHost = '';
  let pageHost = '';
  try {
    candHost = new URL(candidateOrigin).hostname;
    pageHost = new URL(pageOrigin).hostname;
  } catch {
    return false;
  }

  if (BLOCKED_TELEMETRY_HOSTS.test(candHost)) return false;
  if (allowCrossOrigin) return true;
  if ((allowedApiOrigins || []).includes(candidateOrigin)) return true;

  const candRoot = getRegistrableDomain(candHost);
  const pageRoot = getRegistrableDomain(pageHost);
  if (candRoot && pageRoot && candRoot === pageRoot) return true;

  return false;
}

const COMMON_STORAGE_TOKEN_KEY_RE =
  /(^|[_.-])(token|access[-_]?token|auth[-_]?token|jwt|id[-_]?token|satoken|admin[-_]?token|authorization|bearer)($|[_.-])/i;
const JWT_LIKE_RE = /^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}$/;

function unwrapPossibleTokenValue(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 8) return '';
  if (JWT_LIKE_RE.test(trimmed)) return trimmed;
  if (/^Bearer\s+\S{8,}$/i.test(trimmed)) return trimmed.replace(/^Bearer\s+/i, '').trim();

  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('"') && trimmed.endsWith('"'))) {
    try {
      const parsed = JSON.parse(trimmed);
      if (typeof parsed === 'string') return unwrapPossibleTokenValue(parsed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['accessToken', 'access_token', 'token', 'jwt', 'authToken', 'auth_token', 'id_token', 'value']) {
          if (typeof parsed[k] === 'string' && parsed[k].trim().length >= 8) {
            return parsed[k].trim().replace(/^Bearer\s+/i, '');
          }
        }
        if (parsed.user && typeof parsed.user === 'object') {
          for (const k of ['accessToken', 'access_token', 'token']) {
            if (typeof parsed.user[k] === 'string' && parsed.user[k].trim().length >= 8) {
              return parsed.user[k].trim().replace(/^Bearer\s+/i, '');
            }
          }
        }
      }
    } catch {
      // not valid JSON
    }
  }
  return trimmed;
}

/**
 * Extract auth tokens safely from browser localStorage / sessionStorage entries.
 * Recognizes standard token keys, staticAuthHints.detectedTokenKeys, JWTs, and Pinia/Vuex JSON stores.
 */
export function extractStorageTokens(entries = [], customTokenKeys = []) {
  const customLower = new Set((customTokenKeys || []).map((k) => String(k || '').toLowerCase()).filter(Boolean));
  let bearerToken = '';
  const extraTokens = {};
  const tokenKeys = [];

  for (const item of entries || []) {
    const key = String(item?.key || '').trim();
    const rawVal = typeof item?.value === 'string' ? item.value : '';
    if (!key || !rawVal) continue;

    const lowerKey = key.toLowerCase();
    const matchesKey = customLower.has(lowerKey) || COMMON_STORAGE_TOKEN_KEY_RE.test(key);
    const val = unwrapPossibleTokenValue(rawVal);
    if (!val || val.length < 8) continue;

    if (!matchesKey && !JWT_LIKE_RE.test(val)) continue;
    // Ignore obvious non-token JSON dumps that weren't unwrapped
    if (val.startsWith('{') || val.startsWith('[') || /\s/.test(val)) continue;

    tokenKeys.push(`${item.storage || 'localStorage'}:${key}`);
    extraTokens[key] = val;
    if (!bearerToken && (JWT_LIKE_RE.test(val) || /access[-_]?token|bearer|jwt|authorization|token/i.test(key))) {
      bearerToken = val;
    }
  }

  return {
    bearerToken,
    extraTokens,
    tokenKeys: [...new Set(tokenKeys)]
  };
}

async function readBrowserStorageEntries(browser) {
  try {
    const entries = await browser.evaluate(`(() => {
      const out = [];
      for (const [name, store] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) {
        try {
          if (!store) continue;
          for (let i = 0; i < Math.min(store.length, 80); i++) {
            const k = store.key(i);
            if (!k) continue;
            const v = store.getItem(k);
            if (typeof v === 'string' && v.length <= 8192) {
              out.push({ storage: name, key: k, value: v });
            }
          }
        } catch {}
      }
      return out;
    })()`);
    return Array.isArray(entries) ? entries : [];
  } catch {
    return [];
  }
}

/**
 * Reusable pooled CDP browser page context for Tier-2 page-fetch execution.
 * Avoids cold-launching Chrome per call while auto-reclaiming idle browsers after TTL.
 */
export function createPageFetchPool({ idleTtlMs = 45000 } = {}) {
  const pool = new Map(); // origin -> { browser, timer, cookieSig, busyPromise }

  async function releaseOrigin(origin) {
    const entry = pool.get(origin);
    if (!entry) return;
    pool.delete(origin);
    if (entry.timer) clearTimeout(entry.timer);
    await entry.browser.close().catch(() => {});
  }

  function touchTimer(origin, entry) {
    if (entry.timer) clearTimeout(entry.timer);
    entry.timer = setTimeout(() => {
      releaseOrigin(origin).catch(() => {});
    }, idleTtlMs);
    if (typeof entry.timer.unref === 'function') entry.timer.unref();
  }

  async function acquire(origin, session) {
    const cookieSig = (session?.cookies || []).map((c) => `${c.name}=${c.value}`).sort().join(';');
    let entry = pool.get(origin);
    if (entry && entry.cookieSig === cookieSig) {
      touchTimer(origin, entry);
      return { browser: entry.browser, reused: true };
    }
    if (entry) {
      await releaseOrigin(origin);
    }
    const browser = await launchCdpBrowser();
    if (session?.cookies?.length) {
      await browser.setCookies(session.cookies, origin);
    }
    await browser.navigate(origin);
    entry = { browser, cookieSig, timer: null };
    pool.set(origin, entry);
    touchTimer(origin, entry);
    return { browser, reused: false };
  }

  async function closeAll() {
    const origins = [...pool.keys()];
    for (const o of origins) {
      await releaseOrigin(o);
    }
  }

  return {
    acquire,
    closeAll,
    size: () => pool.size
  };
}

/**
 * Tier 2 execution fallback: executes an authenticated fetch() (or page-exposed client hook)
 * INSIDE a real browser page context (handles SameSite/HttpOnly/CORS/proxy/frontend-signing quirks
 * with ZERO DOM clicks). Supports pooled browser reuse when `pool` is passed.
 */
export async function executePageFetchViaCdp({
  origin,
  session,
  method,
  url,
  headers = {},
  body = undefined,
  pool = null,
  pageClientHook = ''
}) {
  const managed = pool ? await pool.acquire(origin, session) : { browser: await launchCdpBrowser(), reused: false };
  const browser = managed.browser;
  try {
    if (!pool) {
      if (session?.cookies?.length) {
        await browser.setCookies(session.cookies, origin);
      }
      await browser.navigate(origin);
    }
    const safeHeaders = { ...headers };
    delete safeHeaders.cookie; // browser sends its own HttpOnly cookies via credentials: 'include'
    const payload = JSON.stringify({ url, method, headers: safeHeaders, body, pageClientHook: pageClientHook || '' });
    const result = await browser.evaluate(`(async () => {
      const cfg = ${payload};
      const hookName = cfg.pageClientHook || '__WEBGRAFT_REQUEST__';
      const pageHook =
        (typeof window[hookName] === 'function' && window[hookName]) ||
        (window.__axios && typeof window.__axios.request === 'function'
          ? (req) => window.__axios.request({ url: req.url, method: req.method, headers: req.headers, data: req.body ? JSON.parse(req.body) : undefined })
          : null);
      if (pageHook) {
        try {
          const hooked = await pageHook({ url: cfg.url, method: cfg.method, headers: cfg.headers, body: cfg.body });
          if (hooked && typeof hooked === 'object' && 'status' in hooked) {
            return {
              status: Number(hooked.status || 200),
              contentType: String(hooked.contentType || 'application/json'),
              text: typeof hooked.data === 'string' ? hooked.data : JSON.stringify(hooked.data ?? hooked),
              usedPageHook: true
            };
          }
          return {
            status: 200,
            contentType: 'application/json',
            text: typeof hooked === 'string' ? hooked : JSON.stringify(hooked),
            usedPageHook: true
          };
        } catch (err) {
          if (err?.response?.status) {
            return {
              status: Number(err.response.status),
              contentType: 'application/json',
              text: typeof err.response.data === 'string' ? err.response.data : JSON.stringify(err.response.data || {}),
              usedPageHook: true
            };
          }
        }
      }
      const res = await fetch(cfg.url, {
        method: cfg.method,
        credentials: 'include',
        headers: cfg.headers,
        body: cfg.body
      });
      const text = await res.text();
      return {
        status: res.status,
        contentType: res.headers.get('content-type') || '',
        text,
        usedPageHook: false
      };
    })()`);
    let data = result.text;
    try {
      data = JSON.parse(result.text);
    } catch {
      // keep raw text
    }
    return {
      status: result.status,
      contentType: result.contentType || '',
      data,
      poolReused: managed.reused,
      usedPageHook: Boolean(result.usedPageHook)
    };
  } finally {
    if (!pool) {
      await browser.close();
    }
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
 * Poll the open Chrome window until authentication stabilizes on the target portal origin:
 * - Never closes prematurely while the browser is on an external IdP, SSO hop, OAuth callback, or MFA route!
 * - Detects new auth cookies, runtime auth headers, AND localStorage/sessionStorage tokens.
 */
async function waitForAutoAuth({
  browser,
  origin,
  requests,
  initialCookieSig,
  initialStorageSig = '',
  customTokenKeys = [],
  timeoutMs = 90000,
  pollMs = 300,
  settleMs = 450
}) {
  const deadline = Date.now() + timeoutMs;
  let sawAuthTransition = false;

  while (Date.now() < deadline) {
    const currentUrl = await browser.evaluate('window.location.href').catch(() => '');
    const inAuthTransition = isAuthTransitionUrl(currentUrl, origin);
    if (inAuthTransition) {
      sawAuthTransition = true;
      await new Promise((r) => setTimeout(r, pollMs));
      continue;
    }

    const cookies = await browser.getCookies([origin]).catch(() => []);
    const currentSig = cookies.map((c) => `${c.name}=${c.value}`).sort().join(';');
    const hasNewAuthCookie =
      currentSig !== initialCookieSig &&
      cookies.some((c) => AUTH_COOKIE_HINT.test(c.name) || (c.value && c.value.length >= 12));

    let hasRuntimeAuthHeader = false;
    for (const item of requests.values()) {
      if (item.status && (item.status === 401 || item.status === 403)) continue;
      for (const [hk, hv] of Object.entries(item.headers || {})) {
        if ((/^(authorization|x-csrf-token|x-xsrf-token)$/i.test(hk) || EXTRA_AUTH_HEADER_RE.test(hk)) && hv) {
          hasRuntimeAuthHeader = true;
          break;
        }
      }
      if (hasRuntimeAuthHeader) break;
    }

    const storageEntries = await readBrowserStorageEntries(browser);
    const storageTokens = extractStorageTokens(storageEntries, customTokenKeys);
    const currentStorageSig = Object.entries(storageTokens.extraTokens)
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join(';');
    const hasNewStorageToken = Boolean(currentStorageSig && currentStorageSig !== initialStorageSig);

    if (hasNewAuthCookie || hasRuntimeAuthHeader || hasNewStorageToken || (sawAuthTransition && cookies.length > 0)) {
      await new Promise((r) => setTimeout(r, settleMs));
      // Re-verify the page didn't immediately redirect back to IdP/login during settle
      const settledUrl = await browser.evaluate('window.location.href').catch(() => '');
      if (isAuthTransitionUrl(settledUrl, origin)) {
        sawAuthTransition = true;
        continue;
      }
      return true;
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  return false;
}

function parseRuntimePostBody(postData, rawContentType = '') {
  const ct = String(rawContentType || '').toLowerCase();
  const bodyParams = {};
  let operationName = '';
  let graphqlType = '';
  let graphqlQuery = '';
  let detectedContentType = '';

  if (!postData) {
    if (ct.includes('multipart/form-data')) detectedContentType = 'multipart/form-data';
    else if (ct.includes('application/x-www-form-urlencoded')) detectedContentType = 'application/x-www-form-urlencoded';
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  if (ct.includes('multipart/form-data') || /Content-Disposition:\s*form-data/i.test(postData)) {
    detectedContentType = 'multipart/form-data';
    for (const m of postData.matchAll(/Content-Disposition:\s*form-data;\s*name="([^"]+)"(?:;\s*filename="([^"]+)")?/gi)) {
      const fieldName = m[1];
      const isFile = Boolean(m[2]);
      bodyParams[fieldName] = { type: isFile ? 'file' : 'string', required: false };
    }
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  if (ct.includes('application/x-www-form-urlencoded') || (!postData.trim().startsWith('{') && /^[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)*$/.test(postData.trim()))) {
    detectedContentType = 'application/x-www-form-urlencoded';
    try {
      const sp = new URLSearchParams(postData);
      for (const [k, v] of sp.entries()) {
        bodyParams[k] = { type: 'string', required: false, example: v };
      }
    } catch {
      // ignore malformed
    }
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  try {
    const bodyObj = JSON.parse(postData);
    detectedContentType = 'application/json';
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
    // non-JSON
  }

  return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
}

/**
 * Capture live XHR/Fetch network traffic + authenticated session cookies/CSRF/storage tokens via CDP.
 * Supports:
 * - Headless scripted capture (default)
 * - Interactive headed login (--headed: handles multi-hop SSO/OAuth/MFA without premature close)
 * - Attach to existing logged-in Chrome (--attachPort 9222)
 * - Cross-origin sibling API gateways (admin.corp.com -> api.corp.com + declared apiBaseUrls)
 */
export async function captureSessionViaCdp(targetUrl, options = {}) {
  const origin = new URL(targetUrl).origin;
  const allowedApiOrigins = [
    ...new Set(
      (options.apiBaseUrls || [])
        .map((u) => {
          try {
            return /^https?:\/\//i.test(String(u)) ? new URL(String(u)).origin : '';
          } catch {
            return '';
          }
        })
        .filter(Boolean)
    )
  ];
  const customTokenKeys = Array.isArray(options.tokenKeys) ? options.tokenKeys : [];
  const staticAuthHeaders = Array.isArray(options.staticAuthHeaders) ? options.staticAuthHeaders : [];

  const browser = options.attachPort
    ? await attachCdpBrowser({ port: Number(options.attachPort), targetUrlMatch: origin })
    : await launchCdpBrowser({ headed: Boolean(options.headed), executablePath: options.executablePath });

  const SIGNING_HEADER_RE = /^(x-sign|x-signature|signature|sign|x-nonce|x-timestamp|x-encrypt|x-sm4|x-hmac)$/i;
  const API_LIKE_PATH_RE = /\/(api|gateway|graphql|gql|trpc|rpc|rest|v\d+|[a-z0-9_-]+-proxy)(\/|$)/i;
  const STATIC_NON_SCRIPT_EXT_RE = /\.(?:css|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|pdf)(?:\?|$)/i;
  const harvestRuntimeScripts = options.harvestRuntimeScripts !== false;
  const maxRuntimeScripts = options.maxRuntimeScripts ?? 40;
  const onTrafficEvent = typeof options.onTrafficEvent === 'function' ? options.onTrafficEvent : null;

  const requests = new Map();
  const runtimeScripts = new Map();
  const seenScriptUrls = new Set();
  const pendingBodyFetches = [];

  const isTrackedSession = (sid) => {
    if (!browser.sessionId) return true; // attached tab + its auto-attached iframes
    if (!sid || sid === browser.sessionId) return true;
    return Boolean(browser.attachedSessions?.has(sid));
  };

  browser.cdp.on('Network.requestWillBeSent', (params, sid) => {
    if (!isTrackedSession(sid)) return;
    const req = params.request || {};
    const urlStr = String(req.url || '');
    if (!/^https?:\/\//i.test(urlStr)) return;
    const key = `${sid || 'root'}:${params.requestId}`;

    if (params.type === 'Script' && harvestRuntimeScripts && runtimeScripts.size < maxRuntimeScripts) {
      if (seenScriptUrls.has(urlStr)) return;
      try {
        const u = new URL(urlStr);
        if (BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) return;
        if (isVendorFilename(u.pathname)) return;
        seenScriptUrls.add(urlStr);
        runtimeScripts.set(key, {
          requestId: params.requestId,
          sid: sid || browser.sessionId,
          url: urlStr,
          pathname: u.pathname
        });
      } catch {
        // ignore invalid URL
      }
      return;
    }

    const isExplicitApiType = params.type === 'Fetch' || params.type === 'XHR';
    const isPossibleUntypedApi =
      (!params.type || params.type === 'Other') &&
      !STATIC_NON_SCRIPT_EXT_RE.test(urlStr) &&
      API_LIKE_PATH_RE.test(urlStr);
    if (!isExplicitApiType && !isPossibleUntypedApi) return;

    requests.set(key, {
      requestId: params.requestId,
      sid: sid || browser.sessionId,
      url: urlStr,
      method: (req.method || 'GET').toUpperCase(),
      headers: req.headers || {},
      postData: req.postData || '',
      untypedCandidate: !isExplicitApiType
    });
  });

  browser.cdp.on('Network.responseReceived', (params, sid) => {
    if (!isTrackedSession(sid)) return;
    const key = `${sid || 'root'}:${params.requestId}`;
    const rec = requests.get(key);
    if (rec) {
      rec.status = params.response?.status;
      rec.responseHeaders = params.response?.headers || {};
      if (onTrafficEvent) {
        try {
          const u = new URL(rec.url);
          if (isAllowedApiOrigin(u.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
            onTrafficEvent({ kind: 'api', method: rec.method, url: rec.url, pathname: u.pathname, status: rec.status });
          }
        } catch {
          // ignore
        }
      }
      return;
    }
    const scriptRec = runtimeScripts.get(key);
    if (scriptRec) {
      scriptRec.status = params.response?.status;
      scriptRec.mimeType = params.response?.mimeType || '';
    }
  });

  browser.cdp.on('Network.loadingFinished', (params, sid) => {
    if (!isTrackedSession(sid)) return;
    const key = `${sid || 'root'}:${params.requestId}`;
    const rec = requests.get(key);
    if (rec) {
      const p = browser.cdp
        .send('Network.getResponseBody', { requestId: params.requestId }, rec.sid)
        .then((bodyRes) => {
          rec.responseBody = bodyRes.base64Encoded
            ? Buffer.from(bodyRes.body, 'base64').toString('utf8')
            : bodyRes.body;
        })
        .catch(() => {});
      pendingBodyFetches.push(p);
      return;
    }
    const scriptRec = runtimeScripts.get(key);
    if (scriptRec && (!scriptRec.status || scriptRec.status < 400)) {
      const p = browser.cdp
        .send('Network.getResponseBody', { requestId: params.requestId }, scriptRec.sid)
        .then((bodyRes) => {
          const src = bodyRes.base64Encoded
            ? Buffer.from(bodyRes.body, 'base64').toString('utf8')
            : bodyRes.body;
          if (typeof src === 'string' && src.length > 0 && Buffer.byteLength(src, 'utf8') <= 3 * 1024 * 1024) {
            scriptRec.body = src;
          }
        })
        .catch(() => {});
      pendingBodyFetches.push(p);
    }
  });

  try {
    if (!options.attachPort) {
      await browser.navigate(targetUrl);
    }

    const initialCookies = await browser.getCookies([origin]).catch(() => []);
    const initialCookieSig = initialCookies.map((c) => `${c.name}=${c.value}`).sort().join(';');
    const initialStorageEntries = await readBrowserStorageEntries(browser);
    const initialStorageTokens = extractStorageTokens(initialStorageEntries, customTokenKeys);
    const initialStorageSig = Object.entries(initialStorageTokens.extraTokens)
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join(';');

    if (typeof options.interact === 'function') {
      if (options.autoDetectAuth) {
        await Promise.all([
          options.interact(browser),
          waitForAutoAuth({
            browser,
            origin,
            requests,
            initialCookieSig,
            initialStorageSig,
            customTokenKeys,
            timeoutMs: options.waitMs ?? 15000,
            settleMs: options.settleMs ?? 400
          })
        ]);
      } else {
        await options.interact(browser);
      }
    } else if (options.interactiveWait && !options.waitMs) {
      if (process.stdin.isTTY) {
        await waitForEnter('\n[webgraft] Browse business pages in Chrome (all tabs & iframes are monitored), then press ENTER to merge into IR...\n');
      } else {
        await new Promise((r) => setTimeout(r, 15000));
      }
    } else if (options.autoDetectAuth) {
      await waitForAutoAuth({
        browser,
        origin,
        requests,
        initialCookieSig,
        initialStorageSig,
        customTokenKeys,
        timeoutMs: options.waitMs ?? 90000,
        settleMs: options.settleMs ?? 450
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

    // Harvest dynamically loaded non-vendor JS scripts (catches lazy lowcode-assets & micro-frontend sub-app bundles!)
    // Also inspect Resource Timing + document.scripts for scripts loaded from memory cache or before attach().
    if (harvestRuntimeScripts && runtimeScripts.size < maxRuntimeScripts) {
      const cachedScriptUrls = await browser
        .evaluate(`(() => {
          const urls = new Set();
          try {
            for (const e of performance.getEntriesByType('resource') || []) {
              if (e?.name && (e.initiatorType === 'script' || /\\.m?js(\\?|$)/i.test(e.name))) urls.add(e.name);
            }
          } catch {}
          try {
            for (const s of document.scripts || []) {
              if (s?.src) urls.add(s.src);
            }
          } catch {}
          return [...urls].slice(0, 80);
        })()`)
        .catch(() => []);

      const missingUrls = [];
      for (const rawUrl of Array.isArray(cachedScriptUrls) ? cachedScriptUrls : []) {
        if (runtimeScripts.size + missingUrls.length >= maxRuntimeScripts) break;
        const urlStr = String(rawUrl || '');
        if (!/^https?:\/\//i.test(urlStr)) continue;
        // Skip scripts we already captured with a non-empty body
        let alreadyHasBody = false;
        for (const existing of runtimeScripts.values()) {
          if (existing.url === urlStr && existing.body) {
            alreadyHasBody = true;
            break;
          }
        }
        if (alreadyHasBody) continue;
        try {
          const u = new URL(urlStr);
          if (BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) continue;
          if (isVendorFilename(u.pathname)) continue;
          missingUrls.push({ url: urlStr, pathname: u.pathname });
        } catch {
          // ignore
        }
      }

      if (missingUrls.length > 0) {
        const fetchedBodies = await browser
          .evaluate(`(async () => {
            const urls = ${JSON.stringify(missingUrls.map((x) => x.url))};
            const out = [];
            for (const u of urls) {
              try {
                const res = await fetch(u, { credentials: 'include' });
                if (!res.ok) continue;
                const text = await res.text();
                if (text && text.length > 0 && text.length <= 3 * 1024 * 1024) {
                  out.push({ url: u, body: text });
                }
              } catch {}
            }
            return out;
          })()`)
          .catch(() => []);

        for (const item of Array.isArray(fetchedBodies) ? fetchedBodies : []) {
          try {
            const u = new URL(item.url);
            runtimeScripts.set(`cached:${item.url}`, {
              url: item.url,
              pathname: u.pathname,
              body: item.body
            });
          } catch {
            // ignore
          }
        }
      }
    }

    const runtimeScriptCandidates = [];
    const runtimeScriptUnresolved = [];
    const runtimeScriptPrefixHints = [];
    const runtimeScriptBaseUrls = new Set();
    let runtimeScriptCount = 0;

    if (harvestRuntimeScripts && runtimeScripts.size > 0) {
      const processedScriptUrls = new Set();
      for (const sRec of runtimeScripts.values()) {
        if (!sRec.body || processedScriptUrls.has(sRec.url)) continue;
        processedScriptUrls.add(sRec.url);
        const shortName = `runtime-script:${sRec.pathname.replace(/^\/+/, '') || 'chunk.js'}`;
        try {
          const ext = extractFromCode(sRec.body, shortName, { evidenceTag: 'bundle' });
          runtimeScriptCount += 1;
          runtimeScriptCandidates.push(...ext.capabilities);
          runtimeScriptUnresolved.push(...(ext.unresolved || []));
          for (const ph of ext.prefixHints || []) runtimeScriptPrefixHints.push({ ...ph, sourceFile: shortName });
          for (const b of ext.baseUrls || []) runtimeScriptBaseUrls.add(b);
          if (onTrafficEvent && (ext.capabilities.length > 0 || (ext.unresolved || []).length > 0)) {
            onTrafficEvent({
              kind: 'script',
              pathname: sRec.pathname,
              extracted: ext.capabilities.length,
              unresolved: (ext.unresolved || []).length
            });
          }
        } catch {
          // ignore unparseable dynamic script
        }
      }
    }

    const traffic = [...requests.values()].filter((item) => {
      if (!item.untypedCandidate) return true;
      const respCt = Object.entries(item.responseHeaders || {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] || '';
      return /json/i.test(String(respCt));
    });
    const observedApiOrigins = new Set([origin, ...allowedApiOrigins]);
    for (const item of traffic) {
      try {
        const u = new URL(item.url);
        if (isAllowedApiOrigin(u.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
          observedApiOrigins.add(u.origin);
        }
      } catch {
        // ignore
      }
    }

    const cookies = await browser.getCookies([...observedApiOrigins]).catch(() => browser.getCookies([origin]));
    const finalStorageEntries = await readBrowserStorageEntries(browser);
    const storageTokens = extractStorageTokens(finalStorageEntries, customTokenKeys);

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
      if (!isAllowedApiOrigin(parsedUrl.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
        continue;
      }

      let rawContentType = '';
      const signingHeaders = [];
      for (const [hk, hv] of Object.entries(item.headers || {})) {
        const lower = hk.toLowerCase();
        if (lower === 'content-type' && hv) rawContentType = String(hv);
        if (SIGNING_HEADER_RE.test(lower) && hv) signingHeaders.push(lower);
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

      let rawRespContentType = '';
      for (const [rhk, rhv] of Object.entries(item.responseHeaders || {})) {
        if (rhk.toLowerCase() === 'content-type' && rhv) {
          rawRespContentType = String(rhv).split(';')[0].trim().toLowerCase();
          break;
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

      const parsedBody = parseRuntimePostBody(item.postData, rawContentType);
      const effectiveContentType =
        parsedBody.contentType ||
        (rawContentType ? rawContentType.split(';')[0].trim().toLowerCase() : '');

      const hasCsrfHeader = Object.keys(item.headers || {}).some((h) =>
        /^(x-csrf-token|x-xsrf-token)$/i.test(h)
      );

      runtimeCandidates.push({
        method: item.method,
        url: parsedUrl.pathname,
        origin: parsedUrl.origin !== origin ? parsedUrl.origin : undefined,
        contentType: effectiveContentType || undefined,
        responseContentType: rawRespContentType || undefined,
        signingHeaders: signingHeaders.length > 0 ? [...new Set(signingHeaders)] : undefined,
        requiresBrowserContext: signingHeaders.length > 0 ? true : undefined,
        operationName: parsedBody.operationName,
        graphqlType: parsedBody.graphqlType,
        graphqlQuery: parsedBody.graphqlQuery,
        queryParams,
        bodyParams: parsedBody.bodyParams,
        requiresCsrf: hasCsrfHeader,
        evidence: ['runtime'],
        sampleResponse:
          parsedResp && typeof parsedResp === 'object'
            ? { status: item.status, keys: Object.keys(parsedResp).slice(0, 8) }
            : undefined
      });
    }

    // Fallback to browser localStorage/sessionStorage tokens when XHR headers didn't expose them yet
    if (!bearerToken && storageTokens.bearerToken) {
      const customHeaderHint = staticAuthHeaders.find((h) => EXTRA_AUTH_HEADER_RE.test(String(h || '')));
      if (customHeaderHint && !extraHeaders[customHeaderHint.toLowerCase()]) {
        extraHeaders[customHeaderHint.toLowerCase()] = storageTokens.bearerToken;
      } else {
        bearerToken = storageTokens.bearerToken;
      }
    }

    const extraApiOrigins = [...observedApiOrigins].filter((o) => o !== origin);
    const session = {
      origin,
      apiOrigins: extraApiOrigins.length > 0 ? extraApiOrigins : undefined,
      cookies: cookies.map((c) => ({ name: c.name, value: c.value, domain: c.domain, path: c.path })),
      csrfHeaderName: csrfHeaderName || 'x-csrf-token',
      csrfToken,
      bearerToken,
      storageTokenKeys: storageTokens.tokenKeys.length > 0 ? storageTokens.tokenKeys : undefined,
      extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
      principal: principal || undefined,
      updatedAt: new Date().toISOString()
    };

    return {
      session,
      runtimeCandidates,
      runtimeScriptCandidates,
      runtimeScriptUnresolved,
      runtimeScriptPrefixHints,
      runtimeScriptBaseUrls: [...runtimeScriptBaseUrls],
      runtimeScriptCount,
      trafficCount: traffic.length,
      browserLevel: Boolean(browser.browserLevel)
    };
  } finally {
    await browser.close();
  }
}
