import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { extractPrincipalFromPayload, mergePrincipals } from '../runtime/capability-graph.mjs';
import { buildCookieHeaderForUrl } from '../runtime/session-store.mjs';
import { collapseDynamicPathSegments, computeInformativeResponseShape } from '../runtime/path-collapse.mjs';
import { extractSessionSecretValues, scrubKnownSecretsFromPath } from '../ir/secret-scan.mjs';
import { extractFromCode } from '../extract/ast-extractor.mjs';
import { isVendorFilename } from '../extract/bundle-loader.mjs';
import { connectWebSocket } from './ws-client.mjs';
import {
  AUTO_CONNECT_SETUP,
  normalizeBrowserUrl,
  probeChromeAttach,
  resolveChromeHttpEndpoint,
  rewriteDebuggerWsUrl
} from './discovery.mjs';
import {
  classifyEnvelopeResponseStatus,
  sanitizeExampleValue,
  parseRuntimePostBody,
  summarizeSampleResponse,
  extractLowcodeDataSourceCandidates
} from './lowcode.mjs';
export { connectRawWebSocket, CdpConnection } from './ws-client.mjs';
export {
  AUTO_CONNECT_SETUP,
  getDefaultChromeUserDataDirs,
  normalizeBrowserUrl,
  probeChromeAttach,
  readDevToolsActivePort,
  resolveChromeHttpEndpoint,
  rewriteDebuggerWsUrl
} from './discovery.mjs';
export {
  classifyEnvelopeResponseStatus,
  sanitizeExampleValue,
  parseRuntimePostBody,
  summarizeSampleResponse,
  extractLowcodeDataSourceCandidates
} from './lowcode.mjs';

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

const BROWSER_AUTO_ATTACH_FILTER = [
  { type: 'page', exclude: false },
  { exclude: true }
];
const PAGE_AUTO_ATTACH_FILTER = [
  { type: 'iframe', exclude: false },
  { exclude: true }
];

async function sendAutoAttach(cdp, sessionId = undefined, { scope = sessionId ? 'page' : 'browser', waitForDebuggerOnStart = false } = {}) {
  const filter = scope === 'browser' ? BROWSER_AUTO_ATTACH_FILTER : PAGE_AUTO_ATTACH_FILTER;
  try {
    await cdp.send(
      'Target.setAutoAttach',
      {
        autoAttach: true,
        waitForDebuggerOnStart: Boolean(waitForDebuggerOnStart),
        flatten: true,
        filter
      },
      sessionId,
      { timeoutMs: 3000 }
    );
  } catch {
    // Older Chrome fallback: NEVER fall back to unfiltered waitForDebuggerOnStart: true (freezes workers & about:srcdoc sandboxes)
    await cdp
      .send(
        'Target.setAutoAttach',
        { autoAttach: true, waitForDebuggerOnStart: false, flatten: true },
        sessionId,
        { timeoutMs: 3000 }
      )
      .catch(() => {});
  }
}

function isSandboxBlankUrl(urlStr = '') {
  const u = String(urlStr || '').trim().toLowerCase();
  return u === 'about:srcdoc' || u === 'about:blank' || u.startsWith('about:srcdoc');
}

async function initChildTargetSession(
  cdp,
  childSid,
  waitingForDebugger = false,
  targetType = 'iframe',
  targetUrl = '',
  { waitForDebuggerOnStart = false } = {}
) {
  try {
    if (targetType === 'page' || targetType === 'iframe') {
      await cdp.send('Network.enable', {}, childSid, { timeoutMs: 2000 }).catch(() => {});
      // Never recursively auto-attach inside about:srcdoc / about:blank sandboxes
      if (targetType === 'page' || (targetType === 'iframe' && !isSandboxBlankUrl(targetUrl))) {
        await sendAutoAttach(cdp, childSid, { scope: 'page', waitForDebuggerOnStart });
      }
    }
  } finally {
    if (waitingForDebugger) {
      await cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid, { timeoutMs: 1500 }).catch(() => {});
    }
  }
}

function wireTargetLifecycle(
  cdp,
  attachedSessions,
  attachedTargetIds,
  attachingTargetIds = new Set(),
  { waitForDebuggerOnStart = false } = {}
) {
  cdp.on('Target.attachedToTarget', (params) => {
    const childSid = params?.sessionId;
    if (!childSid) return;
    const targetId = String(params?.targetInfo?.targetId || '');
    const targetType = String(params?.targetInfo?.type || 'iframe');
    const targetUrl = String(params?.targetInfo?.url || '');
    const waiting = Boolean(params?.waitingForDebugger);

    // Our own explicit Target.attachToTarget emits Target.attachedToTarget synchronously before resolving — do not double-init or detach it
    if (targetId && attachingTargetIds.has(targetId) && !attachedTargetIds.has(targetId)) {
      if (waiting) {
        cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid, { timeoutMs: 1500 }).catch(() => {});
      }
      return;
    }

    // Avoid duplicate sessions on the same target (e.g. explicit attachToTarget + browser-level setAutoAttach)
    if (targetId && attachedTargetIds.has(targetId) && attachedTargetIds.get(targetId) !== childSid) {
      (async () => {
        if (waiting) {
          await cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid, { timeoutMs: 1500 }).catch(() => {});
        }
        await cdp.send('Target.detachFromTarget', { sessionId: childSid }, undefined, { timeoutMs: 1500 }).catch(() => {});
      })();
      return;
    }

    if (targetType !== 'page' && targetType !== 'iframe') {
      (async () => {
        if (waiting) {
          await cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid, { timeoutMs: 1500 }).catch(() => {});
        }
        await cdp.send('Target.detachFromTarget', { sessionId: childSid }, undefined, { timeoutMs: 1500 }).catch(() => {});
      })();
      return;
    }

    // Resume immediately when non-pausing mode is active so Chrome can never freeze a child frame
    if (waiting && !waitForDebuggerOnStart) {
      cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid, { timeoutMs: 1500 }).catch(() => {});
    }

    attachedSessions.add(childSid);
    if (targetId) attachedTargetIds.set(targetId, childSid);
    initChildTargetSession(cdp, childSid, waiting && waitForDebuggerOnStart, targetType, targetUrl, {
      waitForDebuggerOnStart
    }).catch(() => {});
  });

  cdp.on('Target.detachedFromTarget', (params) => {
    const sid = params?.sessionId;
    if (!sid) return;
    cdp.rejectPendingForSession(sid, 'target-detached');
    attachedSessions.delete(sid);
    for (const [tid, mappedSid] of attachedTargetIds.entries()) {
      if (mappedSid === sid) attachedTargetIds.delete(tid);
    }
  });
}

/**
 * Attach to an already-running Chrome instance via:
 *  - Explicit port (`port: 9222`, launched with `--remote-debugging-port=<port>`),
 *  - Chrome 146+ auto-connect (`port: 'auto'`, reads `DevToolsActivePort` from `chrome://inspect/#remote-debugging`,
 *    supporting both HTTP `/json/list` and direct browser-WS `Target.getTargets` when HTTP JSON endpoints are disabled),
 *  - Remote/container/WSL endpoint (`browserUrl: 'http://172.17.0.1:9222'` or `WEBGRAFT_BROWSER_URL`).
 *
 * Uses non-pausing Network-only attach (no waitForDebuggerOnStart freeze, no unnecessary Page/Runtime domain flood)
 * so business pages with about:srcdoc sandboxes and micro-frontend iframes never stall.
 * Strictly enforces fail-closed `targetUrlMatch` (throws `CDP_TARGET_TAB_NOT_FOUND` rather than hijacking unrelated tabs).
 * Never closes or kills the user's browser on close().
 * @param {{
 *   port?: number | 'auto',
 *   browserUrl?: string,
 *   userDataDir?: string,
 *   targetUrlMatch?: string,
 *   forcePageLevel?: boolean,
 *   waitForDebuggerOnStart?: boolean,
 *   allowBlankFallback?: boolean
 * }} [options]
 */
export async function attachCdpBrowser({
  port = /** @type {number | 'auto'} */ (9222),
  browserUrl = '',
  userDataDir = '',
  targetUrlMatch = '',
  forcePageLevel = false,
  waitForDebuggerOnStart = false,
  allowBlankFallback = false
} = {}) {
  const isDebuggableHttpTarget = (t) => {
    const u = String(t?.url || '');
    if (/^(devtools|chrome|chrome-extension|edge):\/\//i.test(u)) return false;
    return t.type === 'page' || t.type === 'iframe';
  };

  const selectTargetTab = (pages, endpointLabel) => {
    let chosen = null;
    if (targetUrlMatch) {
      chosen = pages.find((t) => String(t.url || '').includes(targetUrlMatch)) || null;
      if (!chosen && allowBlankFallback) {
        chosen = pages.find((t) => isSandboxBlankUrl(t.url) || /^chrome:\/\/newtab/i.test(String(t.url || ''))) || null;
      }
      if (!chosen) {
        const openTabs = pages.map((p) => {
          try {
            return new URL(String(p.url || '')).origin;
          } catch {
            return String(p.url || 'unknown');
          }
        });
        /** @type {Error & { code?: string }} */
        const err = new Error(
          `CDP_TARGET_TAB_NOT_FOUND: No open Chrome tab matching "${targetUrlMatch}" on ${endpointLabel} (refusing to attach to unrelated tabs: [${openTabs.join(', ') || 'none'}]). Open the target portal tab first or pass --navigate <url>.`
        );
        err.code = 'CDP_TARGET_TAB_NOT_FOUND';
        throw err;
      }
    } else {
      chosen = pages[0] || null;
    }
    if (!chosen) {
      throw new Error(`No debuggable Chrome page tab found on ${endpointLabel}`);
    }
    return chosen;
  };

  const attachViaBrowserWebSocket = async ({
    browserWsUrl,
    targets,
    chosen,
    endpointLabel,
    resolvedPort,
    resolvedBrowserUrl,
    autoConnected = false,
    directBrowserWsOnly = false
  }) => {
    const cdp = await connectWebSocket(browserWsUrl);
    try {
      let resolvedTargets = targets;
      let resolvedChosen = chosen;
      if (!resolvedTargets) {
        const res = await cdp.send('Target.getTargets', {}, undefined, { timeoutMs: 4000 });
        resolvedTargets = (res?.targetInfos || []).map((t) => ({
          id: t.targetId,
          type: t.type,
          url: t.url || ''
        }));
      }
      if (!resolvedChosen) {
        const pages = resolvedTargets.filter((t) => t.type === 'page' && isDebuggableHttpTarget(t));
        resolvedChosen = selectTargetTab(pages, endpointLabel);
      }

      const attachedSessions = new Set();
      const attachedTargetIds = new Map();
      const attachingTargetIds = new Set();
      wireTargetLifecycle(cdp, attachedSessions, attachedTargetIds, attachingTargetIds, { waitForDebuggerOnStart });

      // Attach primary page target once (Network-only; Runtime.evaluate works without Runtime.enable)
      attachingTargetIds.add(resolvedChosen.id);
      let primarySid;
      try {
        const attached = await cdp.send('Target.attachToTarget', { targetId: resolvedChosen.id, flatten: true }, undefined, {
          timeoutMs: 4000
        });
        primarySid = attached.sessionId;
        attachedSessions.add(primarySid);
        attachedTargetIds.set(resolvedChosen.id, primarySid);
      } finally {
        attachingTargetIds.delete(resolvedChosen.id);
      }
      await cdp.send('Network.enable', {}, primarySid, { timeoutMs: 3000 }).catch(() => {});
      await sendAutoAttach(cdp, primarySid, { scope: 'page', waitForDebuggerOnStart });

      // Also attach other open page/iframe targets (skipping about:srcdoc sandboxes)
      const siblingTargets = resolvedTargets.filter(
        (t) => t.id !== resolvedChosen.id && isDebuggableHttpTarget(t) && !isSandboxBlankUrl(t.url)
      );
      await Promise.allSettled(
        siblingTargets.slice(0, 20).map(async (t) => {
          if (attachedTargetIds.has(t.id) || attachingTargetIds.has(t.id)) return;
          attachingTargetIds.add(t.id);
          try {
            const attached = await cdp.send('Target.attachToTarget', { targetId: t.id, flatten: true }, undefined, {
              timeoutMs: 3000
            });
            if (attached?.sessionId) {
              attachedSessions.add(attached.sessionId);
              attachedTargetIds.set(t.id, attached.sessionId);
              await initChildTargetSession(cdp, attached.sessionId, false, t.type || 'iframe', t.url || '', {
                waitForDebuggerOnStart
              });
            }
          } finally {
            attachingTargetIds.delete(t.id);
          }
        })
      );

      // Watch future tabs at browser level (pages only — iframes are already watched per page session)
      await sendAutoAttach(cdp, undefined, { scope: 'browser', waitForDebuggerOnStart });

      return {
        cdp,
        sessionId: primarySid,
        attachedSessions,
        attached: true,
        browserLevel: true,
        autoConnected,
        directBrowserWsOnly,
        resolvedPort,
        resolvedBrowserUrl,
        pageUrl: resolvedChosen.url,
        async navigate(url) {
          await cdp.send('Page.navigate', { url }, primarySid, { timeoutMs: 5000 });
          await new Promise((r) => setTimeout(r, 800));
        },
        async evaluate(expression, { timeoutMs = 4000 } = {}) {
          const evalRes = await cdp.send(
            'Runtime.evaluate',
            { expression, awaitPromise: true, returnByValue: true },
            primarySid,
            { timeoutMs }
          );
          if (evalRes.exceptionDetails) throw new Error(`Browser eval error: ${evalRes.exceptionDetails.text}`);
          return evalRes.result?.value;
        },
        async getCookies(urls, { timeoutMs = 4000 } = {}) {
          const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {}, primarySid, { timeoutMs });
          return cookies || [];
        },
        async close() {
          cdp.close();
        }
      };
    } catch (err) {
      cdp.close();
      throw err;
    }
  };

  let httpBaseUrl = '';
  let endpointLabel = '';
  let resolvedPort = typeof port === 'number' ? port : undefined;
  let resolvedBrowserUrl = '';
  let autoConnected = false;
  let discoveredBrowserWsUrl = '';

  const explicitBrowserUrl = String(browserUrl || '').trim();
  const isAutoMode = String(port || '').toLowerCase() === 'auto';
  const envBrowserUrl = !explicitBrowserUrl && isAutoMode ? String(process.env.WEBGRAFT_BROWSER_URL || '').trim() : '';
  const effectiveBrowserUrl = explicitBrowserUrl || envBrowserUrl;

  if (effectiveBrowserUrl) {
    const normalized = normalizeBrowserUrl(effectiveBrowserUrl);
    httpBaseUrl = await resolveChromeHttpEndpoint(normalized);
    resolvedBrowserUrl = normalized;
    endpointLabel = normalized;
  } else if (isAutoMode) {
    const probe = await probeChromeAttach({ attachPort: 'auto', userDataDir });
    if (!probe.ok) {
      /** @type {Error & { code?: string }} */
      const err = new Error(`CDP_AUTO_CONNECT_UNAVAILABLE: ${probe.message || AUTO_CONNECT_SETUP}`);
      err.code = 'CDP_AUTO_CONNECT_UNAVAILABLE';
      throw err;
    }
    autoConnected = probe.mode === 'auto-connect';
    resolvedPort = probe.port ?? undefined;
    httpBaseUrl = probe.httpBaseUrl || `http://127.0.0.1:${probe.port}`;
    discoveredBrowserWsUrl = probe.wsUrl || '';
    endpointLabel = `port ${probe.port}`;
  } else {
    const numPort = Number(port);
    if (!Number.isInteger(numPort) || numPort <= 0 || numPort >= 65536) {
      throw new Error(`Invalid Chrome debugging port: ${JSON.stringify(port)}`);
    }
    resolvedPort = numPort;
    httpBaseUrl = `http://127.0.0.1:${numPort}`;
    endpointLabel = `port ${numPort}`;
  }

  let listRes = null;
  let verRes = null;
  try {
    [listRes, verRes] = await Promise.all([
      fetch(`${httpBaseUrl}/json/list`, { signal: AbortSignal.timeout(4000) }),
      forcePageLevel
        ? Promise.resolve(null)
        : fetch(`${httpBaseUrl}/json/version`, { signal: AbortSignal.timeout(3000) }).catch(() => null)
    ]);
  } catch (err) {
    // Chrome 146+ auto-connect (`chrome://inspect/#remote-debugging`) may expose ONLY the DevToolsActivePort
    // browser WebSocket without HTTP `/json/list`. Fall through cleanly to direct browser-WS target discovery.
    if (!discoveredBrowserWsUrl) {
      throw new Error(`Could not query Chrome debugging endpoint on ${endpointLabel}: ${err.message}`);
    }
  }

  if (!listRes || !listRes.ok) {
    if (discoveredBrowserWsUrl) {
      return attachViaBrowserWebSocket({
        browserWsUrl: discoveredBrowserWsUrl,
        targets: null,
        chosen: null,
        endpointLabel,
        resolvedPort,
        resolvedBrowserUrl,
        autoConnected,
        directBrowserWsOnly: true
      });
    }
    throw new Error(`Could not query Chrome debugging endpoint on ${endpointLabel} (${listRes?.status ?? 'unreachable'})`);
  }

  const targets = await listRes.json();
  const pages = targets.filter((t) => t.type === 'page' && t.webSocketDebuggerUrl && isDebuggableHttpTarget(t));
  const chosen = selectTargetTab(pages, endpointLabel);

  let browserWsUrl = '';
  if (!forcePageLevel && verRes?.ok) {
    try {
      const ver = await verRes.json();
      browserWsUrl = String(ver?.webSocketDebuggerUrl || '');
    } catch {
      // fall back to page-level WS
    }
  }
  if (!forcePageLevel && !browserWsUrl && discoveredBrowserWsUrl) {
    browserWsUrl = discoveredBrowserWsUrl;
  }
  if (browserWsUrl && resolvedBrowserUrl) {
    browserWsUrl = rewriteDebuggerWsUrl(browserWsUrl, httpBaseUrl);
  }

  if (browserWsUrl) {
    return attachViaBrowserWebSocket({
      browserWsUrl,
      targets,
      chosen,
      endpointLabel,
      resolvedPort,
      resolvedBrowserUrl,
      autoConnected,
      directBrowserWsOnly: false
    });
  }

  // Fallback: clean page-level WS (Network-only + non-pausing child iframe watch)
  const pageWsUrl = resolvedBrowserUrl
    ? rewriteDebuggerWsUrl(chosen.webSocketDebuggerUrl, httpBaseUrl)
    : chosen.webSocketDebuggerUrl;
  const cdp = await connectWebSocket(pageWsUrl);
  const attachedSessions = new Set();
  const attachedTargetIds = new Map([[chosen.id, 'root']]);
  try {
    wireTargetLifecycle(cdp, attachedSessions, attachedTargetIds, new Set(), { waitForDebuggerOnStart: false });
    await cdp.send('Network.enable', {}, undefined, { timeoutMs: 3000 });
    await sendAutoAttach(cdp, undefined, { scope: 'page', waitForDebuggerOnStart: false });
  } catch (err) {
    cdp.close();
    throw err;
  }

  return {
    cdp,
    sessionId: undefined,
    attachedSessions,
    attached: true,
    browserLevel: false,
    autoConnected,
    directBrowserWsOnly: false,
    resolvedPort,
    resolvedBrowserUrl,
    pageUrl: chosen.url,
    async navigate(url) {
      await cdp.send('Page.navigate', { url }, undefined, { timeoutMs: 5000 });
      await new Promise((r) => setTimeout(r, 800));
    },
    async evaluate(expression, { timeoutMs = 4000 } = {}) {
      const evalRes = await cdp.send(
        'Runtime.evaluate',
        { expression, awaitPromise: true, returnByValue: true },
        undefined,
        { timeoutMs }
      );
      if (evalRes.exceptionDetails) throw new Error(`Browser eval error: ${evalRes.exceptionDetails.text}`);
      return evalRes.result?.value;
    },
    async getCookies(urls, { timeoutMs = 4000 } = {}) {
      const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {}, undefined, { timeoutMs });
      return cookies || [];
    },
    async close() {
      cdp.close();
    }
  };
}

async function terminateChromeProc(proc, { graceful = true } = {}) {
  if (!proc) return;
  const isAlive = () => proc.exitCode === null && proc.signalCode === null;
  const killTree = (signal) => {
    if (!isAlive()) return;
    if (process.platform !== 'win32' && proc.pid) {
      try {
        process.kill(-proc.pid, signal);
        return;
      } catch {
        // fallback to direct PID
      }
    }
    try {
      proc.kill(signal);
    } catch {
      // ignore
    }
  };
  const waitForExit = (timeoutMs) => {
    if (!isAlive()) return Promise.resolve();
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        proc.off('exit', finish);
        resolve(undefined);
      };
      const timer = setTimeout(finish, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
      proc.once('exit', finish);
    });
  };

  if (graceful && isAlive()) {
    killTree('SIGTERM');
    await waitForExit(1200);
  }
  if (isAlive()) {
    killTree('SIGKILL');
    await waitForExit(500);
  }
  try {
    proc.stderr?.destroy();
  } catch {
    // ignore
  }
  try {
    proc.unref();
  } catch {
    // ignore
  }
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
    ...(needsLinuxCiNoSandbox ? ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'] : []),
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-background-networking',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    'about:blank'
  ];

  const launchTimeoutMs = options.launchTimeoutMs ?? (process.env.CI === 'true' ? 20000 : 12000);
  let proc = null;
  let cdp = null;

  try {
    proc = spawn(executablePath, args, {
      stdio: ['ignore', 'ignore', 'pipe'],
      detached: process.platform !== 'win32'
    });

    const wsUrl = await new Promise((resolve, reject) => {
      let stderrBuf = '';
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
        proc.stderr?.off('data', onData);
        proc.off('error', onError);
        proc.off('exit', onExit);
        proc.on('error', () => {});
        proc.stderr?.resume();
      };
      const settle = (fn, val) => {
        if (settled) return;
        settled = true;
        cleanup();
        fn(val);
      };
      const onData = (chunk) => {
        stderrBuf += chunk.toString('utf8');
        if (stderrBuf.length > 16384) stderrBuf = stderrBuf.slice(-8192);
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) settle(resolve, m[1]);
      };
      const onError = (err) => settle(reject, err);
      const onExit = (code, signal) =>
        settle(reject, new Error(`Chrome exited early (${code ?? signal}). stderr=${stderrBuf.slice(0, 300)}`));

      const timer = setTimeout(() => {
        settle(
          reject,
          new Error(`Timed out waiting for Chrome DevTools WS URL after ${launchTimeoutMs}ms. stderr=${stderrBuf.slice(0, 300)}`)
        );
      }, launchTimeoutMs);
      if (typeof timer.unref === 'function') timer.unref();

      proc.stderr?.on('data', onData);
      proc.on('error', onError);
      proc.on('exit', onExit);
    });

    cdp = await connectWebSocket(wsUrl);
    const waitForDebuggerOnStart = Boolean(options.waitForDebuggerOnStart);
    const attachedSessions = new Set();
    const attachedTargetIds = new Map();
    const attachingTargetIds = new Set();
    wireTargetLifecycle(cdp, attachedSessions, attachedTargetIds, attachingTargetIds, { waitForDebuggerOnStart });

    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    attachingTargetIds.add(targetId);
    let sessionId;
    try {
      const attached = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
      sessionId = attached.sessionId;
      attachedSessions.add(sessionId);
      attachedTargetIds.set(targetId, sessionId);
    } finally {
      attachingTargetIds.delete(targetId);
    }

    await cdp.send('Page.enable', {}, sessionId, { timeoutMs: 3000 });
    await cdp.send('Network.enable', {}, sessionId, { timeoutMs: 3000 });
    await sendAutoAttach(cdp, sessionId, { scope: 'page', waitForDebuggerOnStart });
    await sendAutoAttach(cdp, undefined, { scope: 'browser', waitForDebuggerOnStart });

    return {
      cdp,
      sessionId,
      attachedSessions,
      targetId,
      proc,
      executablePath,
      attached: false,
      browserLevel: true,
      async navigate(url) {
        let handler;
        let timer;
        const loaded = new Promise((resolve) => {
          handler = (_, sid) => {
            if (sid === sessionId) {
              cdp.off('Page.loadEventFired', handler);
              if (timer) clearTimeout(timer);
              resolve();
            }
          };
          cdp.on('Page.loadEventFired', handler);
        });
        await cdp.send('Page.navigate', { url }, sessionId, { timeoutMs: 5000 });
        await Promise.race([
          loaded,
          new Promise((r) => {
            timer = setTimeout(() => {
              if (handler) cdp.off('Page.loadEventFired', handler);
              r();
            }, 8000);
            if (typeof timer.unref === 'function') timer.unref();
          })
        ]);
      },
      async evaluate(expression, { timeoutMs = 4000 } = {}) {
        const res = await cdp.send(
          'Runtime.evaluate',
          { expression, awaitPromise: true, returnByValue: true },
          sessionId,
          { timeoutMs }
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
            sessionId,
            { timeoutMs: 3000 }
          );
        }
      },
      async getCookies(urls, { timeoutMs = 4000 } = {}) {
        const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {}, sessionId, { timeoutMs });
        return cookies || [];
      },
      async close() {
        cdp.close();
        await terminateChromeProc(proc, { graceful: true });
        await fs.rm(userDataDir, { recursive: true, force: true }).catch(() => {});
      }
    };
  } catch (err) {
    try {
      cdp?.close();
    } catch {
      // ignore
    }
    await terminateChromeProc(proc, { graceful: false });
    await fs.rm(userDataDir, { recursive: true, force: true }).catch(() => {});
    throw err;
  }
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
    /** @type {Record<string, any>} */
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

function waitForEnter(promptText, onRegisterAbort = null) {
  return new Promise((resolve) => {
    let done = false;
    process.stderr.write(promptText);
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    const finish = () => {
      if (done) return;
      done = true;
      try {
        rl.close();
      } catch {
        // ignore
      }
      resolve();
    };
    rl.once('line', finish);
    rl.once('close', finish);
    if (typeof onRegisterAbort === 'function') onRegisterAbort(finish);
  });
}

const AUTH_COOKIE_HINT = /(sid|session|sess|token|auth|jwt|sso|login|access)/i;
const EXTRA_AUTH_HEADER_RE = /^(x-token|x-access-token|access-token|x-auth-token|token|satoken|x-tenant-id|jwt|x-jwt)$/i;
const QUERY_AUTH_TOKEN_RE = /^(token|access_?token|auth_?token|id_?token|jwt|satoken|(?:sso|cas|auth|login)[_-]?ticket)$/i;

/**
 * Poll the open Chrome window until authentication stabilizes on the target portal origin:
 * - Never closes prematurely while the browser is on an external IdP, SSO hop, OAuth callback, or MFA route!
 * - Detects new auth cookies, runtime auth headers, AND localStorage/sessionStorage tokens.
 */
async function waitForAutoAuth({
  browser,
  getBrowser = null,
  origin,
  requests,
  initialCookieSig,
  initialStorageSig = '',
  customTokenKeys = [],
  timeoutMs = 90000,
  pollMs = 300,
  settleMs = 450
}) {
  const activeBrowser = () => (typeof getBrowser === 'function' ? getBrowser() : browser);
  const deadline = Date.now() + timeoutMs;
  let sawAuthTransition = false;

  while (Date.now() < deadline) {
    const cur = activeBrowser();
    if (cur.cdp?.closed) {
      const ci = cur.cdp.closeInfo;
      throw new Error(
        `CDP WebSocket closed during authentication wait (code=${ci?.code ?? 1006}${ci?.reason ? `, reason=${ci.reason}` : ''})`
      );
    }
    const currentUrl = await cur.evaluate('window.location.href').catch(() => '');
    const inAuthTransition = isAuthTransitionUrl(currentUrl, origin);
    if (inAuthTransition) {
      sawAuthTransition = true;
      await new Promise((r) => setTimeout(r, pollMs));
      continue;
    }

    const cookies = await cur.getCookies([origin]).catch(() => []);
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

    const storageEntries = await readBrowserStorageEntries(cur);
    const storageTokens = extractStorageTokens(storageEntries, customTokenKeys);
    const currentStorageSig = Object.entries(storageTokens.extraTokens)
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join(';');
    const hasNewStorageToken = Boolean(currentStorageSig && currentStorageSig !== initialStorageSig);

    if (hasNewAuthCookie || hasRuntimeAuthHeader || hasNewStorageToken || (sawAuthTransition && cookies.length > 0)) {
      await new Promise((r) => setTimeout(r, settleMs));
      // Re-verify the page didn't immediately redirect back to IdP/login during settle
      const settledUrl = await activeBrowser().evaluate('window.location.href').catch(() => '');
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

function getHeaderCaseInsensitive(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && v !== undefined && v !== null) return String(v);
  }
  return '';
}

/**
 * Capture live XHR/Fetch network traffic + authenticated session cookies/CSRF/storage tokens via CDP.
 * Supports:
 * - Headless scripted capture (default)
 * - Interactive headed login (--headed: handles multi-hop SSO/OAuth/MFA without premature close)
 * - Attach to existing logged-in Chrome (--attachPort 9222) with automatic page-level fallback on disconnect
 * - Cross-origin sibling API gateways (admin.corp.com -> api.corp.com + declared apiBaseUrls)
 * - Micro-frontend Fetch-loaded JS bundles (e.g. qiankun `umi.js`) & Lowcode `page-schema` dataSource harvesting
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

  const shouldAttach = Boolean(options.attachPort || options.browserUrl);
  let browser = shouldAttach
    ? await attachCdpBrowser({
        port: options.attachPort === 'auto' ? 'auto' : options.attachPort ? Number(options.attachPort) : 9222,
        browserUrl: options.browserUrl || '',
        userDataDir: options.userDataDir || '',
        targetUrlMatch: origin,
        forcePageLevel: Boolean(options.forcePageLevel),
        waitForDebuggerOnStart: Boolean(options.waitForDebuggerOnStart),
        allowBlankFallback: Boolean(options.navigateUrl)
      })
    : await launchCdpBrowser({
        headed: Boolean(options.headed),
        executablePath: options.executablePath,
        waitForDebuggerOnStart: Boolean(options.waitForDebuggerOnStart)
      });

  const SIGNING_HEADER_RE = /^(x-sign|x-signature|signature|sign|x-nonce|x-timestamp|x-encrypt|x-sm4|x-hmac)$/i;
  const API_LIKE_PATH_RE = /\/(api|gateway|graphql|gql|trpc|rpc|rest|v\d+|[a-z0-9_-]+-proxy)(\/|$)/i;
  const SCRIPT_URL_EXT_RE = /\.(?:m?js|cjs)(?:\?|$)/i;
  const STATIC_NON_SCRIPT_EXT_RE =
    /\.(?:css|scss|less|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|wasm)(?:\?|$)/i;
  const NON_API_MIME_RE = /^(?:text\/html|text\/css|image\/|font\/|audio\/|video\/)/i;
  const TEXT_API_MIME_RE = /(?:json|text\/plain|xml|graphql|javascript|ecmascript)/i;
  const JS_MIME_RE = /(?:javascript|ecmascript)/i;
  const MAX_CDP_BODY_BYTES = options.maxCdpBodyBytes ?? 1024 * 1024;
  const MAX_RUNTIME_SCRIPT_BYTES = options.maxRuntimeScriptBytes ?? 8 * 1024 * 1024;
  const BODY_FETCH_TIMEOUT_MS = options.bodyFetchTimeoutMs ?? 1500;
  const MAX_CONCURRENT_BODY_FETCHES = 3;

  const harvestRuntimeScripts = options.harvestRuntimeScripts !== false;
  const maxRuntimeScripts = options.maxRuntimeScripts ?? 40;
  const onTrafficEvent = typeof options.onTrafficEvent === 'function' ? options.onTrafficEvent : null;

  const requests = new Map();
  const seenApiRequestIds = new Set();
  const runtimeScripts = new Map();
  const seenScriptUrls = new Set();
  const pendingBodyFetches = [];
  const bodyFetchQueue = [];
  let activeBodyFetches = 0;

  const enqueueBodyFetch = (taskFn) => {
    const p = new Promise((resolve) => {
      bodyFetchQueue.push({ taskFn, resolve });
      drainBodyQueue();
    });
    pendingBodyFetches.push(p);
    return p;
  };

  const drainBodyQueue = () => {
    while (activeBodyFetches < MAX_CONCURRENT_BODY_FETCHES && bodyFetchQueue.length > 0) {
      const next = bodyFetchQueue.shift();
      activeBodyFetches += 1;
      Promise.resolve()
        .then(() => next.taskFn())
        .catch(() => {})
        .finally(() => {
          activeBodyFetches -= 1;
          next.resolve();
          drainBodyQueue();
        });
    }
  };

  const scriptStats = {
    discovered: 0,
    parsed: 0,
    withEndpoints: 0,
    zeroEndpoints: 0,
    skippedSize: 0,
    skippedVendor: 0,
    fetchFailed: 0
  };

  let closingIntentionally = false;
  let didFallbackReconnect = false;
  let reconnectPromise = null;
  let fatalDisconnectError = null;
  let abortWaiters = [];
  let heartbeatTimer = null;

  const notifyDisconnectAbort = () => {
    for (const wake of abortWaiters) wake();
    abortWaiters = [];
  };

  const triggerPageLevelFallback = (reasonMsg, staleBrowser) => {
    if (
      !shouldAttach ||
      !staleBrowser?.browserLevel ||
      staleBrowser?.directBrowserWsOnly ||
      didFallbackReconnect ||
      closingIntentionally
    ) {
      return false;
    }
    didFallbackReconnect = true;
    process.stderr.write(`[webgraft] WARNING: ${reasonMsg}; switching to page-level CDP fallback...\n`);
    reconnectPromise = attachCdpBrowser({
      port:
        staleBrowser?.resolvedPort ??
        (options.attachPort === 'auto' ? 'auto' : options.attachPort ? Number(options.attachPort) : 9222),
      browserUrl: staleBrowser?.resolvedBrowserUrl || options.browserUrl || '',
      userDataDir: options.userDataDir || '',
      targetUrlMatch: origin,
      forcePageLevel: true,
      allowBlankFallback: Boolean(options.navigateUrl)
    })
      .then((fallbackBrowser) => {
        if (closingIntentionally) {
          fallbackBrowser.close().catch(() => {});
          return;
        }
        const prevBrowser = browser;
        browser = fallbackBrowser;
        wireBrowserCapture(fallbackBrowser);
        if (prevBrowser && prevBrowser !== fallbackBrowser) {
          prevBrowser.close().catch(() => {});
        }
        process.stderr.write('[webgraft] Reconnected via page-level CDP WebSocket fallback; continuing capture...\n');
      })
      .catch((err) => {
        fatalDisconnectError = new Error(`${reasonMsg}; page-level fallback reconnect failed: ${err.message}`);
        notifyDisconnectAbort();
      })
      .finally(() => {
        reconnectPromise = null;
      });
    return true;
  };

  const sleepOrAbort = (ms) =>
    new Promise((resolve) => {
      if (fatalDisconnectError || ms <= 0) {
        resolve();
        return;
      }
      const wake = () => {
        clearTimeout(t);
        resolve();
      };
      const t = setTimeout(() => {
        const idx = abortWaiters.indexOf(wake);
        if (idx !== -1) abortWaiters.splice(idx, 1);
        resolve();
      }, ms);
      abortWaiters.push(wake);
    });

  const registerRuntimeScript = (key, urlStr, requestId, sid) => {
    if (!harvestRuntimeScripts) return false;
    if (seenScriptUrls.has(urlStr)) return true;
    try {
      const u = new URL(urlStr);
      if (BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) return true;
      if (isVendorFilename(u.pathname)) {
        scriptStats.skippedVendor += 1;
        return true;
      }
      if (runtimeScripts.size >= maxRuntimeScripts) return true;
      seenScriptUrls.add(urlStr);
      scriptStats.discovered += 1;
      runtimeScripts.set(key, {
        requestId,
        sid,
        url: urlStr,
        pathname: u.pathname,
        needsDirectFetch: true,
        skippedSize: false
      });
      return true;
    } catch {
      return false;
    }
  };

  const wireBrowserCapture = (activeBrowser) => {
    const isTrackedSession = (sid) => {
      if (!activeBrowser.sessionId) return true; // attached tab + its auto-attached iframes
      if (!sid || sid === activeBrowser.sessionId) return true;
      return Boolean(activeBrowser.attachedSessions?.has(sid));
    };

    activeBrowser.cdp.onClose((info) => {
      if (closingIntentionally || info?.intentional) return;
      // Ignore close from an old browser instance after fallback replacement
      if (activeBrowser !== browser) return;

      const msg = `CDP WebSocket closed unexpectedly (code=${info?.code ?? 1006}${info?.reason ? `, reason=${info.reason}` : ''}, browserLevel=${Boolean(activeBrowser.browserLevel)})`;
      if (triggerPageLevelFallback(msg, activeBrowser)) return;

      process.stderr.write(`[webgraft] WARNING: ${msg}\n`);
      fatalDisconnectError = new Error(msg);
      notifyDisconnectAbort();
    });

    // Document-level navigation / renderer swap in browser-level --attach: if primarySid detaches, re-attach via page-level instead of silently finishing with dead session
    activeBrowser.cdp.on('Target.detachedFromTarget', (params) => {
      if (closingIntentionally || activeBrowser !== browser) return;
      if (activeBrowser.browserLevel && activeBrowser.sessionId && params?.sessionId === activeBrowser.sessionId) {
        if (!triggerPageLevelFallback('Primary tab target detached during document navigation', activeBrowser)) {
          fatalDisconnectError = new Error('Primary tab target detached during capture');
          notifyDisconnectAbort();
        }
      }
    });

    activeBrowser.cdp.on('Network.requestWillBeSent', (params, sid) => {
      if (!isTrackedSession(sid)) return;
      const req = params.request || {};
      const urlStr = String(req.url || '');
      if (!/^https?:\/\//i.test(urlStr)) return;
      let parsedPath = '';
      try {
        parsedPath = new URL(urlStr).pathname || '';
      } catch {
        return;
      }
      const key = `${sid || 'root'}:${params.requestId}`;
      const effectiveSid = sid || activeBrowser.sessionId;
      const reqMethod = (req.method || 'GET').toUpperCase();
      if (reqMethod === 'OPTIONS') return; // Never pollute API traffic with CORS preflight OPTIONS

      const isExplicitApiType = params.type === 'Fetch' || params.type === 'XHR';
      // Route both <script> tags AND micro-frontend Fetch/XHR JS bundles (test pathname only, never query string!)
      if (params.type === 'Script' || (isExplicitApiType && SCRIPT_URL_EXT_RE.test(parsedPath))) {
        registerRuntimeScript(key, urlStr, params.requestId, effectiveSid);
        return;
      }

      // Never treat Fetch-loaded CSS/fonts/images/maps (e.g. qiankun import-html-entry umi.css) as API traffic
      if (isExplicitApiType && STATIC_NON_SCRIPT_EXT_RE.test(parsedPath)) {
        return;
      }

      const isRecordedDocument =
        Boolean(options.recordWorkflow) &&
        params.type === 'Document' &&
        !STATIC_NON_SCRIPT_EXT_RE.test(parsedPath) &&
        !SCRIPT_URL_EXT_RE.test(parsedPath);

      const isPossibleUntypedApi =
        isRecordedDocument ||
        ((!params.type || params.type === 'Other') &&
          !STATIC_NON_SCRIPT_EXT_RE.test(parsedPath) &&
          !/\.pdf$/i.test(parsedPath) &&
          !SCRIPT_URL_EXT_RE.test(parsedPath) &&
          API_LIKE_PATH_RE.test(parsedPath));
      if (!isExplicitApiType && !isPossibleUntypedApi) return;

      // Deduplicate identical requestId observed across overlapping sessions
      const dedupeReqKey = `${params.requestId}|${reqMethod}|${urlStr}`;
      if (seenApiRequestIds.has(dedupeReqKey)) return;
      seenApiRequestIds.add(dedupeReqKey);

      requests.set(key, {
        requestId: params.requestId,
        sid: effectiveSid,
        url: urlStr,
        method: reqMethod,
        headers: req.headers || {},
        postData: req.postData || '',
        untypedCandidate: !isExplicitApiType,
        isRecordedDocument,
        isRecordedHtmlOnly: false,
        skipBody: false,
        isNonApiResponse: false,
        needsBodyFallback: false,
        contentLength: 0
      });
    });

    activeBrowser.cdp.on('Network.responseReceived', (params, sid) => {
      if (!isTrackedSession(sid)) return;
      const key = `${sid || 'root'}:${params.requestId}`;
      const respHeaders = params.response?.headers || {};
      const respCt = (getHeaderCaseInsensitive(respHeaders, 'content-type') || params.response?.mimeType || '')
        .split(';')[0]
        .trim()
        .toLowerCase();
      const respLen = Number(getHeaderCaseInsensitive(respHeaders, 'content-length') || 0) || 0;

      const rec = requests.get(key);
      if (rec) {
        rec.status = params.response?.status;
        rec.responseHeaders = respHeaders;
        rec.contentLength = respLen;
        rec.mimeType = respCt;

        // Dynamically fetched JS bundle without a .js URL suffix -> promote into runtimeScripts!
        if (JS_MIME_RE.test(respCt)) {
          requests.delete(key);
          if (!rec.status || rec.status < 400) {
            registerRuntimeScript(key, rec.url, rec.requestId, rec.sid);
            const promoted = runtimeScripts.get(key);
            if (promoted) {
              promoted.status = rec.status;
              promoted.mimeType = respCt;
              promoted.contentLength = respLen;
            }
          }
          return;
        }

        // Exclude HTML sub-app shells (e.g. qiankun GET /space-proxy/) and static non-API assets from API traffic,
        // except when recording a composite workflow where legacy JSP/HTML pages carry hidden form tokens.
        const isRecordableHtml = Boolean(options.recordWorkflow) && /^text\/html$/i.test(respCt);
        if (NON_API_MIME_RE.test(respCt) && !isRecordableHtml) {
          rec.skipBody = true;
          rec.isNonApiResponse = true;
          return;
        }
        if (isRecordableHtml) {
          // Keep HTML responses (whether Document or Fetch/XHR shells) strictly out of atomic runtimeCandidates
          rec.isRecordedHtmlOnly = true;
        }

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
        scriptRec.mimeType = respCt;
        scriptRec.contentLength = respLen;
      }
    });

    activeBrowser.cdp.on('Network.loadingFinished', (params, sid) => {
      if (!isTrackedSession(sid)) return;
      const key = `${sid || 'root'}:${params.requestId}`;
      const encodedLen = Number(params.encodedDataLength || 0) || 0;

      const rec = requests.get(key);
      if (rec) {
        if (rec.skipBody || rec.isNonApiResponse || options.captureBodies === false) return;
        const estBytes = Math.max(rec.contentLength || 0, encodedLen);
        if (estBytes > MAX_CDP_BODY_BYTES) return;
        const isRecordableHtml = Boolean(options.recordWorkflow) && Boolean(rec.mimeType && /^text\/html$/i.test(rec.mimeType));
        if (rec.mimeType && !TEXT_API_MIME_RE.test(rec.mimeType) && !isRecordableHtml) return;
        try {
          const u = new URL(rec.url);
          if (!isAllowedApiOrigin(u.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
            return;
          }
        } catch {
          return;
        }
        enqueueBodyFetch(async () => {
          if (closingIntentionally || activeBrowser.cdp.closed) return;
          try {
            const bodyRes = await activeBrowser.cdp.send(
              'Network.getResponseBody',
              { requestId: params.requestId },
              rec.sid,
              { timeoutMs: BODY_FETCH_TIMEOUT_MS }
            );
            rec.responseBody = bodyRes.base64Encoded
              ? Buffer.from(bodyRes.body, 'base64').toString('utf8')
              : bodyRes.body;
          } catch {
            if (rec.method === 'GET' && (!rec.status || (rec.status >= 200 && rec.status < 300))) {
              rec.needsBodyFallback = true;
            }
          }
        });
        return;
      }

      // Never flood the live CDP WebSocket with up to 40 JS bundle Network.getResponseBody calls during navigation:
      // simply mark valid scripts for clean concurrent Node fetch() post-capture!
      const scriptRec = runtimeScripts.get(key);
      if (scriptRec && (!scriptRec.status || scriptRec.status < 400)) {
        const estBytes = Math.max(scriptRec.contentLength || 0, encodedLen);
        if (estBytes > MAX_RUNTIME_SCRIPT_BYTES) {
          scriptRec.skippedSize = true;
          scriptRec.needsDirectFetch = false;
          scriptStats.skippedSize += 1;
          return;
        }
        scriptRec.needsDirectFetch = true;
      }
    });
  };

  wireBrowserCapture(browser);

  // Silent-stall heartbeat detector for --attach / --browser-url browser-level sessions (recovers cleanly to page-level if Chrome stalls)
  const heartbeatMs = options.heartbeatMs ?? 4000;
  if (shouldAttach && browser.browserLevel && heartbeatMs > 0) {
    let probing = false;
    heartbeatTimer = setInterval(() => {
      if (probing || closingIntentionally || didFallbackReconnect || !browser.browserLevel || browser.cdp.closed) return;
      probing = true;
      const active = browser;
      active
        .evaluate('1', { timeoutMs: Math.min(2500, heartbeatMs) })
        .catch((err) => {
          if (!closingIntentionally && active === browser && !active.cdp.closed) {
            triggerPageLevelFallback(`CDP session stalled (${err?.message || 'heartbeat timeout'})`, active);
          }
        })
        .finally(() => {
          probing = false;
        });
    }, heartbeatMs);
    if (typeof heartbeatTimer.unref === 'function') heartbeatTimer.unref();
  }

  try {
    if (!shouldAttach) {
      await browser.navigate(targetUrl);
    } else if (options.navigateUrl) {
      await browser.navigate(String(options.navigateUrl)).catch(() => {});
    }

    const initialCookies = await browser.getCookies([origin], { timeoutMs: 3000 }).catch(() => []);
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
            getBrowser: () => browser,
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
        await waitForEnter(
          '\n[webgraft] Browse business pages in Chrome (all tabs & iframes are monitored), then press ENTER to merge into IR...\n',
          (wake) => abortWaiters.push(wake)
        );
      } else {
        await sleepOrAbort(15000);
      }
    } else if (options.autoDetectAuth) {
      await waitForAutoAuth({
        browser,
        getBrowser: () => browser,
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
        await waitForEnter(
          '\n[webgraft] Log in and click a few views in the Chrome window, then press ENTER to capture...\n',
          (wake) => abortWaiters.push(wake)
        );
      } else {
        await sleepOrAbort(options.waitMs ?? 15000);
      }
    } else if (shouldAttach && options.waitMs) {
      await sleepOrAbort(Number(options.waitMs));
    }

    if (reconnectPromise) {
      await reconnectPromise;
    }
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }

    await sleepOrAbort(options.settleMs ?? 300);
    if (reconnectPromise) {
      await reconnectPromise;
    }
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }
    if (pendingBodyFetches.length > 0) {
      let drainTimer;
      await Promise.race([
        Promise.allSettled(pendingBodyFetches).finally(() => {
          if (drainTimer) clearTimeout(drainTimer);
        }),
        new Promise((r) => {
          drainTimer = setTimeout(r, 2500);
          if (typeof drainTimer.unref === 'function') drainTimer.unref();
        })
      ]);
    }
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }

    const traffic = [...requests.values()].filter((item) => {
      if (item.isNonApiResponse || item.isRecordedHtmlOnly) return false;
      if (!item.untypedCandidate) return true;
      const respCt = getHeaderCaseInsensitive(item.responseHeaders, 'content-type') || item.mimeType || '';
      return /json/i.test(String(respCt));
    });
    const recordedTraffic = options.recordWorkflow
      ? [...requests.values()].filter((item) => {
          if (item.isNonApiResponse) return false;
          if (!item.status || item.status < 200 || item.status >= 300) return false;
          try {
            const u = new URL(item.url);
            if (!isAllowedApiOrigin(u.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
              return false;
            }
          } catch {
            return false;
          }
          if (item.isRecordedHtmlOnly) return true;
          if (!item.untypedCandidate) return true;
          const respCt = getHeaderCaseInsensitive(item.responseHeaders, 'content-type') || item.mimeType || '';
          return /json|text\/html/i.test(String(respCt));
        })
      : [];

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

    const cookies = await browser
      .getCookies([...observedApiOrigins], { timeoutMs: 3500 })
      .catch(() => browser.getCookies([origin], { timeoutMs: 2500 }).catch(() => []));
    const finalStorageEntries = await readBrowserStorageEntries(browser);
    const storageTokens = extractStorageTokens(finalStorageEntries, customTokenKeys);
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }

    let csrfHeaderName = '';
    let csrfToken = '';
    let bearerToken = '';
    const extraHeaders = {};
    const queryTokens = {};
    let principal = null;
    const runtimeCandidates = [];
    const runtimeScriptCandidates = [];
    const runtimeScriptUnresolved = [];
    const runtimeScriptPermissionGates = [];
    const runtimeScriptPrefixHints = [];
    const runtimeScriptBaseUrls = new Set();

    // Bounded idempotent GET body fallback if CDP Network.getResponseBody timed out on critical endpoints (e.g. /api/v1/home, page-schema, recorded form.jsp)
    const fallbackBodyItems = (options.recordWorkflow ? recordedTraffic : traffic)
      .filter((item) => item.needsBodyFallback && !item.responseBody && item.method === 'GET')
      .slice(0, 5);
    for (const item of fallbackBodyItems) {
      try {
        const u = new URL(item.url);
        if (u.origin !== origin && !allowedApiOrigins.includes(u.origin)) continue;
        const fbHeaders = { 'user-agent': 'webgraft/0.8 (+authorized-analyzer)', referer: `${origin}/` };
        const ck = buildCookieHeaderForUrl(cookies, item.url);
        if (ck) fbHeaders.cookie = ck;
        const fbRes = await fetch(item.url, { headers: fbHeaders, signal: AbortSignal.timeout(2000) });
        if (fbRes.ok) {
          const text = await fbRes.text();
          if (Buffer.byteLength(text, 'utf8') <= MAX_CDP_BODY_BYTES) {
            item.responseBody = text;
          }
        }
      } catch {
        // best-effort fallback
      }
    }

    for (const item of traffic) {
      if (item.method === 'OPTIONS') continue;
      let parsedUrl;
      try {
        parsedUrl = new URL(item.url);
      } catch {
        continue;
      }
      if (!isAllowedApiOrigin(parsedUrl.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
        continue;
      }

      const trustedAuthOrigin = isAllowedApiOrigin(parsedUrl.origin, origin, { allowedApiOrigins, allowCrossOrigin: false });
      let rawContentType = '';
      const signingHeaders = [];
      for (const [hk, hv] of Object.entries(item.headers || {})) {
        const lower = hk.toLowerCase();
        if (lower === 'content-type' && hv) rawContentType = String(hv);
        if (SIGNING_HEADER_RE.test(lower) && hv) signingHeaders.push(lower);
        if (!trustedAuthOrigin) continue;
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

      const rawRespContentType = (getHeaderCaseInsensitive(item.responseHeaders, 'content-type') || item.mimeType || '')
        .split(';')[0]
        .trim()
        .toLowerCase();

      let parsedResp = null;
      if (item.responseBody) {
        try {
          parsedResp = JSON.parse(item.responseBody);
          if (trustedAuthOrigin && parsedResp?.csrfToken && !csrfToken) {
            csrfHeaderName = csrfHeaderName || 'x-csrf-token';
            csrfToken = String(parsedResp.csrfToken);
          }
          if (trustedAuthOrigin) {
            const foundPrincipal = extractPrincipalFromPayload(parsedUrl.pathname, parsedResp);
            if (foundPrincipal) {
              principal = mergePrincipals(principal, foundPrincipal);
            }
          }
          // Harvest declarative APIs from lowcode page-schema dataSource.list responses
          const lowcodeExtracted = extractLowcodeDataSourceCandidates(parsedResp, parsedUrl.pathname);
          if (lowcodeExtracted.candidates.length > 0 || lowcodeExtracted.unresolved.length > 0) {
            runtimeScriptCandidates.push(...lowcodeExtracted.candidates);
            runtimeScriptUnresolved.push(...lowcodeExtracted.unresolved);
            if (onTrafficEvent) {
              onTrafficEvent({
                kind: 'lowcode-schema',
                pathname: parsedUrl.pathname,
                extracted: lowcodeExtracted.candidates.length,
                unresolved: lowcodeExtracted.unresolved.length
              });
            }
          }
        } catch {
          // non-json
        }
      }

      const queryParams = {};
      const effQueryStatus = classifyEnvelopeResponseStatus(item.status, parsedResp);
      for (const [k, v] of parsedUrl.searchParams.entries()) {
        queryParams[k] = { type: 'string', required: false, example: sanitizeExampleValue(k, v) };
        if (
          trustedAuthOrigin &&
          effQueryStatus >= 200 &&
          effQueryStatus < 300 &&
          QUERY_AUTH_TOKEN_RE.test(k) &&
          v &&
          v !== '<redacted>' &&
          v !== '<redacted-jwt>' &&
          !/^\{\{.*\}\}$/.test(v)
        ) {
          queryTokens[k] = v;
        }
      }

      const parsedBody = parseRuntimePostBody(item.postData, rawContentType);
      const effectiveContentType =
        parsedBody.contentType ||
        (rawContentType ? rawContentType.split(';')[0].trim().toLowerCase() : '');

      const hasCsrfHeader = Object.keys(item.headers || {}).some((h) =>
        /^(x-csrf-token|x-xsrf-token)$/i.test(h)
      );

      const effectiveStatus = classifyEnvelopeResponseStatus(item.status, parsedResp);
      const readiness =
        effectiveStatus === 403
          ? 'FORBIDDEN'
          : effectiveStatus === 401
            ? 'AUTH_REQUIRED'
            : effectiveStatus >= 500
              ? 'FAILED'
              : undefined;
      const candEvidence = effectiveStatus === 401 || effectiveStatus >= 500 ? ['bundle'] : ['runtime'];

      const sampleResponse = summarizeSampleResponse(item.status, parsedResp);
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
        readiness,
        evidence: candEvidence,
        sampleResponse,
        _responseShape: computeInformativeResponseShape(parsedResp, sampleResponse)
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

      for (const rawUrl of Array.isArray(cachedScriptUrls) ? cachedScriptUrls : []) {
        if (runtimeScripts.size >= maxRuntimeScripts) break;
        const urlStr = String(rawUrl || '');
        if (!/^https?:\/\//i.test(urlStr)) continue;
        let alreadyKnown = false;
        for (const existing of runtimeScripts.values()) {
          if (existing.url === urlStr) {
            alreadyKnown = true;
            break;
          }
        }
        if (alreadyKnown) continue;
        try {
          const u = new URL(urlStr);
          if (BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) continue;
          if (isVendorFilename(u.pathname)) {
            scriptStats.skippedVendor += 1;
            continue;
          }
          seenScriptUrls.add(urlStr);
          scriptStats.discovered += 1;
          runtimeScripts.set(`cached:${urlStr}`, {
            url: urlStr,
            pathname: u.pathname,
            needsDirectFetch: true,
            skippedSize: false
          });
        } catch {
          // ignore
        }
      }
    }

    // Direct Node fetch() for large micro-frontend bundles (2MB..8MB, e.g. qiankun umi.js) and cached/evicted scripts.
    // Never sends portal cookies/tokens to third-party origins; falls back to per-URL page fetch only for <=2MB scripts.
    if (harvestRuntimeScripts && runtimeScripts.size > 0) {
      const scriptsToFetch = [...runtimeScripts.values()].filter(
        (s) => !s.body && !s.skippedSize && s.needsDirectFetch && (!s.status || s.status < 400)
      );

      const fetchSingleScript = async (sRec) => {
        let parsedScript;
        try {
          parsedScript = new URL(sRec.url);
        } catch {
          return;
        }
        const headers = {
          'user-agent': 'webgraft/0.8 (+authorized-analyzer)',
          referer: `${origin}/`
        };
        // Strictly send portal auth ONLY to exact same origin or explicitly declared apiBaseUrls (never across multi-tenant suffixes like .aliyuncs.com)
        if (parsedScript.origin === origin || allowedApiOrigins.includes(parsedScript.origin)) {
          const cookieHeader = buildCookieHeaderForUrl(cookies, sRec.url);
          if (cookieHeader) headers.cookie = cookieHeader;
          if (bearerToken) headers.authorization = `Bearer ${bearerToken}`;
          for (const [hk, hv] of Object.entries(extraHeaders)) {
            if (hv) headers[hk] = hv;
          }
        }
        try {
          const res = await fetch(sRec.url, { headers, signal: AbortSignal.timeout(8000) });
          if (res.ok) {
            const cl = Number(res.headers.get('content-length') || 0) || 0;
            if (cl > MAX_RUNTIME_SCRIPT_BYTES) {
              sRec.skippedSize = true;
              scriptStats.skippedSize += 1;
              return;
            }
            const text = await res.text();
            const byteLen = Buffer.byteLength(text, 'utf8');
            if (byteLen > MAX_RUNTIME_SCRIPT_BYTES) {
              sRec.skippedSize = true;
              scriptStats.skippedSize += 1;
              return;
            }
            if (byteLen > 0) {
              sRec.body = text;
              return;
            }
          }
        } catch {
          // Fall back to in-page fetch for intranet custom TLS / proxy scenarios (capped at MAX_CDP_BODY_BYTES)
        }

        if (!browser.cdp?.closed) {
          try {
            const text = await browser.evaluate(`(async () => {
              try {
                const res = await fetch(${JSON.stringify(sRec.url)}, { credentials: 'include' });
                if (!res.ok) return '';
                const t = await res.text();
                return t && t.length <= ${MAX_CDP_BODY_BYTES} ? t : '';
              } catch { return ''; }
            })()`);
            if (typeof text === 'string' && text.length > 0) {
              sRec.body = text;
              return;
            }
          } catch {
            // ignore
          }
        }
        scriptStats.fetchFailed += 1;
      };

      const fetchConcurrency = 6;
      for (let i = 0; i < scriptsToFetch.length; i += fetchConcurrency) {
        await Promise.all(scriptsToFetch.slice(i, i + fetchConcurrency).map(fetchSingleScript));
      }
    }

    let runtimeScriptCount = 0;
    if (harvestRuntimeScripts && runtimeScripts.size > 0) {
      const processedScriptUrls = new Set();
      for (const sRec of runtimeScripts.values()) {
        if (!sRec.body || processedScriptUrls.has(sRec.url)) continue;
        processedScriptUrls.add(sRec.url);
        const shortName = `runtime-script:${sRec.pathname.replace(/^\/+/, '') || 'chunk.js'}`;
        try {
          const ext = extractFromCode(sRec.body, shortName, { evidenceTag: 'bundle', gateSource: 'runtime' });
          runtimeScriptCount += 1;
          scriptStats.parsed += 1;
          runtimeScriptCandidates.push(...ext.capabilities);
          runtimeScriptUnresolved.push(...(ext.unresolved || []));
          runtimeScriptPermissionGates.push(...(ext.permissionGates || []));
          for (const ph of ext.prefixHints || []) runtimeScriptPrefixHints.push({ ...ph, sourceFile: shortName });
          for (const b of ext.baseUrls || []) runtimeScriptBaseUrls.add(b);
          const foundCount = ext.capabilities.length + (ext.unresolved || []).length;
          if (foundCount > 0) {
            scriptStats.withEndpoints += 1;
          } else {
            scriptStats.zeroEndpoints += 1;
          }
          if (onTrafficEvent && foundCount > 0) {
            onTrafficEvent({
              kind: 'script',
              pathname: sRec.pathname,
              extracted: ext.capabilities.length,
              unresolved: (ext.unresolved || []).length
            });
          }
        } catch {
          scriptStats.fetchFailed += 1;
        }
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
      queryTokens: Object.keys(queryTokens).length > 0 ? queryTokens : undefined,
      principal: principal || undefined,
      updatedAt: new Date().toISOString()
    };

    const knownSecrets = extractSessionSecretValues(session);
    for (const cand of runtimeCandidates) {
      if (typeof cand.url === 'string') {
        cand.url = scrubKnownSecretsFromPath(cand.url, knownSecrets);
      }
    }
    collapseDynamicPathSegments(runtimeCandidates);

    const recordedHar = options.recordWorkflow
      ? {
          log: {
            version: '1.2',
            entries: recordedTraffic.map((item) => {
              const reqCt = getHeaderCaseInsensitive(item.headers, 'content-type') || '';
              const respCt = getHeaderCaseInsensitive(item.responseHeaders, 'content-type') || item.mimeType || '';
              // Never retain raw cookies/authorization/CSRF tokens from sibling tabs in recordedHar; compiler only needs content-type
              const reqHeadersArr = reqCt ? [{ name: 'content-type', value: reqCt }] : [];
              const respHeadersArr = respCt ? [{ name: 'content-type', value: respCt }] : [];
              return {
                request: {
                  method: String(item.method || 'GET').toUpperCase(),
                  url: String(item.url || ''),
                  headers: reqHeadersArr,
                  ...(item.postData ? { postData: { mimeType: reqCt, text: String(item.postData) } } : {})
                },
                response: {
                  status: Number(item.status || 0),
                  headers: respHeadersArr,
                  content: {
                    mimeType: respCt,
                    text: String(item.responseBody || '')
                  }
                }
              };
            })
          }
        }
      : undefined;

    return {
      session,
      runtimeCandidates,
      runtimeScriptCandidates,
      runtimeScriptUnresolved,
      runtimeScriptPermissionGates,
      runtimeScriptPrefixHints,
      runtimeScriptBaseUrls: [...runtimeScriptBaseUrls],
      runtimeScriptCount,
      runtimeScriptStats: scriptStats,
      trafficCount: traffic.length,
      recordedHar,
      browserLevel: Boolean(browser.browserLevel),
      reconnected: didFallbackReconnect || undefined
    };
  } finally {
    closingIntentionally = true;
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    await browser.close();
  }
}
