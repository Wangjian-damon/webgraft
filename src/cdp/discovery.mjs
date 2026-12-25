/**
 * Chrome / Chromium DevTools Auto-Connect (`DevToolsActivePort`) & Remote `--browser-url` Discovery.
 *
 * Supports:
 *  1. Explicit `--browser-url <http://host:port>` / `WEBGRAFT_BROWSER_URL` (WSL2 / Docker / remote Chrome).
 *  2. Chrome 146+ native auto-connect (`chrome://inspect/#remote-debugging` -> `DevToolsActivePort` file).
 *  3. Explicit local debugging port (`--attach <port>`).
 *
 * Zero external runtime dependencies. Strictly fail-closed on malformed URLs or credentials in URLs.
 */

import dns from 'node:dns/promises';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

export const AUTO_CONNECT_SETUP =
  'Enable remote debugging in Chrome 146+ at chrome://inspect/#remote-debugging ("Enable auto-connect") and keep Chrome open, start Chrome with --remote-debugging-port=9222, or pass --browser-url <http://host:port>.';

/**
 * Return candidate Chrome / Edge / Chromium user data directories for the current OS.
 * @param {{ platform?: string, env?: Record<string, string | undefined>, homeDir?: string }} [opts]
 * @returns {string[]}
 */
export function getDefaultChromeUserDataDirs({
  platform = process.platform,
  env = process.env,
  homeDir = os.homedir()
} = {}) {
  const out = [];
  const push = (p) => {
    if (p && !out.includes(p)) out.push(p);
  };

  if (env?.WEBGRAFT_CHROME_USER_DATA_DIR && String(env.WEBGRAFT_CHROME_USER_DATA_DIR).trim()) {
    push(path.resolve(String(env.WEBGRAFT_CHROME_USER_DATA_DIR).trim()));
  }

  if (platform === 'darwin') {
    push(path.join(homeDir, 'Library', 'Application Support', 'Google', 'Chrome'));
    push(path.join(homeDir, 'Library', 'Application Support', 'Microsoft Edge'));
    push(path.join(homeDir, 'Library', 'Application Support', 'Chromium'));
  } else if (platform === 'win32') {
    const localAppData = env?.LOCALAPPDATA || '';
    if (localAppData) {
      push(path.win32.join(localAppData, 'Google', 'Chrome', 'User Data'));
      push(path.win32.join(localAppData, 'Microsoft', 'Edge', 'User Data'));
      push(path.win32.join(localAppData, 'Chromium', 'User Data'));
    }
  } else {
    const chromeConfig = env?.CHROME_CONFIG_HOME || env?.XDG_CONFIG_HOME || path.join(homeDir, '.config');
    const xdgConfig = env?.XDG_CONFIG_HOME || path.join(homeDir, '.config');
    push(path.join(chromeConfig, 'google-chrome'));
    push(path.join(xdgConfig, 'microsoft-edge'));
    push(path.join(xdgConfig, 'chromium'));
  }

  return out;
}

/**
 * Validate and normalize a remote Chrome DevTools HTTP endpoint URL (e.g. `http://172.17.0.1:9222` or `127.0.0.1:9222`).
 * Rejects embedded credentials, control chars, non-http(s) schemes, or non-root paths.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeBrowserUrl(raw) {
  const text = String(raw || '').trim();
  if (!text) {
    /** @type {Error & { code?: string }} */
    const err = new Error('browserUrl must be a non-empty http:// or https:// DevTools URL');
    err.code = 'INVALID_BROWSER_URL';
    throw err;
  }
  if (/[\x00-\x1f\x7f\s\\]/.test(text)) {
    /** @type {Error & { code?: string }} */
    const err = new Error(`INVALID_BROWSER_URL: browserUrl "${text}" contains control characters, whitespace, or backslashes`);
    err.code = 'INVALID_BROWSER_URL';
    throw err;
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text) ? text : `http://${text}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch (e) {
    /** @type {Error & { code?: string }} */
    const err = new Error(`INVALID_BROWSER_URL: invalid browserUrl "${text}": ${e.message}`);
    err.code = 'INVALID_BROWSER_URL';
    throw err;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    /** @type {Error & { code?: string }} */
    const err = new Error(`INVALID_BROWSER_URL: browserUrl must use http:// or https://, got "${parsed.protocol}"`);
    err.code = 'INVALID_BROWSER_URL';
    throw err;
  }
  if (parsed.username || parsed.password) {
    /** @type {Error & { code?: string }} */
    const err = new Error('INVALID_BROWSER_URL: browserUrl must not carry embedded credentials');
    err.code = 'INVALID_BROWSER_URL';
    throw err;
  }
  if (parsed.pathname && parsed.pathname !== '/') {
    /** @type {Error & { code?: string }} */
    const err = new Error(`INVALID_BROWSER_URL: browserUrl must be an origin without a path, got "${parsed.pathname}"`);
    err.code = 'INVALID_BROWSER_URL';
    throw err;
  }
  if (parsed.search || parsed.hash) {
    /** @type {Error & { code?: string }} */
    const err = new Error('INVALID_BROWSER_URL: browserUrl must not include query string or hash');
    err.code = 'INVALID_BROWSER_URL';
    throw err;
  }
  return parsed.origin;
}

/**
 * Rewrite a Chrome-reported `ws://127.0.0.1:9222/devtools/...` URL to match the caller's remote `browserBaseUrl`
 * (essential when attaching across Docker/WSL/LAN boundaries where Chrome advertises loopback).
 * @param {string} rawWsUrl
 * @param {string} browserBaseUrl
 * @returns {string}
 */
export function rewriteDebuggerWsUrl(rawWsUrl, browserBaseUrl) {
  if (!rawWsUrl || !browserBaseUrl) return String(rawWsUrl || '');
  try {
    const ws = new URL(rawWsUrl);
    const base = new URL(browserBaseUrl);
    ws.protocol = base.protocol === 'https:' ? 'wss:' : 'ws:';
    ws.hostname = base.hostname;
    ws.port = base.port || (base.protocol === 'https:' ? '443' : '80');
    return ws.toString();
  } catch {
    return String(rawWsUrl || '');
  }
}

/**
 * Chrome's DevTools HTTP server rejects requests whose `Host` header is a non-IP hostname other than `localhost`.
 * When `browserBaseUrl` uses a custom hostname (e.g. `host.docker.internal`), resolve it to an IP literal first.
 * @param {string} browserBaseUrl
 * @returns {Promise<string>}
 */
export async function resolveChromeHttpEndpoint(browserBaseUrl) {
  const normalized = normalizeBrowserUrl(browserBaseUrl);
  const parsed = new URL(normalized);
  // Never rewrite HTTPS hostnames to raw IPs (would break TLS SNI and certificate hostname verification).
  if (parsed.protocol === 'https:') {
    return normalized;
  }
  const host = parsed.hostname;
  const unbracketedHost = host.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || net.isIP(unbracketedHost) !== 0) {
    return normalized;
  }
  try {
    const lookedUp = await dns.lookup(host, { family: 4 });
    if (lookedUp?.address) {
      const ipUrl = new URL(normalized);
      ipUrl.hostname = lookedUp.address;
      return ipUrl.origin;
    }
  } catch {
    // Fall back to original hostname if DNS lookup fails
  }
  return normalized;
}

/**
 * Check whether a TCP endpoint accepts connections within `timeoutMs`.
 * @param {string} host
 * @param {number} port
 * @param {number} [timeoutMs]
 * @returns {Promise<boolean>}
 */
export function isTcpPortOpen(host, port, timeoutMs = 1000) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve(ok);
    };
    const socket = net.createConnection({ host, port });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
  });
}

/**
 * Locate and validate a running Chrome's `DevToolsActivePort` file (Chrome 146+ auto-connect or active debug session).
 * @param {{ userDataDir?: string, platform?: string, env?: Record<string, string | undefined>, homeDir?: string, timeoutMs?: number }} [opts]
 */
export async function readDevToolsActivePort({
  userDataDir = '',
  platform = process.platform,
  env = process.env,
  homeDir = os.homedir(),
  timeoutMs = 1000
} = {}) {
  const dirs = userDataDir
    ? [path.resolve(String(userDataDir))]
    : getDefaultChromeUserDataDirs({ platform, env, homeDir });

  let lastReason = 'Chrome remote debugging is not enabled (DevToolsActivePort not found)';
  const checkedDirs = [];

  for (const dir of dirs) {
    checkedDirs.push(dir);
    const portFile = path.join(dir, 'DevToolsActivePort');
    let raw;
    try {
      raw = await fs.readFile(portFile, 'utf8');
    } catch (err) {
      if (err && err.code !== 'ENOENT') {
        lastReason = `Could not read ${portFile}: ${err.message}`;
      }
      continue;
    }

    const lines = raw.split(/\r?\n/).map((l) => l.trim());
    const portStr = lines[0] || '';
    const wsPath = lines[1] || '';
    if (!/^\d+$/.test(portStr)) {
      lastReason = `Invalid port in ${portFile}: ${JSON.stringify(portStr)}`;
      continue;
    }
    const port = Number(portStr);
    if (!Number.isInteger(port) || port <= 0 || port >= 65536) {
      lastReason = `Out-of-range port in ${portFile}: ${port}`;
      continue;
    }

    const reachable = await isTcpPortOpen('127.0.0.1', port, timeoutMs);
    if (!reachable) {
      lastReason = `Chrome is not listening on DevToolsActivePort ${port} (stale ${portFile})`;
      continue;
    }

    const cleanWsPath = wsPath && wsPath.startsWith('/') ? wsPath : '';
    return {
      ok: true,
      port,
      wsPath: cleanWsPath,
      wsUrl: cleanWsPath ? `ws://127.0.0.1:${port}${cleanWsPath}` : '',
      httpBaseUrl: `http://127.0.0.1:${port}`,
      userDataDir: dir,
      portFile,
      reason: `Chrome auto-connect reachable on port ${port} (${portFile})`
    };
  }

  return {
    ok: false,
    port: null,
    wsPath: '',
    wsUrl: '',
    httpBaseUrl: '',
    userDataDir: '',
    portFile: '',
    checkedDirs,
    reason: lastReason,
    setup: AUTO_CONNECT_SETUP,
    message: `${lastReason}; ${AUTO_CONNECT_SETUP}`
  };
}

/**
 * Probe Chrome remote debugging reachability across explicit `--browser-url`, explicit `--attach <port>`,
 * or Chrome 146+ `DevToolsActivePort` auto-connect (+ port 9222 fallback in `auto` mode).
 * @param {{
 *   attachPort?: number | 'auto' | null,
 *   browserUrl?: string,
 *   userDataDir?: string,
 *   env?: Record<string, string | undefined>,
 *   platform?: string,
 *   homeDir?: string,
 *   timeoutMs?: number
 * }} [opts]
 */
export async function probeChromeAttach({
  attachPort = undefined,
  browserUrl = '',
  userDataDir = '',
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
  timeoutMs = 1200
} = {}) {
  const effectiveBrowserUrl =
    String(browserUrl || '').trim() ||
    (typeof attachPort !== 'number' ? String(env?.WEBGRAFT_BROWSER_URL || '').trim() : '');

  // 1. Explicit remote --browser-url (or WEBGRAFT_BROWSER_URL)
  if (effectiveBrowserUrl) {
    let normalized;
    try {
      normalized = normalizeBrowserUrl(effectiveBrowserUrl);
    } catch (err) {
      return {
        ok: false,
        mode: 'browser-url',
        browserUrl: effectiveBrowserUrl,
        reason: err.message,
        setup: AUTO_CONNECT_SETUP,
        message: err.message
      };
    }
    const resolvedHttp = await resolveChromeHttpEndpoint(normalized);
    try {
      const res = await fetch(`${resolvedHttp}/json/version`, { signal: AbortSignal.timeout(timeoutMs) });
      if (res.ok) {
        const ver = await res.json().catch(() => ({}));
        return {
          ok: true,
          mode: 'browser-url',
          browserUrl: normalized,
          httpBaseUrl: resolvedHttp,
          wsUrl: ver?.webSocketDebuggerUrl ? rewriteDebuggerWsUrl(ver.webSocketDebuggerUrl, resolvedHttp) : '',
          browserVersion: ver?.Browser || undefined,
          reason: `Remote Chrome DevTools reachable at ${normalized}`
        };
      }
      return {
        ok: false,
        mode: 'browser-url',
        browserUrl: normalized,
        httpBaseUrl: resolvedHttp,
        reason: `Remote Chrome DevTools at ${normalized} responded HTTP ${res.status}`,
        setup: AUTO_CONNECT_SETUP,
        message: `Remote Chrome DevTools at ${normalized} responded HTTP ${res.status}; ${AUTO_CONNECT_SETUP}`
      };
    } catch (err) {
      return {
        ok: false,
        mode: 'browser-url',
        browserUrl: normalized,
        httpBaseUrl: resolvedHttp,
        reason: `Remote Chrome DevTools unreachable at ${normalized}: ${err.message}`,
        setup: AUTO_CONNECT_SETUP,
        message: `Remote Chrome DevTools unreachable at ${normalized}: ${err.message}; ${AUTO_CONNECT_SETUP}`
      };
    }
  }

  // 2. Explicit numeric port (strictly probes ONLY that port, never falls back to another browser!)
  if (typeof attachPort === 'number') {
    if (!Number.isInteger(attachPort) || attachPort <= 0 || attachPort >= 65536) {
      const reason = `Invalid Chrome debugging port: ${attachPort} (expected integer 1-65535)`;
      return {
        ok: false,
        mode: 'port',
        port: attachPort,
        httpBaseUrl: '',
        reason,
        setup: AUTO_CONNECT_SETUP,
        message: `${reason}; ${AUTO_CONNECT_SETUP}`
      };
    }
    const httpBaseUrl = `http://127.0.0.1:${attachPort}`;
    const open = await isTcpPortOpen('127.0.0.1', attachPort, timeoutMs);
    if (!open) {
      const reason = `Chrome remote debugging is not listening on 127.0.0.1:${attachPort}`;
      return {
        ok: false,
        mode: 'port',
        port: attachPort,
        httpBaseUrl,
        reason,
        setup: AUTO_CONNECT_SETUP,
        message: `${reason}; ${AUTO_CONNECT_SETUP}`
      };
    }
    let browserVersion;
    try {
      const res = await fetch(`${httpBaseUrl}/json/version`, { signal: AbortSignal.timeout(timeoutMs) });
      if (res.ok) {
        const ver = await res.json().catch(() => ({}));
        browserVersion = ver?.Browser || undefined;
      }
    } catch {
      // TCP open is still informative
    }
    return {
      ok: true,
      mode: 'port',
      port: attachPort,
      httpBaseUrl,
      browserVersion,
      reason: `Chrome remote debugging reachable on 127.0.0.1:${attachPort}`
    };
  }

  // 3. Auto-connect mode (`--attach auto` or default doctor probe):
  //    Try Chrome 146+ DevToolsActivePort first, then fallback to default port 9222.
  const activePort = await readDevToolsActivePort({ userDataDir, platform, env, homeDir, timeoutMs });
  if (activePort.ok) {
    return {
      ...activePort,
      mode: 'auto-connect'
    };
  }

  const fallback9222 = await isTcpPortOpen('127.0.0.1', 9222, timeoutMs);
  if (fallback9222) {
    let browserVersion;
    try {
      const res = await fetch('http://127.0.0.1:9222/json/version', { signal: AbortSignal.timeout(timeoutMs) });
      if (res.ok) {
        const ver = await res.json().catch(() => ({}));
        browserVersion = ver?.Browser || undefined;
      }
    } catch {
      // ignore
    }
    return {
      ok: true,
      mode: 'port',
      port: 9222,
      httpBaseUrl: 'http://127.0.0.1:9222',
      browserVersion,
      reason: 'Chrome remote debugging reachable on default port 127.0.0.1:9222'
    };
  }

  return {
    ok: false,
    mode: 'auto-connect',
    port: null,
    httpBaseUrl: '',
    wsUrl: '',
    checkedDirs: activePort.checkedDirs,
    reason: activePort.reason,
    setup: AUTO_CONNECT_SETUP,
    message: activePort.message
  };
}
