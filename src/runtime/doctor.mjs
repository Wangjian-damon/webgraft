/**
 * Deterministic, zero-LLM Preflight & Environment Diagnostics (`webgraft doctor`).
 *
 * Verifies:
 *  - Node.js >= 22 & single runtime dependency (`oxc-parser`)
 *  - Local Chrome/Edge binary & Chrome remote debugging reachability
 *    (Chrome 146+ `DevToolsActivePort` auto-connect, explicit `--attach <port>`, or remote `--browser-url`)
 *  - WebGraft home directory, registered apps, POSIX `0600` session file permissions, cookie expiry,
 *    and reverse-taint secret leak audit across saved `capabilities.json` files
 *  - Optional `--site <profile.json>` schema validation and `--url <url>` syntax preflight
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { discoverBrowserExecutable, probeChromeAttach } from '../cdp/browser.mjs';
import { extractSessionSecretValues, scanObjectForSecrets } from '../ir/secret-scan.mjs';
import { listRegisteredApps, resolveWebGraftHome, slugifyAppId } from './registry.mjs';

const MIN_NODE_MAJOR = 22;

/**
 * @param {{
 *   homeDir?: string,
 *   attachPort?: number | 'auto' | null,
 *   browserUrl?: string,
 *   userDataDir?: string,
 *   siteProfilePath?: string,
 *   targetUrl?: string,
 *   appId?: string,
 *   env?: Record<string, string | undefined>,
 *   platform?: string
 * }} [options]
 */
export async function runDoctorChecks({
  homeDir: rawHomeDir = '',
  attachPort = undefined,
  browserUrl = '',
  userDataDir = '',
  siteProfilePath = '',
  targetUrl = '',
  appId = '',
  env = process.env,
  platform = process.platform
} = {}) {
  /** @type {Array<{ name: string, status: 'ok' | 'warn' | 'error', message: string, hint?: string, details?: any }>} */
  const checks = [];
  const homeDir = resolveWebGraftHome(rawHomeDir);

  // 1. Node.js version
  const major = Number(String(process.versions?.node || '0').split('.')[0] || 0);
  if (major >= MIN_NODE_MAJOR) {
    checks.push({
      name: 'node_version',
      status: 'ok',
      message: `Node.js v${process.versions.node} (>= ${MIN_NODE_MAJOR})`
    });
  } else {
    checks.push({
      name: 'node_version',
      status: 'error',
      message: `Node.js v${process.versions?.node || 'unknown'} is below required >= ${MIN_NODE_MAJOR}`,
      hint: 'Install Node.js 22+ to use native fetch and zero-dependency CDP WebSockets.'
    });
  }

  // 2. Runtime dependency (`oxc-parser`)
  try {
    const oxc = await import('oxc-parser');
    if (typeof oxc.parseSync !== 'function') {
      throw new Error('oxc-parser parseSync export missing');
    }
    checks.push({
      name: 'runtime_deps',
      status: 'ok',
      message: 'oxc-parser AST compiler ready'
    });
  } catch (err) {
    checks.push({
      name: 'runtime_deps',
      status: 'error',
      message: `Failed to load oxc-parser: ${err.message}`,
      hint: 'Reinstall dependencies (`npm install`).'
    });
  }

  // 3. WebGraft home & registered apps
  let registeredApps = [];
  try {
    await fs.access(homeDir);
    registeredApps = await listRegisteredApps({ homeDir });
    checks.push({
      name: 'webgraft_home',
      status: 'ok',
      message: `${homeDir} (${registeredApps.length} registered app${registeredApps.length === 1 ? '' : 's'})`,
      details: { homeDir, appCount: registeredApps.length }
    });
  } catch {
    checks.push({
      name: 'webgraft_home',
      status: 'warn',
      message: `${homeDir} not initialized yet (will be created automatically on first connect/import)`,
      details: { homeDir, appCount: 0 }
    });
  }

  // 4. Local browser binary availability
  const chromeExe = await discoverBrowserExecutable();
  if (chromeExe) {
    checks.push({
      name: 'chrome_binary',
      status: 'ok',
      message: chromeExe
    });
  } else {
    checks.push({
      name: 'chrome_binary',
      status: 'warn',
      message: 'No local Chrome/Edge/Chromium executable detected (offline HAR import & static analyze still work)',
      hint: 'Set WEBGRAFT_CHROME_PATH or install Chrome/Edge for --headed capture.'
    });
  }

  // 5. Chrome remote debugging attachability (`DevToolsActivePort` auto-connect, explicit port, or `--browser-url`)
  const explicitAttachRequested = Boolean(attachPort !== undefined && attachPort !== null) || Boolean(String(browserUrl || '').trim());
  const chromeProbe = await probeChromeAttach({
    attachPort: attachPort ?? 'auto',
    browserUrl: String(browserUrl || ''),
    userDataDir,
    env,
    platform
  });
  if (chromeProbe.ok) {
    checks.push({
      name: 'chrome_attach',
      status: 'ok',
      message: chromeProbe.reason,
      details: {
        mode: chromeProbe.mode,
        port: chromeProbe.port ?? undefined,
        browserUrl: chromeProbe.browserUrl || chromeProbe.httpBaseUrl || undefined,
        browserVersion: chromeProbe.browserVersion || undefined
      }
    });
  } else {
    checks.push({
      name: 'chrome_attach',
      status: explicitAttachRequested ? 'error' : 'warn',
      message: chromeProbe.reason,
      hint: chromeProbe.setup,
      details: {
        mode: chromeProbe.mode,
        port: chromeProbe.port ?? undefined,
        browserUrl: chromeProbe.browserUrl || undefined
      }
    });
  }

  // 6. Registered app sessions & reverse-taint secret leak audit
  const targetAppSlug = appId ? slugifyAppId(String(appId)) : '';
  const auditedApps = targetAppSlug
    ? registeredApps.filter((a) => a.meta?.appId === targetAppSlug)
    : registeredApps;

  if (targetAppSlug && auditedApps.length === 0) {
    checks.push({
      name: 'sessions_audit',
      status: 'error',
      message: `Registered app "${targetAppSlug}" not found in ${homeDir}`,
      hint: 'Run `webgraft apps` to list registered app IDs.'
    });
  } else if (auditedApps.length > 0) {
    const nowSec = Date.now() / 1000;
    const permWarnings = [];
    const expiredWarnings = [];
    const leakErrors = [];
    const appSummaries = [];

    for (const app of auditedApps) {
      const id = app.meta?.appId || 'unknown';
      const sessionPath = app.paths?.sessionPath || path.join(homeDir, 'apps', id, 'session.json');
      let hasSessionFile = false;
      if (platform !== 'win32') {
        try {
          const st = await fs.stat(sessionPath);
          hasSessionFile = true;
          if ((st.mode & 0o077) !== 0) {
            permWarnings.push(`${id} (${(st.mode & 0o777).toString(8)})`);
          }
        } catch {
          // no session file
        }
      } else {
        hasSessionFile = Boolean(app.session);
      }

      let activeCookies = 0;
      let expiredCookies = 0;
      if (Array.isArray(app.session?.cookies)) {
        for (const c of app.session.cookies) {
          if (typeof c?.expires === 'number' && c.expires > 0 && c.expires < nowSec) {
            expiredCookies += 1;
          } else {
            activeCookies += 1;
          }
        }
      }
      if (expiredCookies > 0 && activeCookies === 0 && !app.session?.bearerToken) {
        expiredWarnings.push(id);
      }

      const knownSecrets = extractSessionSecretValues(app.session);
      const scan = scanObjectForSecrets(app.ir, { knownSecrets, rootLabel: `apps/${id}/capabilities.json` });
      if (!scan.ok) {
        for (const f of scan.findings.slice(0, 5)) {
          leakErrors.push(`${f.path} (${f.rule}: ${f.preview})`);
        }
      }

      appSummaries.push({
        appId: id,
        hasSession: hasSessionFile || Boolean(app.session),
        activeCookies,
        expiredCookies,
        hasBearerToken: Boolean(app.session?.bearerToken),
        hasPrincipal: Boolean(app.session?.principal),
        secretLeaks: scan.findings.length
      });
    }

    if (leakErrors.length > 0) {
      checks.push({
        name: 'sessions_audit',
        status: 'error',
        message: `Secret leak detected in persisted IR: ${leakErrors.slice(0, 3).join('; ')}`,
        hint: 'Re-harvest or scrub the affected capabilities.json before sharing.',
        details: { apps: appSummaries, leaks: leakErrors }
      });
    } else if (permWarnings.length > 0 || expiredWarnings.length > 0) {
      const parts = [];
      if (permWarnings.length > 0) parts.push(`loose session.json permissions on [${permWarnings.join(', ')}] (expected 0600)`);
      if (expiredWarnings.length > 0) parts.push(`all session cookies expired for [${expiredWarnings.join(', ')}]`);
      checks.push({
        name: 'sessions_audit',
        status: 'warn',
        message: parts.join('; '),
        hint:
          permWarnings.length > 0
            ? 'Run `chmod 600 ~/.webgraft/apps/<appId>/session.json` and refresh expired sessions via `webgraft connect/harvest`.'
            : 'Refresh expired sessions via `webgraft harvest <appId> --attach auto` or `import har`.',
        details: { apps: appSummaries }
      });
    } else {
      checks.push({
        name: 'sessions_audit',
        status: 'ok',
        message: `${auditedApps.length} app(s) audited: 0 secret leaks, session hygiene ok`,
        details: { apps: appSummaries }
      });
    }
  } else {
    checks.push({
      name: 'sessions_audit',
      status: 'ok',
      message: 'No registered apps to audit yet'
    });
  }

  // 7. Optional `--site` profile preflight validation
  if (siteProfilePath && String(siteProfilePath).trim()) {
    const absSite = path.resolve(String(siteProfilePath).trim());
    try {
      const raw = await fs.readFile(absSite, 'utf8');
      const profile = JSON.parse(raw);
      const hosts = Array.isArray(profile?.hosts) ? profile.hosts : [];
      if (hosts.length === 0) {
        checks.push({
          name: 'site_profile',
          status: 'error',
          message: `${absSite}: site profile must contain a non-empty hosts[] array`
        });
      } else {
        const badHosts = [];
        for (const h of hosts) {
          const u = typeof h === 'string' ? h : h?.url;
          try {
            const parsed = new URL(String(u || ''));
            if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') badHosts.push(String(u));
          } catch {
            badHosts.push(String(u || '<empty>'));
          }
        }
        let missingPerms = '';
        if (typeof profile.expectedPermissions === 'string' && profile.expectedPermissions.trim()) {
          const permPath = path.resolve(path.dirname(absSite), profile.expectedPermissions.trim());
          try {
            await fs.access(permPath);
          } catch {
            missingPerms = permPath;
          }
        }
        if (badHosts.length > 0 || missingPerms) {
          const issues = [];
          if (badHosts.length > 0) issues.push(`invalid host URL(s): ${badHosts.join(', ')}`);
          if (missingPerms) issues.push(`missing expectedPermissions file: ${missingPerms}`);
          checks.push({
            name: 'site_profile',
            status: 'error',
            message: `${absSite}: ${issues.join('; ')}`
          });
        } else {
          checks.push({
            name: 'site_profile',
            status: 'ok',
            message: `${absSite}: valid (${hosts.length} host(s)${profile.name ? `, name="${profile.name}"` : ''})`
          });
        }
      }
    } catch (err) {
      checks.push({
        name: 'site_profile',
        status: 'error',
        message: `Could not load site profile ${absSite}: ${err.message}`
      });
    }
  }

  // 8. Optional `--url` syntax preflight
  if (targetUrl && String(targetUrl).trim()) {
    const rawUrl = String(targetUrl).trim();
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`unsupported protocol ${parsed.protocol}`);
      }
      checks.push({
        name: 'target_url',
        status: 'ok',
        message: `Valid target origin ${parsed.origin}`
      });
    } catch (err) {
      checks.push({
        name: 'target_url',
        status: 'error',
        message: `Invalid target URL "${rawUrl}": ${err.message}`
      });
    }
  }

  const summary = {
    ok: checks.filter((c) => c.status === 'ok').length,
    warn: checks.filter((c) => c.status === 'warn').length,
    error: checks.filter((c) => c.status === 'error').length
  };
  const status = summary.error > 0 ? 'error' : summary.warn > 0 ? 'warn' : 'ok';

  return {
    ok: summary.error === 0,
    status,
    schemaVersion: '0.7.0',
    homeDir,
    summary,
    checks
  };
}
