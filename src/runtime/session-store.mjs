import fs from 'node:fs/promises';
import path from 'node:path';
import { mergePrincipals } from './capability-graph.mjs';

export async function saveSession(sessionPath, session) {
  await fs.mkdir(path.dirname(sessionPath), { recursive: true });
  await fs.writeFile(sessionPath, JSON.stringify(session, null, 2), { mode: 0o600 });
}

export async function loadSession(sessionPath) {
  try {
    const raw = await fs.readFile(sessionPath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function mergeSessions(prevSession, nextSession) {
  if (!prevSession) return nextSession || null;
  if (!nextSession) return prevSession;

  // Different username (account switch): do NOT inherit previous user's cookies, bearerToken, csrfToken, or extraHeaders!
  const prevUser = String(prevSession.principal?.username || '').trim().toLowerCase();
  const nextUser = String(nextSession.principal?.username || '').trim().toLowerCase();
  if (prevUser && nextUser && prevUser !== nextUser) {
    return {
      ...nextSession,
      cookies: Array.isArray(nextSession.cookies) ? nextSession.cookies : [],
      csrfToken: nextSession.csrfToken || '',
      csrfHeaderName: nextSession.csrfHeaderName || 'x-csrf-token',
      bearerToken: nextSession.bearerToken || '',
      extraHeaders:
        nextSession.extraHeaders && Object.keys(nextSession.extraHeaders).length > 0
          ? { ...nextSession.extraHeaders }
          : undefined,
      queryTokens:
        nextSession.queryTokens && Object.keys(nextSession.queryTokens).length > 0
          ? { ...nextSession.queryTokens }
          : undefined,
      principal: nextSession.principal,
      updatedAt: nextSession.updatedAt || new Date().toISOString()
    };
  }

  // Same user (or missing username on either side): merge principals so incremental harvests
  // enrich rather than wipe rich fields (menus, systems, merchantCode, permissionLevel, isSuper).
  let effectivePrincipal;
  if (!nextSession.principal) {
    effectivePrincipal = prevSession.principal || undefined;
  } else if (!prevSession.principal) {
    effectivePrincipal = nextSession.principal;
  } else {
    effectivePrincipal = mergePrincipals(prevSession.principal, nextSession.principal);
  }

  const mergedExtraHeaders = {
    ...(prevSession.extraHeaders || {}),
    ...(nextSession.extraHeaders || {})
  };
  const TOKEN_EXTRA_HEADER_RE = /^(?:authorization|token|x-token|access-token|x-access-token|x-auth-token|satoken|jwt|x-jwt)$/i;
  const bearerRefreshed = Boolean(nextSession.bearerToken && nextSession.bearerToken !== prevSession.bearerToken);
  const extraTokenHeaderRefreshed = Object.entries(nextSession.extraHeaders || {}).some(
    ([k, v]) =>
      Boolean(v) &&
      TOKEN_EXTRA_HEADER_RE.test(k) &&
      String(v) !== String((prevSession.extraHeaders || {})[k] ?? '')
  );
  const hasNextQueryTokens = Boolean(nextSession.queryTokens && Object.keys(nextSession.queryTokens).length > 0);
  const mergedQueryTokens =
    !hasNextQueryTokens && (bearerRefreshed || extraTokenHeaderRefreshed)
      ? {}
      : {
          ...(prevSession.queryTokens || {}),
          ...(nextSession.queryTokens || {})
        };
  const mergedHiddenFormTokens = [
    ...new Set([...(prevSession.hiddenFormTokens || []), ...(nextSession.hiddenFormTokens || [])])
  ];
  const mergedApiOrigins = [...new Set([...(prevSession.apiOrigins || []), ...(nextSession.apiOrigins || [])])];
  const mergedStorageKeys = [...new Set([...(prevSession.storageTokenKeys || []), ...(nextSession.storageTokenKeys || [])])];
  return {
    ...prevSession,
    ...nextSession,
    cookies: nextSession.cookies?.length ? nextSession.cookies : prevSession.cookies || [],
    csrfToken: nextSession.csrfToken || prevSession.csrfToken || '',
    csrfHeaderName: nextSession.csrfHeaderName || prevSession.csrfHeaderName || 'x-csrf-token',
    bearerToken: nextSession.bearerToken || prevSession.bearerToken || '',
    extraHeaders: Object.keys(mergedExtraHeaders).length > 0 ? mergedExtraHeaders : undefined,
    queryTokens: Object.keys(mergedQueryTokens).length > 0 ? mergedQueryTokens : undefined,
    hiddenFormTokens: mergedHiddenFormTokens.length > 0 ? mergedHiddenFormTokens : undefined,
    apiOrigins: mergedApiOrigins.length > 0 ? mergedApiOrigins : undefined,
    storageTokenKeys: mergedStorageKeys.length > 0 ? mergedStorageKeys : undefined,
    principal: effectivePrincipal,
    updatedAt: nextSession.updatedAt || new Date().toISOString()
  };
}

export function buildCookieHeaderForUrl(cookies, urlStr, defaultOrigin = '') {
  if (!Array.isArray(cookies) || cookies.length === 0) return '';
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return '';
  }
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname || '/';
  const nowSec = Date.now() / 1000;
  let defaultHost = '';
  if (defaultOrigin) {
    try {
      defaultHost = new URL(defaultOrigin).hostname.toLowerCase();
    } catch {
      defaultHost = '';
    }
  }
  const matched = [];
  for (const c of cookies) {
    if (!c?.name) continue;
    if (typeof c.expires === 'number' && c.expires > 0 && c.expires < nowSec) continue;
    if (c.secure === true && parsed.protocol !== 'https:' && host !== '127.0.0.1' && host !== 'localhost') continue;
    const rawDom = String(c.domain || '').toLowerCase().replace(/^\./, '');
    const effectiveDom = rawDom || defaultHost;
    const domainOk = !effectiveDom || host === effectiveDom || host.endsWith(`.${effectiveDom}`);
    const cPath = String(c.path || '/');
    const normPath = cPath.length > 1 && cPath.endsWith('/') ? cPath.slice(0, -1) : cPath;
    const pathOk =
      normPath === '/' ||
      pathname === normPath ||
      pathname.startsWith(`${normPath}/`);
    if (domainOk && pathOk) {
      matched.push(`${c.name}=${c.value}`);
    }
  }
  return matched.join('; ');
}

export function buildAuthHeaders(session, extra = {}, options = {}) {
  /** @type {Record<string, any>} */
  const headers = { ...extra };
  if (!session) return headers;

  if (Array.isArray(session.cookies) && session.cookies.length > 0) {
    const cookieHeader = options?.url
      ? buildCookieHeaderForUrl(session.cookies, options.url, session.origin || '')
      : session.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    if (cookieHeader) headers.cookie = cookieHeader;
  }
  if (session.bearerToken) {
    headers.authorization = `Bearer ${session.bearerToken}`;
  }
  if (session.extraHeaders && typeof session.extraHeaders === 'object') {
    for (const [k, v] of Object.entries(session.extraHeaders)) {
      if (k && v && !headers[k]) headers[k] = String(v);
    }
  }
  if (session.csrfToken) {
    headers[session.csrfHeaderName || 'x-csrf-token'] = session.csrfToken;
  }
  return headers;
}

export function redactSession(session) {
  if (!session) return null;
  const p = session.principal;
  return {
    origin: session.origin,
    apiOrigins: Array.isArray(session.apiOrigins) && session.apiOrigins.length > 0 ? session.apiOrigins : undefined,
    cookieNames: (session.cookies || []).map((c) => c.name),
    hasBearerToken: Boolean(session.bearerToken),
    storageTokenKeys:
      Array.isArray(session.storageTokenKeys) && session.storageTokenKeys.length > 0
        ? session.storageTokenKeys
        : undefined,
    extraHeaderNames: session.extraHeaders ? Object.keys(session.extraHeaders) : [],
    queryTokenNames: session.queryTokens ? Object.keys(session.queryTokens) : undefined,
    csrfHeaderName: session.csrfHeaderName || '',
    hasCsrfToken: Boolean(session.csrfToken),
    principal: p
      ? {
          username: p.username,
          displayName: p.displayName && p.displayName !== p.username ? p.displayName : undefined,
          roles: p.roles || [],
          permissions: p.permissions || [],
          menus: Array.isArray(p.menus) && p.menus.length > 0 ? p.menus : undefined,
          systems: Array.isArray(p.systems) && p.systems.length > 0 ? p.systems : undefined,
          merchantCode: p.merchantCode || undefined,
          permissionLevel: p.permissionLevel !== undefined ? p.permissionLevel : undefined,
          isSuper: p.isSuper || undefined,
          detectedFrom: p.detectedFrom || undefined,
          updatedAt: p.updatedAt || undefined
        }
      : undefined,
    updatedAt: session.updatedAt
  };
}
