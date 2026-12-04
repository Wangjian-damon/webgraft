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
    apiOrigins: mergedApiOrigins.length > 0 ? mergedApiOrigins : undefined,
    storageTokenKeys: mergedStorageKeys.length > 0 ? mergedStorageKeys : undefined,
    principal: effectivePrincipal,
    updatedAt: nextSession.updatedAt || new Date().toISOString()
  };
}

export function buildAuthHeaders(session, extra = {}) {
  /** @type {Record<string, any>} */
  const headers = { ...extra };
  if (!session) return headers;

  if (Array.isArray(session.cookies) && session.cookies.length > 0) {
    headers.cookie = session.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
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
