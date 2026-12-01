import fs from 'node:fs/promises';
import path from 'node:path';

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

export function buildAuthHeaders(session, extra = {}) {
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
    principal: session.principal
      ? {
          username: session.principal.username,
          roles: session.principal.roles || [],
          permissions: session.principal.permissions || []
        }
      : undefined,
    updatedAt: session.updatedAt
  };
}
