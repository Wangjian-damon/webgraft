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
  if (session.csrfToken) {
    headers[session.csrfHeaderName || 'x-csrf-token'] = session.csrfToken;
  }
  return headers;
}

export function redactSession(session) {
  if (!session) return null;
  return {
    origin: session.origin,
    cookieNames: (session.cookies || []).map((c) => c.name),
    hasBearerToken: Boolean(session.bearerToken),
    csrfHeaderName: session.csrfHeaderName || '',
    hasCsrfToken: Boolean(session.csrfToken),
    updatedAt: session.updatedAt
  };
}
