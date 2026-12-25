/**
 * Response-Shape-Driven Dynamic Path Parameter Collapsing.
 *
 * When runtime capture (HAR 1.2 or live CDP) observes >= 3 distinct literal segments
 * at the same path position (e.g. `/api/orgs/acme/members`, `/api/orgs/initech/members`,
 * `/api/orgs/globex/members`) that share the same HTTP method, origin, remaining route
 * structure, and identical *informative* domain response shape, collapses that segment
 * into a typed `:param` (e.g. `/api/orgs/:org/members`).
 *
 * Enterprise safety guardrails:
 *  - Bare status envelopes (`{ code: 200, msg: "ok", data: null }`) are NEVER considered
 *    informative, preventing false merges of action endpoints (`/approve`, `/reject`, `/cancel`).
 *  - Known action/CRUD/namespace/proxy segments are never collapsed.
 *  - Single-URL RPC (`.do`, `.action`, etc.) and GraphQL operations are left untouched.
 *  - 403 responses are never merged into 2xx collapsed routes (avoiding false capability pruning).
 */

import { detectRpcActionParam } from '../ir/schema.mjs';

const GENERIC_ENVELOPE_KEYS = new Set([
  'code',
  'errcode',
  'errno',
  'status',
  'statuscode',
  'msg',
  'message',
  'errmsg',
  'success',
  'ok',
  'timestamp',
  'ts',
  'time',
  'requestid',
  'traceid',
  'reqid',
  'rid',
  'meta'
]);

const PAGINATION_BOILERPLATE_KEYS = new Set([
  'list',
  'items',
  'records',
  'rows',
  'results',
  'total',
  'totalcount',
  'count',
  'page',
  'pagenum',
  'pageno',
  'pagesize',
  'size',
  'current',
  'pages',
  'hasmore',
  'hasnext',
  'hasprev',
  'nextcursor',
  'cursor',
  'offset',
  'limit'
]);

const PROTECTED_ROOT_SEGMENTS = new Set([
  'api',
  'rest',
  'rpc',
  'trpc',
  'graphql',
  'gql',
  'gateway',
  'open',
  'openapi',
  'public',
  'auth',
  'common',
  'system',
  'admin',
  'internal',
  'portal',
  'app',
  'apps'
]);

const STATIC_ACTION_SEGMENTS = new Set([
  'approve',
  'reject',
  'cancel',
  'delete',
  'remove',
  'create',
  'add',
  'update',
  'edit',
  'save',
  'submit',
  'confirm',
  'revoke',
  'refund',
  'export',
  'import',
  'download',
  'upload',
  'login',
  'logout',
  'signin',
  'signout',
  'refresh',
  'list',
  'search',
  'query',
  'detail',
  'details',
  'info',
  'status',
  'count',
  'stats',
  'summary',
  'config',
  'settings',
  'me',
  'profile',
  'health',
  'ping',
  'check',
  'verify',
  'enable',
  'disable',
  'start',
  'stop',
  'pause',
  'resume',
  'close',
  'open',
  'archive',
  'restore',
  'reset',
  'sync',
  'batch',
  'bulk',
  'new',
  'all',
  'tree',
  'dict',
  'options',
  'menu',
  'menus',
  'home'
]);

const SINGULAR_PARAM_HINTS = {
  orgs: 'org',
  organizations: 'org',
  users: 'user',
  tenants: 'tenant',
  projects: 'project',
  teams: 'team',
  depts: 'dept',
  departments: 'department',
  workspaces: 'workspace',
  repos: 'repo',
  repositories: 'repo',
  stores: 'store',
  merchants: 'merchant',
  accounts: 'account',
  orders: 'order',
  tickets: 'ticket',
  customers: 'customer',
  members: 'member',
  namespaces: 'namespace',
  clusters: 'cluster',
  apps: 'app',
  services: 'service',
  envs: 'env',
  environments: 'env',
  groups: 'group',
  roles: 'role',
  spaces: 'space',
  channels: 'channel',
  regions: 'region',
  sites: 'site'
};

const RPC_PATH_RE = /\.(?:do|action|ashx|asmx|jsp|php|cgi|aspx)$/i;

function isEnvelopeKey(k) {
  return GENERIC_ENVELOPE_KEYS.has(String(k || '').toLowerCase());
}

function isPaginationKey(k) {
  return PAGINATION_BOILERPLATE_KEYS.has(String(k || '').toLowerCase());
}

function isDomainKey(k) {
  return !isEnvelopeKey(k) && !isPaginationKey(k);
}

function summarizeValueShape(val, depth = 0) {
  if (val === null) return 'null';
  if (Array.isArray(val)) {
    if (val.length === 0) return 'array<empty>';
    if (depth >= 2) return 'array';
    return `array<${summarizeValueShape(val[0], depth + 1)}>`;
  }
  if (typeof val === 'object') {
    if (depth >= 2) return 'object';
    const entries = Object.keys(val)
      .sort()
      .slice(0, 20)
      .map((k) => `${k}:${summarizeValueShape(val[k], depth + 1)}`);
    return `{${entries.join(',')}}`;
  }
  return typeof val;
}

/**
 * Build a deterministic domain response-shape signature from a parsed JSON response
 * (falling back to `sampleResponse`). Returns `null` for empty responses or bare status
 * envelopes like `{ code: 200, msg: "ok", data: null }`.
 * @param {any} parsedResp
 * @param {any} [sampleResponse]
 * @returns {string | null}
 */
export function computeInformativeResponseShape(parsedResp, sampleResponse = null) {
  if (parsedResp && typeof parsedResp === 'object') {
    if (Array.isArray(parsedResp)) {
      const first = parsedResp[0];
      if (!first || typeof first !== 'object' || Array.isArray(first)) return null;
      const domainKeys = Object.keys(first).filter(isDomainKey);
      if (domainKeys.length < 2) return null;
      return `arr:${summarizeValueShape(first, 0)}`;
    }

    const topKeys = Object.keys(parsedResp);
    const nonEnvelopeTop = topKeys.filter((k) => !isEnvelopeKey(k));

    // Unwrap standard enterprise envelope `{ code, msg, data: <obj|arr> }`
    const unwrapKey =
      nonEnvelopeTop.length === 1 && ['data', 'result', 'payload', 'body'].includes(nonEnvelopeTop[0].toLowerCase())
        ? nonEnvelopeTop[0]
        : null;

    const domainRoot = unwrapKey ? parsedResp[unwrapKey] : parsedResp;
    if (!domainRoot || typeof domainRoot !== 'object') return null;

    if (Array.isArray(domainRoot)) {
      const first = domainRoot[0];
      if (!first || typeof first !== 'object' || Array.isArray(first)) return null;
      const itemKeys = Object.keys(first).filter(isDomainKey);
      if (itemKeys.length < 2) return null;
      return `env_arr:${summarizeValueShape(first, 0)}`;
    }

    // Separate real domain keys from generic pagination boilerplate (`list`, `total`, `page`, `pageSize`, ...)
    const rootDomainKeys = Object.keys(domainRoot).filter(isDomainKey);
    if (rootDomainKeys.length >= 2) {
      const projected = {};
      for (const k of rootDomainKeys.sort().slice(0, 20)) {
        projected[k] = domainRoot[k];
      }
      return `obj:${summarizeValueShape(projected, 0)}`;
    }

    // Handle paginated wrappers (`{ list: [{ id, name, ... }], total, page, pageSize }`):
    // ONLY informative if an array contains a non-empty object item with >= 2 domain keys!
    // Empty paginated lists (`{ list: [], total: 0, page: 1, pageSize: 20 }`) MUST return null.
    for (const k of Object.keys(domainRoot).sort()) {
      const v = domainRoot[k];
      if (!Array.isArray(v) || v.length === 0) continue;
      const first = v[0];
      if (first && typeof first === 'object' && !Array.isArray(first)) {
        const itemKeys = Object.keys(first).filter(isDomainKey);
        if (itemKeys.length >= 2) {
          return `list:${k}:${summarizeValueShape(first, 0)}`;
        }
      }
    }

    return null;
  }

  // Fallback to compact `sampleResponse` when raw `parsedResp` is unavailable
  if (sampleResponse && typeof sampleResponse === 'object') {
    const dataKeys = Array.isArray(sampleResponse.dataKeys)
      ? sampleResponse.dataKeys.filter(isDomainKey)
      : [];
    if (dataKeys.length >= 2) {
      return `sr_data:${sampleResponse.isList ? 'list' : 'obj'}:${[...dataKeys].sort().join(',')}`;
    }
    const keys = Array.isArray(sampleResponse.keys)
      ? sampleResponse.keys.filter((k) => isDomainKey(k) && !['data', 'result', 'payload', 'body'].includes(String(k).toLowerCase()))
      : [];
    if (keys.length >= 2) {
      return `sr_keys:${sampleResponse.isList ? 'list' : 'obj'}:${[...keys].sort().join(',')}`;
    }
  }

  return null;
}

function isProtectedSegment(seg, pos) {
  const lower = String(seg || '').toLowerCase();
  if (!lower || lower.startsWith(':')) return true;
  if (/^v\d+$/i.test(lower)) return true;
  if (/-proxy$/i.test(lower)) return true;
  if (pos === 0 && PROTECTED_ROOT_SEGMENTS.has(lower)) return true;
  if (STATIC_ACTION_SEGMENTS.has(lower)) return true;
  return false;
}

function chooseParamName(segments, pos) {
  const existing = new Set(
    segments
      .filter((s) => s.startsWith(':'))
      .map((s) => s.slice(1).toLowerCase())
  );
  let base = 'segment';
  if (pos > 0) {
    const prev = String(segments[pos - 1] || '').toLowerCase();
    if (SINGULAR_PARAM_HINTS[prev]) {
      base = SINGULAR_PARAM_HINTS[prev];
    }
  }
  if (!existing.has(base.toLowerCase())) return base;
  for (let i = 2; i <= 9; i++) {
    const cand = `${base}${i}`;
    if (!existing.has(cand.toLowerCase())) return cand;
  }
  return `segment${pos}`;
}

/**
 * Collapse dynamic non-ID path segments (e.g. tenant slugs, usernames, workspace names)
 * in-place across a batch of runtime candidates when >= `minDistinct` literals share an
 * identical informative domain response shape.
 *
 * @param {any[]} candidates
 * @param {{ minDistinct?: number }} [options]
 * @returns {{ collapsedCount: number, collapsedRoutes: string[] }}
 */
export function collapseDynamicPathSegments(candidates, { minDistinct = 3 } = {}) {
  const stripScratch = () => {
    if (!Array.isArray(candidates)) return;
    for (const cand of candidates) {
      if (cand && typeof cand === 'object' && '_responseShape' in cand) {
        delete cand._responseShape;
      }
    }
  };

  if (!Array.isArray(candidates) || candidates.length < minDistinct) {
    stripScratch();
    return { collapsedCount: 0, collapsedRoutes: [] };
  }

  /** @type {Array<{ cand: any, origin: string, method: string, segments: string[], shape: string | null, statusClass: number, is2xx: boolean }>} */
  const records = [];

  for (const cand of candidates) {
    if (!cand || typeof cand !== 'object' || typeof cand.url !== 'string') continue;
    if (cand.operationName) continue; // GraphQL
    const cleanPath = cand.url.split('?')[0];
    if (!cleanPath.startsWith('/') || RPC_PATH_RE.test(cleanPath)) continue;
    if (
      detectRpcActionParam({
        pathTemplate: cleanPath,
        queryParams: cand.queryParams,
        bodyParams: cand.bodyParams
      })
    ) {
      continue;
    }

    const segments = cleanPath.split('/').filter(Boolean);
    if (segments.length < 2) continue;

    const status = Number(cand.sampleResponse?.status || 0);
    const isRejectedReadiness =
      cand.readiness === 'FORBIDDEN' ||
      cand.readiness === 'AUTH_REQUIRED' ||
      cand.readiness === 'FAILED' ||
      status === 401 ||
      status === 403;
    const is2xx =
      !isRejectedReadiness &&
      ((status >= 200 && status < 300) || (status === 0 && cand.readiness === 'VERIFIED_READY'));
    const shape =
      typeof cand._responseShape === 'string' && cand._responseShape
        ? cand._responseShape
        : computeInformativeResponseShape(null, cand.sampleResponse);

    records.push({
      cand,
      origin: String(cand.origin || ''),
      method: String(cand.method || 'GET').toUpperCase(),
      segments,
      shape,
      statusClass: status >= 100 ? Math.floor(status / 100) * 100 : 200,
      is2xx
    });
  }

  // Group by (origin, method, segmentCount)
  /** @type {Map<string, typeof records>} */
  const byRouteKey = new Map();
  for (const rec of records) {
    const key = `${rec.origin}|${rec.method}|${rec.segments.length}`;
    if (!byRouteKey.has(key)) byRouteKey.set(key, []);
    byRouteKey.get(key).push(rec);
  }

  let collapsedCount = 0;
  const collapsedRoutes = new Set();

  for (const group of byRouteKey.values()) {
    if (group.length < minDistinct) continue;
    const segLen = group[0].segments.length;

    for (let pos = 0; pos < segLen; pos++) {
      /** @type {Map<string, typeof records>} */
      const byRest = new Map();
      for (const rec of group) {
        const rest = [...rec.segments.slice(0, pos), '*', ...rec.segments.slice(pos + 1)].join('/');
        if (!byRest.has(rest)) byRest.set(rest, []);
        byRest.get(rest).push(rec);
      }

      for (const members of byRest.values()) {
        if (members.length < minDistinct) continue;

        // Track distinct non-protected literals grouped by (statusClass, informativeShape)
        /** @type {Map<string, Set<string>>} */
        const shapeToLiterals = new Map();
        for (const m of members) {
          if (!m.is2xx || !m.shape) continue;
          const seg = m.segments[pos];
          if (isProtectedSegment(seg, pos)) continue;
          const shapeKey = `${m.statusClass}|${m.shape}`;
          if (!shapeToLiterals.has(shapeKey)) shapeToLiterals.set(shapeKey, new Set());
          shapeToLiterals.get(shapeKey).add(seg);
        }

        let matchedShapeKey = '';
        for (const [sk, vals] of shapeToLiterals.entries()) {
          if (vals.size >= minDistinct) {
            matchedShapeKey = sk;
            break;
          }
        }
        if (!matchedShapeKey) continue;

        const paramName = chooseParamName(members[0].segments, pos);
        for (const m of members) {
          // Only collapse 2xx observations matching the collapsed route (never merge 403 or protected static action routes!)
          if (!m.is2xx) continue;
          const seg = m.segments[pos];
          if (isProtectedSegment(seg, pos)) continue;
          if (!m.shape || `${m.statusClass}|${m.shape}` !== matchedShapeKey) continue;
          m.segments[pos] = `:${paramName}`;
          const nextPath = `/${m.segments.join('/')}`;
          if (m.cand.url !== nextPath) {
            const qsIdx = m.cand.url.indexOf('?');
            m.cand.url = qsIdx !== -1 ? `${nextPath}${m.cand.url.slice(qsIdx)}` : nextPath;
            collapsedCount += 1;
            collapsedRoutes.add(`${m.method} ${nextPath}`);
          }
        }
      }
    }
  }

  // Strip internal scratch field so it never leaks into persisted IR
  stripScratch();

  return {
    collapsedCount,
    collapsedRoutes: [...collapsedRoutes]
  };
}
