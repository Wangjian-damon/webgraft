import crypto from 'node:crypto';

export const VALID_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

const READ_POST_WORDS = new Set([
  'list', 'query', 'search', 'page', 'paged', 'get', 'find', 'detail', 'details',
  'info', 'fetch', 'overview', 'summary', 'count', 'stats', 'stat', 'report',
  'export', 'check', 'validate', 'verify', 'preview', 'lookup', 'select', 'tree',
  'options'
]);

const DANGEROUS_WRITE_WORDS = new Set([
  'delete', 'del', 'remove', 'rm', 'drop', 'purge', 'destroy', 'wipe', 'truncate',
  'refund', 'pay', 'charge', 'transfer', 'payout', 'withdraw',
  'ban', 'revoke', 'reset', 'password', 'secret', 'token', 'role', 'roles', 'permission', 'permissions'
]);

const WRITE_WORDS = new Set([
  'create', 'add', 'new', 'insert', 'save', 'update', 'edit', 'modify', 'set',
  'put', 'patch', 'approve', 'reject', 'cancel', 'submit', 'commit', 'publish',
  'archive', 'sync', 'import', 'upload', 'assign', 'enable', 'disable', 'toggle',
  'bind', 'unbind', 'login', 'logout', 'register',
  ...DANGEROUS_WRITE_WORDS
]);

function splitIdentifierWords(str) {
  return String(str || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function normalizeMethod(raw) {
  if (!raw || typeof raw !== 'string') return 'GET';
  const upper = raw.trim().toUpperCase();
  return VALID_HTTP_METHODS.has(upper) ? upper : null;
}

export function normalizeUrlTemplate(rawUrl, baseUrl = '') {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  let u = rawUrl.trim();
  if (!u) return null;

  // Strip query string if accidentally baked in, keeping path clean
  let inlineQueryKeys = [];
  const qIdx = u.indexOf('?');
  if (qIdx !== -1) {
    const qs = u.slice(qIdx + 1);
    for (const pair of qs.split('&')) {
      const [k] = pair.split('=');
      if (k && !k.includes('${') && !k.includes(':')) inlineQueryKeys.push(k.trim());
    }
    u = u.slice(0, qIdx);
  }

  // Strip origin if same-origin or parse pathname for absolute URLs
  let origin = '';
  if (/^https?:\/\//i.test(u)) {
    try {
      const parsed = new URL(u);
      origin = parsed.origin;
      u = parsed.pathname;
    } catch {
      return null;
    }
  } else if (baseUrl && !u.startsWith('/')) {
    u = `${baseUrl.replace(/\/+$/, '')}/${u.replace(/^\/+/, '')}`;
  } else if (!u.startsWith('/')) {
    return null;
  }

  // Filter obvious non-API static asset paths or framework internals
  if (
    /\.(css|scss|less|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|mp4|mp3|pdf|wasm|mjs|cjs|js|html?|md|txt|xml)$/i.test(u) ||
    u === '/' ||
    u === '/_head' ||
    u === '/_error' ||
    u.startsWith('/_next/') ||
    u.startsWith('/assets/') ||
    u.startsWith('/static/') ||
    u.startsWith('/node_modules/') ||
    u.startsWith('//')
  ) {
    return null;
  }

  // Normalize duplicate slashes
  u = u.replace(/\/{2,}/g, '/');
  if (u.length > 1 && u.endsWith('/')) u = u.slice(0, -1);

  // Extract :param names in order
  const pathParams = [];
  u = u.replace(/:([a-zA-Z_][a-zA-Z0-9_]*)/g, (_, name) => {
    pathParams.push(name);
    return `:${name}`;
  });

  return {
    pathTemplate: u,
    origin,
    pathParams,
    inlineQueryKeys
  };
}

/**
 * Canonical structural signature ignoring concrete param names (:id vs :param0)
 * so bundle AST, source repo, and runtime traffic merge onto the same capability.
 */
export function canonicalEndpointKey(method, pathTemplate, operationName = '') {
  const genericPath = String(pathTemplate || '')
    .replace(/:[a-zA-Z_][a-zA-Z0-9_]*/g, ':*')
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/:*')
    .replace(/\/(ORD|CUST|USR|INV|TXN)-[A-Za-z0-9_-]+(?=\/|$)/g, '/:*')
    .replace(/\/\d+(?=\/|$)/g, '/:*');
  const op = operationName ? `#${operationName}` : '';
  return `${String(method || 'GET').toUpperCase()} ${genericPath}${op}`;
}

export function classifySafety({ method, pathTemplate, symbolName = '', operationName = '', graphqlType = '' }) {
  const m = String(method || 'GET').toUpperCase();
  const words = splitIdentifierWords(`${pathTemplate} ${symbolName} ${operationName}`);
  const isDangerous = words.some((w) => DANGEROUS_WRITE_WORDS.has(w));

  if (graphqlType === 'query') return 'READ';
  if (graphqlType === 'mutation') return isDangerous ? 'DANGEROUS_WRITE' : 'WRITE';
  if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return 'READ';
  if (m === 'DELETE') return 'DANGEROUS_WRITE';
  if (m === 'PUT' || m === 'PATCH') return isDangerous ? 'DANGEROUS_WRITE' : 'WRITE';

  // POST: classify intelligently using path + symbol + GraphQL operation name
  if (isDangerous) return 'DANGEROUS_WRITE';
  if (words.some((w) => WRITE_WORDS.has(w))) return 'WRITE';
  if (words.some((w) => READ_POST_WORDS.has(w))) return 'READ_POST';
  return 'WRITE'; // Safe by default
}

export function isMutatingSafety(safety) {
  return safety === 'WRITE' || safety === 'DANGEROUS_WRITE';
}

export function generateCapabilityId({ method, pathTemplate, symbolName = '', operationName = '' }) {
  if (operationName) {
    return `graphql.${operationName}`;
  }
  const cleanSymbol = symbolName
    .replace(/[^a-zA-Z0-9_]/g, '')
    .replace(/^(api|req|fetch|call)_?/i, '');
  const segs = pathTemplate
    .split('/')
    .filter((s) => s && !/^api$/i.test(s) && !/^v\d+$/i.test(s) && !s.startsWith(':'));
  const resource = segs[0] || 'root';
  if (cleanSymbol && cleanSymbol.length >= 3 && !/^[a-z]{1,2}$/.test(cleanSymbol)) {
    return `${resource}.${cleanSymbol}`;
  }
  const tail = segs.slice(1).join('_') || method.toLowerCase();
  const hasParam = pathTemplate.includes(':');
  const suffix = hasParam && segs.length === 1 ? `${method.toLowerCase()}_by_id` : tail;
  return `${resource}.${suffix}`.replace(/[^a-zA-Z0-9_.-]/g, '_');
}

function mergeParamMaps(target = {}, incoming = {}) {
  const out = { ...target };
  for (const [key, meta] of Object.entries(incoming || {})) {
    if (!key || key.length > 64) continue;
    const prev = out[key] || {};
    out[key] = {
      type: meta.type && meta.type !== 'unknown' ? meta.type : prev.type || 'string',
      required: Boolean(prev.required || meta.required),
      description: meta.description || prev.description || '',
      enum: meta.enum || prev.enum || undefined,
      example: meta.example !== undefined ? meta.example : prev.example
    };
  }
  return out;
}

export function computeConfidence(evidenceSet) {
  const hasOpenApi = evidenceSet.has('openapi');
  const hasRepo = evidenceSet.has('repo');
  const hasRuntime = evidenceSet.has('runtime');
  const hasBundle = evidenceSet.has('bundle');
  if ((hasRepo || hasOpenApi) && hasRuntime) return 0.99;
  if (hasOpenApi && hasBundle) return 0.97;
  if (hasRepo && hasBundle) return 0.95;
  if (hasOpenApi) return 0.94;
  if (hasBundle && hasRuntime) return 0.92;
  if (hasRepo) return 0.88;
  if (hasRuntime) return 0.82;
  if (hasBundle) return 0.72;
  return 0.5;
}

/**
 * Merge raw capability candidates from bundle AST, source repo, and runtime capture
 * into a unified, deduplicated Capability Graph IR.
 */
export function mergeCapabilities(candidates, meta = {}) {
  const byKey = new Map();

  for (const cand of candidates) {
    const method = normalizeMethod(cand.method);
    if (!method) continue;
    const norm = normalizeUrlTemplate(cand.pathTemplate || cand.url, cand.baseUrl || '');
    if (!norm) continue;

    const operationName = cand.operationName || '';
    const key = canonicalEndpointKey(method, norm.pathTemplate, operationName);
    const existing = byKey.get(key);

    // Prefer descriptive path template (e.g. :id over :param0 or literal runtime IDs)
    const chooseBetterPath = (a, b) => {
      const score = (p) => {
        const named = (p.match(/:(?!param\d+)[a-zA-Z_][a-zA-Z0-9_]*/g) || []).length * 10;
        const generic = (p.match(/:param\d+/g) || []).length * 3;
        return named + generic;
      };
      return score(b) > score(a) ? b : a;
    };

    const queryParams = { ...(cand.queryParams || {}) };
    for (const k of norm.inlineQueryKeys) {
      if (!queryParams[k]) queryParams[k] = { type: 'string', required: false };
    }

    const pathParams = {};
    for (const p of norm.pathParams) {
      pathParams[p] = { type: 'string', required: true, ...(cand.pathParams?.[p] || {}) };
    }

    if (!existing) {
      const evidence = new Set(cand.evidence || []);
      const symbolName = cand.symbolName || '';
      const safety = classifySafety({
        method,
        pathTemplate: norm.pathTemplate,
        symbolName,
        operationName,
        graphqlType: cand.graphqlType || ''
      });
      byKey.set(key, {
        id: generateCapabilityId({
          method,
          pathTemplate: norm.pathTemplate,
          symbolName,
          operationName
        }),
        canonicalKey: key,
        method,
        pathTemplate: norm.pathTemplate,
        protocol: operationName ? 'graphql' : 'http',
        operationName: operationName || undefined,
        graphqlType: cand.graphqlType || undefined,
        graphqlQuery: cand.graphqlQuery || undefined,
        safety,
        mode: cand.mode || 'pure-http',
        symbolName: symbolName || undefined,
        description: cand.description || '',
        requiresCsrf: Boolean(cand.requiresCsrf),
        pathParams,
        queryParams,
        bodyParams: cand.bodyParams ? { ...cand.bodyParams } : {},
        headers: cand.headers ? { ...cand.headers } : {},
        evidence: [...evidence],
        sources: cand.sourceFile ? [cand.sourceFile] : [],
        confidence: computeConfidence(evidence),
        sampleResponse: cand.sampleResponse || undefined
      });
    } else {
      const evidence = new Set([...existing.evidence, ...(cand.evidence || [])]);
      existing.pathTemplate = chooseBetterPath(existing.pathTemplate, norm.pathTemplate);

      // Re-align pathParams keys to winning pathTemplate
      const activeNames = [...existing.pathTemplate.matchAll(/:([a-zA-Z_][a-zA-Z0-9_]*)/g)].map((m) => m[1]);
      const mergedPathParams = {};
      for (const name of activeNames) {
        mergedPathParams[name] = {
          type: 'string',
          required: true,
          ...(existing.pathParams?.[name] || {}),
          ...(pathParams[name] || {})
        };
      }
      existing.pathParams = mergedPathParams;
      existing.queryParams = mergeParamMaps(existing.queryParams, queryParams);
      existing.bodyParams = mergeParamMaps(existing.bodyParams, cand.bodyParams || {});
      existing.headers = { ...existing.headers, ...(cand.headers || {}) };
      existing.requiresCsrf = Boolean(existing.requiresCsrf || cand.requiresCsrf);
      if (cand.graphqlQuery && !existing.graphqlQuery) existing.graphqlQuery = cand.graphqlQuery;
      if (cand.graphqlType && !existing.graphqlType) existing.graphqlType = cand.graphqlType;
      if (cand.description && (!existing.description || cand.evidence?.includes('repo'))) {
        existing.description = cand.description;
      }
      if (cand.symbolName && (!existing.symbolName || cand.evidence?.includes('repo'))) {
        existing.symbolName = cand.symbolName;
        existing.id = generateCapabilityId({
          method: existing.method,
          pathTemplate: existing.pathTemplate,
          symbolName: existing.symbolName,
          operationName: existing.operationName || ''
        });
      }
      if (cand.sampleResponse && !existing.sampleResponse) existing.sampleResponse = cand.sampleResponse;
      if (cand.sourceFile && !existing.sources.includes(cand.sourceFile)) {
        existing.sources.push(cand.sourceFile);
      }
      existing.evidence = [...evidence];
      existing.safety = classifySafety({
        method: existing.method,
        pathTemplate: existing.pathTemplate,
        symbolName: existing.symbolName || '',
        operationName: existing.operationName || '',
        graphqlType: existing.graphqlType || ''
      });
      existing.confidence = computeConfidence(evidence);
    }
  }

  // Deduplicate IDs cleanly using HTTP method verb before falling back to numeric suffix
  const counts = new Map();
  const capabilities = [...byKey.values()].sort((a, b) => a.id.localeCompare(b.id));
  for (const cap of capabilities) {
    counts.set(cap.id, (counts.get(cap.id) || 0) + 1);
  }
  const usedIds = new Map();
  for (const cap of capabilities) {
    if (counts.get(cap.id) > 1) {
      cap.id = `${cap.id}.${cap.method.toLowerCase()}`;
    }
    const n = usedIds.get(cap.id) || 0;
    usedIds.set(cap.id, n + 1);
    if (n > 0) cap.id = `${cap.id}_${n + 1}`;
  }

  return {
    schemaVersion: '0.1.0',
    generatedAt: new Date().toISOString(),
    target: {
      baseUrl: meta.baseUrl || '',
      apiBaseUrls: meta.apiBaseUrls || [],
      bundleHash: meta.bundleHash || '',
      chunkCount: meta.chunkCount || 0,
      repoPath: meta.repoPath || undefined,
      authHints: meta.authHints || {}
    },
    envelope: meta.envelope || {
      successCodes: [0, 200],
      authErrorCodes: [401, 40001, 10001],
      forbiddenCodes: [403]
    },
    stats: {
      total: capabilities.length,
      read: capabilities.filter((c) => c.safety === 'READ' || c.safety === 'READ_POST').length,
      write: capabilities.filter((c) => c.safety === 'WRITE' || c.safety === 'DANGEROUS_WRITE').length,
      dangerousWrite: capabilities.filter((c) => c.safety === 'DANGEROUS_WRITE').length,
      graphql: capabilities.filter((c) => c.protocol === 'graphql').length,
      withRepoEvidence: capabilities.filter((c) => c.evidence.includes('repo')).length,
      withRuntimeEvidence: capabilities.filter((c) => c.evidence.includes('runtime')).length
    },
    capabilities
  };
}

export function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}
