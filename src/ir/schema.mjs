import crypto from 'node:crypto';
import { classifySafetyDetailed } from './safety.mjs';
import { dedupePermissionGates, auditPermissionGates } from './permissions.mjs';
import { sanitizeExampleValue } from '../cdp/lowcode.mjs';
export { splitIdentifierWords, classifySafetyDetailed, classifySafety, isMutatingSafety } from './safety.mjs';
export { dedupePermissionGates, normalizePermissionKey, auditPermissionGates } from './permissions.mjs';
export { validateIrContract, assertIrContract } from './contract.mjs';
export {
  extractSessionSecretValues,
  isPlaceholderSecretValue,
  maskSecretPreview,
  scanObjectForSecrets,
  scanStringForSecrets,
  scrubKnownSecretsFromPath
} from './secret-scan.mjs';

export const VALID_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

const EXTRACTION_RANK = {
  openapi: 6,
  runtime: 5,
  'graphql-tag': 5,
  'trpc-call': 5,
  'direct-call': 4,
  'wrapper-call': 3,
  'object-literal': 2,
  'string-constant': 1
};

const KNOWN_API_PREFIX_RE = /^\/(?:api|rest|rpc|trpc|gateway|open-?api|v\d+)(?:\/|$)|^\/[a-zA-Z0-9_-]+\/(?:api|gateway)(?:\/|$)/i;

export function normalizeMethod(raw) {
  if (!raw || typeof raw !== 'string') return 'GET';
  const upper = raw.trim().toUpperCase();
  return VALID_HTTP_METHODS.has(upper) ? upper : null;
}

export function normalizeUrlTemplate(rawUrl, baseUrl = '') {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  let u = rawUrl.trim();
  if (!u) return null;

  // Strip query string if baked in, keeping path clean while capturing query param hints
  const inlineQueryKeys = [];
  const inlineQueryParams = {};
  const qIdx = u.indexOf('?');
  if (qIdx !== -1) {
    const qs = u.slice(qIdx + 1);
    for (const pair of qs.split('&')) {
      const eqIdx = pair.indexOf('=');
      const rawK = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
      const rawV = eqIdx === -1 ? '' : pair.slice(eqIdx + 1);
      const k = rawK.trim();
      if (k && !k.includes('${') && !k.includes(':')) {
        inlineQueryKeys.push(k);
        inlineQueryParams[k] = {
          type: 'string',
          required: false,
          example: rawV ? sanitizeExampleValue(k, rawV.trim()) : undefined
        };
      }
    }
    u = u.slice(0, qIdx);
  }

  // Strip origin or prepend baseUrl cleanly (fixing v0.1 bug where leading "/" skipped baseUrl!)
  let origin = '';
  if (/^https?:\/\//i.test(u)) {
    try {
      const parsed = new URL(u);
      origin = parsed.origin;
      u = parsed.pathname;
    } catch {
      return null;
    }
  } else if (baseUrl) {
    let cleanBase = String(baseUrl).trim();
    if (/^https?:\/\//i.test(cleanBase)) {
      try {
        const parsedBase = new URL(cleanBase);
        origin = parsedBase.origin;
        cleanBase = parsedBase.pathname.replace(/\/+$/, '');
      } catch {
        cleanBase = '';
      }
    } else {
      cleanBase = cleanBase.replace(/\/+$/, '');
    }
    const cleanPath = u.startsWith('/') ? u : `/${u}`;
    if (cleanBase && cleanBase !== '/' && cleanPath !== cleanBase && !cleanPath.startsWith(`${cleanBase}/`)) {
      u = `${cleanBase}${cleanPath}`;
    } else {
      u = cleanPath;
    }
  } else if (!u.startsWith('/')) {
    return null;
  }

  // Filter obvious non-API static asset paths or framework internals
  // Note: do NOT blindly drop business `/assets/*` or `/static/*` API routes (e.g. GET /assets/list) —
  // static files with extensions (.js/.css/.png/...) are already filtered above, and static asset subdirs are filtered explicitly.
  if (
    /\.(css|scss|less|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|mp4|mp3|pdf|wasm|mjs|cjs|js|html?|md|txt|xml)$/i.test(u) ||
    u === '/' ||
    u === '/_head' ||
    u === '/_error' ||
    u.startsWith('/_next/') ||
    /^\/(?:assets|static)\/(?:js|css|img|images|fonts|media|chunks|vendor|vendors)(?:\/|$)/i.test(u) ||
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
    inlineQueryKeys,
    inlineQueryParams
  };
}

const MONGO_OBJECT_ID_RE = /^[0-9a-f]{24}$/i;
const ULID_RE = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i;
const ENTERPRISE_PREFIX_ID_RE = /^[A-Z]{2,8}[-_]\d{2,}[A-Za-z0-9_-]*$/;
const LEGACY_PREFIX_ID_RE = /^(ORD|CUST|USR|INV|TXN)-[A-Za-z0-9_-]+$/;
const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isDynamicIdSegment(seg) {
  if (!seg) return false;
  if (/^\d+$/.test(seg)) return true;
  if (UUID_SEG_RE.test(seg)) return true;
  if (MONGO_OBJECT_ID_RE.test(seg) && /\d/.test(seg)) return true;
  if (ULID_RE.test(seg) && /\d/.test(seg) && /[a-z]/i.test(seg)) return true;
  if (LEGACY_PREFIX_ID_RE.test(seg)) return true;
  if (ENTERPRISE_PREFIX_ID_RE.test(seg)) return true;
  return false;
}

const RPC_DISPATCH_KEYS = ['method', 'action', 'cmd', 'op', 'operation', 'service', 'func', 'command', 'act'];
const RPC_ENDPOINT_PATH_RE =
  /(?:\.(?:do|action|ashx|asmx|jsp|php|cgi|aspx)$|\/(?:rpc|dispatcher|invoke|handler|common|action)(?:\/|$))/i;
const RPC_ACTION_VALUE_RE = /^[a-zA-Z][a-zA-Z0-9_.:/-]{1,63}$/;
// NEVER ignore `delete` (e.g. `?action=delete` or `?method=delete` is a destructive RPC action!).
// Only ignore generic non-action filter/boolean tokens; ignore HTTP verb literals only on `method=` when non-destructive.
const RPC_IGNORED_GENERIC_VALS = new Set([
  'true', 'false', 'null', 'undefined', 'all', 'none', 'default', 'ok', 'yes', 'no'
]);
const RPC_HTTP_METHOD_NOISE_VALS = new Set(['get', 'post', 'put', 'patch', 'head', 'options']);

function extractValidRpcActionFromMap(paramMap, location) {
  if (!paramMap || typeof paramMap !== 'object') return null;
  for (const key of RPC_DISPATCH_KEYS) {
    for (const [actualKey, meta] of Object.entries(paramMap)) {
      if (actualKey.toLowerCase() !== key) continue;
      const raw = meta?.example;
      if (typeof raw !== 'string') continue;
      const val = raw.trim();
      const lowerVal = val.toLowerCase();
      if (!val || !RPC_ACTION_VALUE_RE.test(val) || RPC_IGNORED_GENERIC_VALS.has(lowerVal)) continue;
      if (key === 'method' && RPC_HTTP_METHOD_NOISE_VALS.has(lowerVal) && val === val.toUpperCase()) continue;
      return { in: location, name: actualKey, value: val, actionKey: `${actualKey}=${val}` };
    }
  }
  return null;
}

export function detectRpcActionParam({ pathTemplate = '', queryParams = {}, bodyParams = {}, explicitActionParam = null, forceRpc = false } = {}) {
  if (explicitActionParam && explicitActionParam.name && explicitActionParam.value) {
    return {
      in: explicitActionParam.in === 'body' ? 'body' : 'query',
      name: String(explicitActionParam.name),
      value: String(explicitActionParam.value),
      actionKey: `${explicitActionParam.name}=${explicitActionParam.value}`
    };
  }
  if (!forceRpc && !RPC_ENDPOINT_PATH_RE.test(String(pathTemplate || ''))) return null;
  return (
    extractValidRpcActionFromMap(queryParams, 'query') ||
    extractValidRpcActionFromMap(bodyParams, 'body') ||
    null
  );
}

/**
 * Canonical structural signature ignoring concrete param names (:id vs :param0)
 * and real-world entity IDs (UUID, MongoDB ObjectId, ULID, numeric, enterprise prefixes)
 * so bundle AST, source repo, and runtime traffic merge onto the same capability.
 */
export function canonicalEndpointKey(method, pathTemplate, operationName = '', host = '', actionKey = '') {
  const raw = String(pathTemplate || '');
  const genericPath = raw
    .split('/')
    .map((seg) => {
      if (!seg) return seg;
      if (/^:[a-zA-Z_][a-zA-Z0-9_]*$/.test(seg)) return ':*';
      if (seg.includes(':')) return seg.replace(/:[a-zA-Z_][a-zA-Z0-9_]*/g, ':*');
      if (isDynamicIdSegment(seg)) return ':*';
      return seg;
    })
    .join('/');
  const op = operationName ? `#${operationName}` : actionKey ? `#${actionKey}` : '';
  const hostPrefix = host ? `${String(host).toLowerCase()}|` : '';
  return `${hostPrefix}${String(method || 'GET').toUpperCase()} ${genericPath}${op}`;
}

export function generateCapabilityId({ method, pathTemplate, symbolName = '', operationName = '', actionKey = '' }) {
  if (operationName) {
    return `graphql.${operationName}`;
  }
  const segs = pathTemplate
    .split('/')
    .filter((s) => s && !/^api$/i.test(s) && !/^v\d+$/i.test(s) && !s.startsWith(':'));
  const resource = segs[0] || 'root';
  if (actionKey) {
    const rawAct = actionKey.includes('=') ? actionKey.split('=').slice(1).join('=') : actionKey;
    const cleanAct = rawAct.replace(/[^a-zA-Z0-9_]/g, '_').replace(/^_+|_+$/g, '');
    if (cleanAct) {
      return `${resource}.${cleanAct}`.replace(/[^a-zA-Z0-9_.-]/g, '_');
    }
  }
  const cleanSymbol = symbolName
    .replace(/[^a-zA-Z0-9_]/g, '')
    .replace(/^(api|req|fetch|call)_?/i, '');
  if (cleanSymbol && cleanSymbol.length >= 3 && !/^[a-z]{1,2}$/.test(cleanSymbol)) {
    return `${resource}.${cleanSymbol}`;
  }
  const tail = segs.slice(1).join('_') || method.toLowerCase();
  const hasParam = pathTemplate.includes(':');
  const suffix = hasParam && segs.length === 1 ? `${method.toLowerCase()}_by_id` : tail;
  return `${resource}.${suffix}`.replace(/[^a-zA-Z0-9_.-]/g, '_');
}

function mergeParamMaps(target = {}, incoming = {}) {
  const out = {};
  for (const [key, prev] of Object.entries(target || {})) {
    if (!key || key.length > 64) continue;
    out[key] = {
      ...prev,
      ...(prev?.example !== undefined ? { example: sanitizeExampleValue(key, prev.example) } : {})
    };
  }
  for (const [key, meta] of Object.entries(incoming || {})) {
    if (!key || key.length > 64) continue;
    const prev = out[key] || {};
    const rawEx = meta.example !== undefined ? meta.example : prev.example;
    out[key] = {
      type: meta.type && meta.type !== 'unknown' ? meta.type : prev.type || 'string',
      required: Boolean(prev.required || meta.required),
      description: meta.description || prev.description || '',
      enum: meta.enum || prev.enum || undefined,
      enumLabels: meta.enumLabels || prev.enumLabels || undefined,
      example: rawEx !== undefined ? sanitizeExampleValue(key, rawEx) : undefined
    };
  }
  return out;
}

function pickStrongerExtractionKind(a, b) {
  if (!a) return b || 'wrapper-call';
  if (!b) return a;
  return (EXTRACTION_RANK[b] || 0) > (EXTRACTION_RANK[a] || 0) ? b : a;
}

/**
 * Differentiated confidence scoring with transparent evidence factors:
 * - Multi-source fusion retains 0.92..0.99 high-trust tiers
 * - Cold bundle-only differentiates: direct-call > wrapper-call > object-literal > string-constant
 */
export function computeConfidenceDetailed(evidenceSet, ctx = {}) {
  const ev = evidenceSet instanceof Set ? evidenceSet : new Set(evidenceSet || []);
  const hasOpenApi = ev.has('openapi');
  const hasRepo = ev.has('repo');
  const hasRuntime = ev.has('runtime');
  const hasBundle = ev.has('bundle');
  const sources = [...ev];

  if ((hasRepo || hasOpenApi) && hasRuntime) {
    return {
      confidence: 0.99,
      confidenceEvidence: {
        tier: 'multi-source-verified',
        evidenceSources: sources,
        factors: ['source-or-openapi+runtime(0.99)']
      }
    };
  }
  if (hasOpenApi && hasBundle) {
    return {
      confidence: 0.97,
      confidenceEvidence: {
        tier: 'openapi+bundle',
        evidenceSources: sources,
        factors: ['openapi+bundle(0.97)']
      }
    };
  }
  if (hasRepo && hasBundle) {
    return {
      confidence: 0.95,
      confidenceEvidence: {
        tier: 'repo+bundle',
        evidenceSources: sources,
        factors: ['repo+bundle(0.95)']
      }
    };
  }
  if (hasOpenApi) {
    return {
      confidence: 0.94,
      confidenceEvidence: {
        tier: 'openapi',
        evidenceSources: sources,
        factors: ['openapi(0.94)']
      }
    };
  }
  if (hasBundle && hasRuntime) {
    return {
      confidence: 0.92,
      confidenceEvidence: {
        tier: 'bundle+runtime',
        evidenceSources: sources,
        factors: ['bundle+runtime(0.92)']
      }
    };
  }
  if (hasRepo) {
    return {
      confidence: 0.88,
      confidenceEvidence: {
        tier: 'repo',
        evidenceSources: sources,
        factors: ['repo(0.88)']
      }
    };
  }
  if (hasRuntime) {
    return {
      confidence: 0.82,
      confidenceEvidence: {
        tier: 'runtime',
        evidenceSources: sources,
        factors: ['runtime(0.82)']
      }
    };
  }
  if (hasBundle) {
    const kind = ctx.extractionKind || 'wrapper-call';
    const baseByKind = {
      'graphql-tag': 0.84,
      'trpc-call': 0.84,
      'direct-call': 0.8,
      'wrapper-call': 0.74,
      'object-literal': 0.6,
      'string-constant': 0.48
    };
    let score = baseByKind[kind] ?? 0.72;
    const factors = [`extraction:${kind}(${score.toFixed(2)})`];
    if (ctx.methodExplicit) {
      score += 0.04;
      factors.push('explicit-method(+0.04)');
    }
    if (ctx.hasParams) {
      score += 0.03;
      factors.push('params-extracted(+0.03)');
    }
    if (ctx.safetyConflict) {
      score -= 0.04;
      factors.push('safety-conflict(-0.04)');
    }
    if (ctx.unresolvedPrefix) {
      score -= 0.1;
      factors.push('unresolved-prefix(-0.10)');
    }
    const clamped = Math.round(Math.min(0.88, Math.max(0.35, score)) * 100) / 100;
    return {
      confidence: clamped,
      confidenceEvidence: {
        tier: kind,
        evidenceSources: sources,
        factors
      }
    };
  }

  return {
    confidence: 0.5,
    confidenceEvidence: {
      tier: 'unknown',
      evidenceSources: sources,
      factors: ['fallback(0.50)']
    }
  };
}

export function computeConfidence(evidenceSet, ctx = {}) {
  return computeConfidenceDetailed(evidenceSet, ctx).confidence;
}

export function computeSchemaCompleteness(cap) {
  const pathCount = Object.keys(cap.pathParams || {}).length;
  const queryCount = Object.keys(cap.queryParams || {}).length;
  const bodyCount = Object.keys(cap.bodyParams || {}).length;
  const sources = [...new Set(cap.schemaSources || [])];
  const evidence = new Set(cap.evidence || []);
  const expectsBody = ['POST', 'PUT', 'PATCH'].includes(String(cap.method || '').toUpperCase()) || cap.protocol === 'graphql';
  const hasAuthoritative = sources.includes('openapi') || sources.includes('repo-ts') || sources.includes('graphql');

  if (sources.includes('openapi')) {
    return { schemaCompleteness: 'full', schemaSources: sources };
  }
  if (hasAuthoritative) {
    if (!expectsBody || bodyCount > 0) {
      return { schemaCompleteness: 'full', schemaSources: sources };
    }
    return { schemaCompleteness: pathCount > 0 || queryCount > 0 ? 'partial' : 'none', schemaSources: sources };
  }

  if (expectsBody) {
    if (bodyCount > 0) {
      if (evidence.has('runtime') && sources.includes('bundle-callsite')) {
        return { schemaCompleteness: 'full', schemaSources: sources };
      }
      return { schemaCompleteness: 'partial', schemaSources: sources };
    }
    return { schemaCompleteness: pathCount > 0 || queryCount > 0 ? 'partial' : 'none', schemaSources: sources };
  }

  if (pathCount > 0 || queryCount > 0) {
    if (evidence.has('runtime') && (sources.includes('bundle-callsite') || sources.includes('repo-ts'))) {
      return { schemaCompleteness: 'full', schemaSources: sources };
    }
    return { schemaCompleteness: 'partial', schemaSources: sources };
  }
  if (evidence.has('runtime')) {
    return { schemaCompleteness: 'full', schemaSources: sources };
  }
  return { schemaCompleteness: 'none', schemaSources: sources };
}

/**
 * Build explicit non-secret authHints for the IR so cold extraction clearly explains
 * why auth wasn't captured and what to do next instead of emitting an ambiguous "{}".
 */
export function buildAuthHints({ session = null, staticAuthHints = null, explicitAuthHints = null, reason = '' } = {}) {
  const staticHeaders = [...new Set((staticAuthHints?.detectedHeaders || []).map((h) => String(h || '').trim().toLowerCase()).filter(Boolean))];
  const hiddenFormTokens = [
    ...new Set((Array.isArray(session?.hiddenFormTokens) ? session.hiddenFormTokens : []).map((k) => String(k || '').trim()).filter(Boolean))
  ];
  const queryTokenKeys = [
    ...new Set(
      (session?.queryTokens && typeof session.queryTokens === 'object' ? Object.keys(session.queryTokens) : [])
        .map((k) => String(k || '').trim())
        .filter(Boolean)
    )
  ];
  const detectedTokenKeys = [
    ...new Set([
      ...(staticAuthHints?.detectedTokenKeys || []),
      ...hiddenFormTokens,
      ...queryTokenKeys
    ])
  ];
  const usesCredentials = Boolean(staticAuthHints?.usesCredentials);
  const detectedStaticSchemes = [
    ...(usesCredentials ? ['cookie'] : []),
    ...staticHeaders
  ];

  const hasCapturedSession = Boolean(
    session &&
      ((Array.isArray(session.cookies) && session.cookies.length > 0) ||
        session.bearerToken ||
        session.csrfToken ||
        session.principal ||
        (session.extraHeaders && Object.keys(session.extraHeaders).length > 0) ||
        queryTokenKeys.length > 0)
  );

  // Live captured session ALWAYS overrides a stale explicitAuthHints ({ authCaptured: false }) inherited from a prior cold scan!
  if (hasCapturedSession) {
    const schemes = [];
    if (session.cookies?.length) schemes.push('cookie');
    if (session.bearerToken) schemes.push('bearer');
    if (session.csrfToken) schemes.push('csrf');
    if (session.extraHeaders) {
      for (const h of Object.keys(session.extraHeaders)) schemes.push(h.toLowerCase());
    }
    if (queryTokenKeys.length > 0) {
      schemes.push('query-token');
    }
    const detectedHeaders = [
      ...new Set([
        ...staticHeaders,
        ...Object.keys(session.extraHeaders || {}).map((h) => h.toLowerCase()),
        ...(session.csrfToken && session.csrfHeaderName ? [session.csrfHeaderName.toLowerCase()] : [])
      ])
    ];
    return {
      authCaptured: true,
      schemes: [...new Set(schemes)],
      cookieNames: (session.cookies || []).map((c) => c.name),
      headerNames: [
        ...(session.csrfHeaderName ? [session.csrfHeaderName] : []),
        ...Object.keys(session.extraHeaders || {})
      ],
      detectedHeaders,
      hasBearerToken: Boolean(session.bearerToken),
      hasCsrfToken: Boolean(session.csrfToken),
      detectedStaticSchemes,
      detectedTokenKeys: detectedTokenKeys.length > 0 ? detectedTokenKeys : undefined,
      hiddenFormTokens: hiddenFormTokens.length > 0 ? hiddenFormTokens : undefined,
      queryTokenKeys: queryTokenKeys.length > 0 ? queryTokenKeys : undefined
    };
  }

  if (explicitAuthHints && typeof explicitAuthHints === 'object' && typeof explicitAuthHints.authCaptured === 'boolean') {
    return explicitAuthHints;
  }

  return {
    authCaptured: false,
    reason:
      reason ||
      'No authenticated browser session was captured (cold static extraction only). This does NOT imply the target requires no authentication.',
    detectedHeaders: staticHeaders,
    detectedStaticSchemes,
    detectedTokenKeys: detectedTokenKeys.length > 0 ? detectedTokenKeys : undefined,
    hiddenFormTokens: hiddenFormTokens.length > 0 ? hiddenFormTokens : undefined,
    usesCredentials,
    nextSteps: [
      'Capture a live session interactively: webgraft connect <url> --headed --verify',
      'Or attach to an already logged-in Chrome (port 9222): webgraft connect <url> --attach 9222 --verify',
      'Run webgraft verify after login to probe READ endpoints and map role-scoped RBAC boundaries'
    ]
  };
}

function aggregateApiBaseUrls(explicitBaseUrls = [], capabilities = [], unresolved = [], prefixHints = []) {
  const out = [];
  const seen = new Set();
  const add = (val) => {
    if (!val || typeof val !== 'string') return;
    const clean = val.trim().replace(/\/+$/, '');
    if (!clean || clean === '/' || seen.has(clean)) return;
    seen.add(clean);
    out.push(clean);
  };

  // 1. Explicit origins & baseURLs first (preserves http(s):// origins for resolveApiOrigin)
  for (const b of explicitBaseUrls || []) add(b);
  for (const ph of prefixHints || []) {
    if (!ph.dynamic && ph.prefix) add(ph.prefix);
  }

  // 2. Infer multi-gateway / API path prefixes from extracted capability paths
  const prefixPatterns = [
    /^(\/(?:api|rest|rpc|trpc|open-?api)(?:\/v\d+)?)(?=\/)/i,
    /^(\/[a-zA-Z0-9_-]+\/gateway(?:\/v\d+)?)(?=\/)/i,
    /^(\/gateway(?:\/v\d+)?)(?=\/)/i,
    /^(\/[a-zA-Z0-9_-]+\/api(?:\/v\d+)?)(?=\/)/i,
    /^(\/v\d+)(?=\/)/i
  ];

  const allPaths = [
    ...(capabilities || []).map((c) => c.pathTemplate),
    ...(unresolved || []).map((u) => u.rawPath)
  ].filter(Boolean);

  for (const p of allPaths) {
    for (const re of prefixPatterns) {
      const m = p.match(re);
      if (m) {
        add(m[1]);
        break;
      }
    }
  }

  return out;
}

function escapeRegexLiteral(str) {
  return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function escapeSegmentWithParams(seg) {
  return String(seg || '')
    .split(/(:[a-zA-Z_][a-zA-Z0-9_]*)/g)
    .map((part) => (part.startsWith(':') ? '[^/]+' : escapeRegexLiteral(part)))
    .join('');
}

/** @type {Map<string, RegExp>} */
const PREFIX_MATCH_RE_CACHE = new Map();
/** @type {Map<string, RegExp>} */
const PREFIX_EXTRACT_RE_CACHE = new Map();
const MAX_PREFIX_RE_CACHE = 512;

function getPrefixMatchRegex(tpl) {
  let re = PREFIX_MATCH_RE_CACHE.get(tpl);
  if (!re) {
    const pattern =
      '^' +
      tpl
        .split('/')
        .map((seg) => escapeSegmentWithParams(seg))
        .join('/') +
      '$';
    re = new RegExp(pattern);
    if (PREFIX_MATCH_RE_CACHE.size >= MAX_PREFIX_RE_CACHE) PREFIX_MATCH_RE_CACHE.clear();
    PREFIX_MATCH_RE_CACHE.set(tpl, re);
  }
  return re;
}

function getPrefixExtractRegex(tpl) {
  let re = PREFIX_EXTRACT_RE_CACHE.get(tpl);
  if (!re) {
    const pattern =
      '^(' +
      tpl
        .split('/')
        .map((seg) => escapeSegmentWithParams(seg))
        .join('/') +
      ')(?=\\/|$)';
    re = new RegExp(pattern);
    if (PREFIX_EXTRACT_RE_CACHE.size >= MAX_PREFIX_RE_CACHE) PREFIX_EXTRACT_RE_CACHE.clear();
    PREFIX_EXTRACT_RE_CACHE.set(tpl, re);
  }
  return re;
}

function prefixTemplateMatchesConcrete(prefixTemplate, concretePrefix) {
  const tpl = String(prefixTemplate || '').replace(/\/+$/, '');
  const conc = String(concretePrefix || '').replace(/\/+$/, '');
  if (!tpl || !conc) return false;
  if (tpl === conc) return true;
  if (!tpl.includes(':')) return false;
  return getPrefixMatchRegex(tpl).test(conc);
}

function extractMatchingPrefixFromPath(prefixTemplate, concretePath) {
  const tpl = String(prefixTemplate || '').replace(/\/+$/, '');
  const conc = String(concretePath || '');
  if (!tpl || !conc || !tpl.includes(':')) return '';
  const m = conc.match(getPrefixExtractRegex(tpl));
  return m ? m[1] : '';
}

export function computeEvidenceTier(cap, { authCaptured = false } = {}) {
  const ev = new Set(cap?.evidence || []);
  if (cap?.readiness === 'FORBIDDEN' || cap?.access?.source === 'runtime-403' || cap?.access?.source === 'read-probe-403') {
    return 'pruned_403';
  }
  if (ev.has('runtime') || ev.has('har')) {
    return 'runtime_verified';
  }
  if (authCaptured && cap?.readiness === 'VERIFIED_READY') {
    return 'authenticated_reachable';
  }
  return 'discovered';
}

const GENERIC_NON_SYSTEM_SEGMENTS = new Set([
  'api', 'v1', 'v2', 'v3', 'rest', 'rpc', 'trpc', 'graphql', 'gql', 'gateway', 'open', 'openapi', 'public', 'common', 'auth', 'static', 'assets'
]);

export function inferSystemKeyInfo(pathTemplate = '', { origin = '', systems = [], resolvedFromUnresolved = null } = {}) {
  const cleanPath = String(pathTemplate || '').split('?')[0];
  const systemCodes = (systems || [])
    .map((s) => String(s?.code || '').trim().toLowerCase())
    .filter(Boolean);
  const systemCodeSet = new Set(systemCodes);
  const candidates = [];
  const prefixCandidates = [];

  const addSys = (raw) => {
    const k = String(raw || '').trim().toLowerCase();
    if (!k || GENERIC_NON_SYSTEM_SEGMENTS.has(k) || k.startsWith(':')) return;
    if (!candidates.includes(k)) candidates.push(k);
  };
  const addPrefix = (raw) => {
    const p = String(raw || '').trim();
    if (!p || prefixCandidates.includes(p)) return;
    prefixCandidates.push(p);
  };

  if (resolvedFromUnresolved?.learnedPrefix) {
    addPrefix(resolvedFromUnresolved.learnedPrefix);
  }

  // 1. /{systemKey}-proxy/...
  const proxyMatch = cleanPath.match(/^\/([a-zA-Z0-9_-]+)-proxy(?=\/|$)/i);
  if (proxyMatch) {
    addSys(proxyMatch[1]);
    addPrefix(`/${proxyMatch[1]}-proxy`);
  }

  // 2. /{systemKey}/gateway/... or /gateway/{systemKey}/... or /{systemKey}/api/...
  const segs = cleanPath.split('/').filter(Boolean);
  if (segs.length >= 2) {
    if (segs[0].toLowerCase() === 'gateway' && !segs[1].startsWith(':')) {
      addSys(segs[1]);
      addPrefix(`/gateway/${segs[1]}`);
    } else if (/^(?:gateway|api)$/i.test(segs[1]) && !GENERIC_NON_SYSTEM_SEGMENTS.has(segs[0].toLowerCase())) {
      addSys(segs[0]);
      addPrefix(`/${segs[0]}`);
    } else if (systemCodeSet.has(segs[0].toLowerCase())) {
      addSys(segs[0]);
      addPrefix(`/${segs[0]}`);
    }
  }

  // 3. Subdomain host hint matching known principal systems (e.g. test-space.internal -> space)
  if (origin && systemCodes.length > 0) {
    try {
      const host = new URL(origin).hostname.toLowerCase();
      const firstLabel = host.split('.')[0] || '';
      const tokens = firstLabel.split(/[-_]+/).filter(Boolean);
      for (const tok of tokens) {
        if (systemCodeSet.has(tok)) addSys(tok);
      }
    } catch {
      // ignore
    }
  }

  return {
    systemKeyHint: candidates[0] || undefined,
    systemKeyCandidates: candidates.length > 0 ? candidates : undefined,
    prefixCandidates: prefixCandidates.length > 0 ? prefixCandidates : undefined
  };
}

function expandPrefixCandidatesForUnresolved(prefixTemplate = '', { systems = [], observedProxyPrefixes = [], baseList = [] } = {}) {
  const out = [];
  const sysCandidates = [];
  const add = (p) => {
    const clean = String(p || '').trim();
    if (clean && !out.includes(clean)) out.push(clean);
  };
  const addSys = (s) => {
    const clean = String(s || '').trim().toLowerCase();
    if (clean && !sysCandidates.includes(clean)) sysCandidates.push(clean);
  };

  const tpl = String(prefixTemplate || '').trim();
  if (tpl) add(tpl);

  // If template has :param (e.g. `/:systemKey-proxy` or `/:param0`), expand concrete candidates from principal.systems[] & observed proxies
  if (tpl && tpl.includes(':')) {
    const systemCodes = (systems || []).map((s) => String(s?.code || '').trim()).filter(Boolean);
    const hasProxySuffix = /-proxy(?:\/|$)/i.test(tpl);
    for (const code of systemCodes.slice(0, 30)) {
      addSys(code);
      const expanded = tpl.replace(/:[a-zA-Z_][a-zA-Z0-9_]*/, code);
      add(expanded.startsWith('/') ? expanded : `/${expanded}`);
      if (!hasProxySuffix) {
        add(`/${code}-proxy`);
      }
    }
    for (const obs of observedProxyPrefixes) {
      if (prefixTemplateMatchesConcrete(tpl, obs) || isBareSingleWildcardPrefix(tpl)) {
        add(obs);
        const pm = obs.match(/^\/([a-zA-Z0-9_-]+)-proxy$/i);
        if (pm) addSys(pm[1]);
      }
    }
  }

  for (const b of baseList || []) add(b);
  return { prefixCandidates: out, systemKeyCandidates: sysCandidates };
}

function extractAnchoredPrefixAnchor(rawPath = '') {
  const clean = String(rawPath || '').split('?')[0];
  const m =
    clean.match(/^(\/(?:api|gateway|rest|rpc|trpc|open-?api)(?:\/v\d+)?)(?=\/)/i) ||
    clean.match(/^(\/v\d+)(?=\/)/i);
  return m ? m[1] : '';
}

function isBareSingleWildcardPrefix(prefixTemplate = '') {
  return /^\/?:[a-zA-Z_][a-zA-Z0-9_]*$/.test(String(prefixTemplate || '').trim());
}

function normalizeContentType(raw) {
  if (!raw || typeof raw !== 'string') return '';
  const lower = raw.toLowerCase().split(';')[0].trim();
  if (lower === 'application/x-www-form-urlencoded') return 'application/x-www-form-urlencoded';
  if (lower === 'multipart/form-data') return 'multipart/form-data';
  if (lower === 'application/json' || lower.endsWith('+json')) return 'application/json';
  if (lower === 'text/plain') return 'text/plain';
  return '';
}

/**
 * Merge raw capability candidates from bundle AST, source repo, OpenAPI, and runtime capture
 * into a unified, deduplicated Capability Graph IR (including unresolved dynamic-prefix queue
 * and automatic runtime resolution when live traffic reveals concrete prefixes).
 * @param {any[]} candidates
 * @param {Record<string, any>} [meta]
 * @returns {Record<string, any>}
 */
export function mergeCapabilities(candidates, meta = {}) {
  const byKey = new Map();
  const unresolvedByKey = new Map();

  const prefixHints = Array.isArray(meta.prefixHints) ? meta.prefixHints : [];
  const dynamicPrefixHints = prefixHints.filter((h) => h.dynamic);
  const staticPathWrappers = prefixHints.filter((h) => !h.dynamic && h.paramKey === 'path');
  const dynamicPathWrappers = dynamicPrefixHints.filter((h) => h.paramKey === 'path');
  const explicitBaseUrls = Array.isArray(meta.apiBaseUrls) ? meta.apiBaseUrls : [];
  const explicitResolvedPrefixes =
    meta.resolvedPrefixes && typeof meta.resolvedPrefixes === 'object' ? { ...meta.resolvedPrefixes } : {};

  function pushUnresolved(item) {
    const method = normalizeMethod(item.method) || 'GET';
    const rawWithQs = String(item.rawPath || item.url || item.pathTemplate || '').trim();
    if (!rawWithQs) return;

    // Extract inline query params if present
    let cleanRawPath = rawWithQs;
    const inlineQueryParams = {};
    const qIdx = rawWithQs.indexOf('?');
    if (qIdx !== -1) {
      const qs = rawWithQs.slice(qIdx + 1);
      for (const pair of qs.split('&')) {
        const eqIdx = pair.indexOf('=');
        const k = (eqIdx === -1 ? pair : pair.slice(0, eqIdx)).trim();
        const v = eqIdx === -1 ? '' : pair.slice(eqIdx + 1).trim();
        if (k && !k.includes('${') && !k.includes(':')) {
          inlineQueryParams[k] = { type: 'string', required: false, example: v ? sanitizeExampleValue(k, v) : undefined };
        }
      }
      cleanRawPath = rawWithQs.slice(0, qIdx);
    }

    const templateNoQs = String(item.pathTemplate || cleanRawPath).split('?')[0];
    const itemOrigin = typeof item.origin === 'string' && /^https?:\/\//i.test(item.origin) ? item.origin : '';
    const dedupeKey = `${itemOrigin}|${method} ${templateNoQs} ${item.prefixTemplate || ''}`;
    const queryParams = mergeParamMaps(inlineQueryParams, item.queryParams || {});
    const bodyParams = mergeParamMaps({}, item.bodyParams || {});
    const incomingSources = [
      ...(Array.isArray(item.sources) ? item.sources : []),
      ...(item.sourceFile ? [item.sourceFile] : [])
    ].filter(Boolean);
    const evidence = new Set(item.evidence || ['bundle']);
    const schemaSources = [...new Set(item.schemaSources || [])];
    const safetyInfo = classifySafetyDetailed({
      method,
      pathTemplate: cleanRawPath,
      symbolName: item.symbolName || '',
      operationName: item.operationName || '',
      evidence: [...evidence]
    });
    const confInfo = computeConfidenceDetailed(evidence, {
      extractionKind: item.extractionKind || 'object-literal',
      methodExplicit: Boolean(item.methodExplicit),
      hasParams: Object.keys(queryParams).length > 0 || Object.keys(bodyParams).length > 0,
      safetyConflict: safetyInfo.safetyConflict,
      unresolvedPrefix: true
    });
    const candidatePrefixes = [
      ...new Set([
        ...(item.prefixTemplate ? [item.prefixTemplate] : []),
        ...dynamicPrefixHints.map((h) => h.prefix),
        ...explicitBaseUrls
      ])
    ];

    const existing = unresolvedByKey.get(dedupeKey);
    if (!existing) {
      const entry = {
        method,
        rawPath: cleanRawPath,
        pathTemplate: templateNoQs,
        prefixTemplate: item.prefixTemplate || undefined,
        origin: typeof item.origin === 'string' && /^https?:\/\//i.test(item.origin) ? item.origin : undefined,
        systemKeyHint: item.systemKeyHint || undefined,
        unresolvedPrefix: true,
        expr: item.expr || templateNoQs,
        chunk: item.chunk || item.sourceFile || undefined,
        span: item.span || undefined,
        reason: item.reason || 'Request prefix could not be statically resolved',
        candidatePrefixes,
        prefixCandidates: candidatePrefixes,
        symbolName: item.symbolName || undefined,
        safety: safetyInfo.safety,
        safetyConflict: safetyInfo.safetyConflict,
        safetyNeedsReview: safetyInfo.safetyNeedsReview,
        safetyAxes: safetyInfo.safetyAxes,
        safetyEvidence: safetyInfo.safetyEvidence,
        queryParams,
        bodyParams,
        evidence: [...evidence],
        extractionKind: item.extractionKind || 'object-literal',
        sources: [...new Set(incomingSources)],
        confidence: confInfo.confidence,
        confidenceEvidence: confInfo.confidenceEvidence,
        schemaSources
      };
      entry.schemaCompleteness = computeSchemaCompleteness(entry).schemaCompleteness;
      unresolvedByKey.set(dedupeKey, entry);
    } else {
      existing.queryParams = mergeParamMaps(existing.queryParams, queryParams);
      existing.bodyParams = mergeParamMaps(existing.bodyParams, bodyParams);
      for (const s of incomingSources) {
        if (!existing.sources.includes(s)) existing.sources.push(s);
      }
      if (!existing.expr && item.expr) existing.expr = item.expr;
      if (!existing.chunk && (item.chunk || item.sourceFile)) existing.chunk = item.chunk || item.sourceFile;
      if (!existing.span && item.span) existing.span = item.span;
      existing.candidatePrefixes = [...new Set([...existing.candidatePrefixes, ...candidatePrefixes])];
      existing.prefixCandidates = existing.candidatePrefixes;
    }
  }

  for (const u of meta.unresolved || []) {
    pushUnresolved(u);
  }

  // Pre-pass: detect non-.do paths where the same (host, method, path) carries >=2 distinct RPC action values
  let defaultOriginPre = '';
  if (meta.baseUrl) {
    try {
      defaultOriginPre = new URL(meta.baseUrl).origin;
    } catch {
      defaultOriginPre = '';
    }
  }
  const rpcActionBuckets = new Map();
  for (const cand of candidates || []) {
    if (cand.unresolvedPrefix || cand.operationName) continue;
    const m = normalizeMethod(cand.method);
    if (!m) continue;
    const n = normalizeUrlTemplate(cand.pathTemplate || cand.url || '', cand.baseUrl || '');
    if (!n) continue;
    const qp = mergeParamMaps(n.inlineQueryParams, cand.queryParams || {});
    const bp = cand.bodyParams || {};
    const hit = extractValidRpcActionFromMap(qp, 'query') || extractValidRpcActionFromMap(bp, 'body');
    if (!hit) continue;
    const cOrigin = n.origin || (typeof cand.origin === 'string' && /^https?:\/\//i.test(cand.origin) ? cand.origin : '');
    let kHost = '';
    if (cOrigin && defaultOriginPre && cOrigin !== defaultOriginPre) {
      try { kHost = new URL(cOrigin).host; } catch {}
    }
    const baseSig = canonicalEndpointKey(m, n.pathTemplate, '', kHost);
    if (!rpcActionBuckets.has(baseSig)) rpcActionBuckets.set(baseSig, new Set());
    rpcActionBuckets.get(baseSig).add(hit.actionKey);
  }
  const multiActionRpcBaseKeys = new Set(
    [...rpcActionBuckets.entries()].filter(([, set]) => set.size >= 2).map(([k]) => k)
  );

  for (const cand of candidates || []) {
    if (cand.unresolvedPrefix) {
      pushUnresolved(cand);
      continue;
    }

    const method = normalizeMethod(cand.method);
    if (!method) continue;

    // Cross-chunk prefix resolution for relative object-literal { path: '/resource-ql' } candidates
    let effectiveBaseUrl = cand.baseUrl || '';
    const rawCandidateUrl = cand.pathTemplate || cand.url || '';
    if (cand.urlKey === 'path' && !effectiveBaseUrl && !KNOWN_API_PREFIX_RE.test(rawCandidateUrl)) {
      if (dynamicPathWrappers.length > 0) {
        const dyn = dynamicPathWrappers[0];
        const cleanTail = rawCandidateUrl.startsWith('/') ? rawCandidateUrl : `/${rawCandidateUrl}`;
        pushUnresolved({
          ...cand,
          rawPath: cleanTail,
          pathTemplate: `${dyn.prefix.replace(/\/+$/, '')}${cleanTail}`,
          prefixTemplate: dyn.prefix,
          unresolvedPrefix: true,
          reason: `Relative object-literal path matched cross-chunk dynamic wrapper prefix "${dyn.prefix}"`
        });
        continue;
      }
      if (staticPathWrappers.length === 1 && dynamicPrefixHints.length === 0) {
        effectiveBaseUrl = staticPathWrappers[0].prefix;
      } else if (dynamicPrefixHints.length > 0 || explicitBaseUrls.length > 1) {
        pushUnresolved({
          ...cand,
          rawPath: rawCandidateUrl,
          pathTemplate: rawCandidateUrl,
          unresolvedPrefix: true,
          reason: 'Relative object-literal path prefix is ambiguous across multiple/dynamic base URLs'
        });
        continue;
      }
    }

    const norm = normalizeUrlTemplate(rawCandidateUrl, effectiveBaseUrl);
    if (!norm) continue;

    const operationName = cand.operationName || '';
    const candOrigin = norm.origin || (typeof cand.origin === 'string' && /^https?:\/\//i.test(cand.origin) ? cand.origin : '');
    let defaultOrigin = '';
    if (meta.baseUrl) {
      try {
        defaultOrigin = new URL(meta.baseUrl).origin;
      } catch {
        defaultOrigin = '';
      }
    }
    let keyHost = '';
    if (candOrigin && defaultOrigin && candOrigin !== defaultOrigin) {
      try {
        keyHost = new URL(candOrigin).host;
      } catch {
        keyHost = '';
      }
    }
    const queryParams = mergeParamMaps(norm.inlineQueryParams, cand.queryParams || {});
    const pathParams = {};
    for (const p of norm.pathParams) {
      pathParams[p] = { type: 'string', required: true, ...(cand.pathParams?.[p] || {}) };
    }

    const baseKeyNoAction = canonicalEndpointKey(method, norm.pathTemplate, '', keyHost);
    const rpcActionInfo = !operationName
      ? detectRpcActionParam({
          pathTemplate: norm.pathTemplate,
          queryParams,
          bodyParams: cand.bodyParams || {},
          explicitActionParam: cand.actionParam || null,
          forceRpc: multiActionRpcBaseKeys.has(baseKeyNoAction)
        })
      : null;
    const actionKey = rpcActionInfo?.actionKey || cand.actionKey || '';
    const actionParam = rpcActionInfo
      ? { in: rpcActionInfo.in, name: rpcActionInfo.name, value: rpcActionInfo.value }
      : cand.actionParam || undefined;
    const key = canonicalEndpointKey(method, norm.pathTemplate, operationName, keyHost, actionKey);
    const existing = byKey.get(key);

    const chooseBetterPath = (a, b) => {
      const score = (p) => {
        const named = (p.match(/:(?!param\d+)[a-zA-Z_][a-zA-Z0-9_]*/g) || []).length * 10;
        const generic = (p.match(/:param\d+/g) || []).length * 3;
        return named + generic;
      };
      return score(b) > score(a) ? b : a;
    };

    const incomingSchemaSources = new Set(cand.schemaSources || []);
    if (
      (cand.evidence || []).includes('openapi') &&
      (!Array.isArray(cand.schemaSources) || cand.schemaSources.length > 0)
    ) {
      incomingSchemaSources.add('openapi');
    }
    if ((cand.evidence || []).includes('runtime') && (Object.keys(cand.bodyParams || {}).length > 0 || Object.keys(cand.queryParams || {}).length > 0)) {
      incomingSchemaSources.add('runtime');
    }

    if (!existing) {
      const evidence = new Set(cand.evidence || []);
      const symbolName = cand.symbolName || '';
      const safetyInfo = classifySafetyDetailed({
        method,
        pathTemplate: norm.pathTemplate,
        symbolName,
        operationName,
        actionKey,
        graphqlType: cand.graphqlType || '',
        evidence: [...evidence],
        span: cand.span
      });
      const extractionKind =
        cand.extractionKind ||
        (evidence.has('openapi') ? 'openapi' : evidence.has('runtime') ? 'runtime' : 'wrapper-call');
      const methodExplicit = cand.methodExplicit !== undefined ? Boolean(cand.methodExplicit) : true;
      const bodyParams = mergeParamMaps({}, cand.bodyParams || {});
      const incomingCapSources = [
        ...(Array.isArray(cand.sources) ? cand.sources : []),
        ...(cand.sourceFile ? [cand.sourceFile] : [])
      ].filter(Boolean);
      const hasParams =
        Object.keys(pathParams).length > 0 || Object.keys(queryParams).length > 0 || Object.keys(bodyParams).length > 0;
      const confInfo = computeConfidenceDetailed(evidence, {
        extractionKind,
        methodExplicit,
        hasParams,
        safetyConflict: safetyInfo.safetyConflict
      });

      const capObj = {
        id: generateCapabilityId({
          method,
          pathTemplate: norm.pathTemplate,
          symbolName,
          operationName,
          actionKey
        }),
        canonicalKey: key,
        method,
        pathTemplate: norm.pathTemplate,
        origin: norm.origin || (typeof cand.origin === 'string' && /^https?:\/\//i.test(cand.origin) ? cand.origin : undefined),
        contentType: normalizeContentType(cand.contentType) || undefined,
        responseContentType: normalizeContentType(cand.responseContentType) || (typeof cand.responseContentType === 'string' && cand.responseContentType ? cand.responseContentType.split(';')[0].trim().toLowerCase() : undefined),
        signingHeaders: Array.isArray(cand.signingHeaders) && cand.signingHeaders.length > 0 ? [...new Set(cand.signingHeaders)] : undefined,
        requiresBrowserContext: Boolean(cand.requiresBrowserContext) || undefined,
        protocol: operationName ? 'graphql' : actionKey ? 'rpc' : 'http',
        operationName: operationName || undefined,
        actionKey: actionKey || undefined,
        actionParam,
        graphqlType: cand.graphqlType || undefined,
        graphqlQuery: cand.graphqlQuery || undefined,
        safety: safetyInfo.safety,
        safetyConflict: safetyInfo.safetyConflict,
        safetyNeedsReview: safetyInfo.safetyNeedsReview,
        safetyAxes: safetyInfo.safetyAxes,
        safetyEvidence: safetyInfo.safetyEvidence,
        mode: cand.mode || 'pure-http',
        symbolName: symbolName || undefined,
        description: cand.description || '',
        requiresCsrf: Boolean(cand.requiresCsrf),
        pathParams,
        queryParams,
        bodyParams,
        headers: cand.headers ? { ...cand.headers } : {},
        evidence: [...evidence],
        extractionKind,
        methodExplicit,
        sources: [...new Set(incomingCapSources)],
        confidence: confInfo.confidence,
        confidenceEvidence: confInfo.confidenceEvidence,
        schemaSources: [...incomingSchemaSources],
        readiness: cand.readiness || undefined,
        access: cand.access || undefined,
        span: cand.span || undefined,
        systemKeyHint: cand.systemKeyHint || undefined,
        resolvedFromUnresolved: cand.resolvedFromUnresolved || undefined,
        paramAliases: cand.paramAliases ? { ...cand.paramAliases } : undefined,
        pageClientHook: cand.pageClientHook || undefined,
        sampleResponse: cand.sampleResponse || undefined
      };
      capObj.schemaCompleteness = computeSchemaCompleteness(capObj).schemaCompleteness;
      byKey.set(key, capObj);
    } else {
      const evidence = new Set([...existing.evidence, ...(cand.evidence || [])]);
      existing.pathTemplate = chooseBetterPath(existing.pathTemplate, norm.pathTemplate);
      if (cand.readiness && (!existing.readiness || cand.readiness === 'FORBIDDEN' || (cand.evidence || []).includes('runtime'))) {
        existing.readiness = cand.readiness;
      }
      if (cand.access && (!existing.access || cand.access.source === 'runtime-403' || cand.access.source === 'read-probe-403')) {
        existing.access = cand.access;
      }
      if (cand.span && !existing.span) existing.span = cand.span;
      if (cand.systemKeyHint && !existing.systemKeyHint) {
        existing.systemKeyHint = cand.systemKeyHint;
      }
      if (!existing.origin && (norm.origin || cand.origin)) {
        const maybeOrigin = norm.origin || cand.origin;
        if (typeof maybeOrigin === 'string' && /^https?:\/\//i.test(maybeOrigin)) existing.origin = maybeOrigin;
      }
      const incomingCt = normalizeContentType(cand.contentType);
      if (incomingCt && (!existing.contentType || (cand.evidence || []).includes('runtime') || incomingCt !== 'application/json')) {
        existing.contentType = incomingCt;
      }
      const incomingRespCt =
        normalizeContentType(cand.responseContentType) ||
        (typeof cand.responseContentType === 'string' && cand.responseContentType
          ? cand.responseContentType.split(';')[0].trim().toLowerCase()
          : '');
      if (incomingRespCt && (!existing.responseContentType || (cand.evidence || []).includes('runtime'))) {
        existing.responseContentType = incomingRespCt;
      }
      if (Array.isArray(cand.signingHeaders) && cand.signingHeaders.length > 0) {
        existing.signingHeaders = [...new Set([...(existing.signingHeaders || []), ...cand.signingHeaders])];
      }
      if (cand.requiresBrowserContext) {
        existing.requiresBrowserContext = true;
      }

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
          operationName: existing.operationName || '',
          actionKey: existing.actionKey || ''
        });
      }
      if (actionKey && !existing.actionKey) {
        existing.actionKey = actionKey;
        existing.protocol = existing.operationName ? 'graphql' : 'rpc';
      }
      if (actionParam && !existing.actionParam) {
        existing.actionParam = actionParam;
      }
      if (cand.sampleResponse && (!existing.sampleResponse || (!existing.sampleResponse.dataKeys && cand.sampleResponse.dataKeys))) {
        existing.sampleResponse = cand.sampleResponse;
      }
      for (const s of [...(Array.isArray(cand.sources) ? cand.sources : []), ...(cand.sourceFile ? [cand.sourceFile] : [])]) {
        if (s && !existing.sources.includes(s)) existing.sources.push(s);
      }
      if (cand.resolvedFromUnresolved && !existing.resolvedFromUnresolved) {
        existing.resolvedFromUnresolved = cand.resolvedFromUnresolved;
      }
      if (cand.paramAliases) {
        existing.paramAliases = { ...(existing.paramAliases || {}), ...cand.paramAliases };
      }
      if (cand.pageClientHook && !existing.pageClientHook) {
        existing.pageClientHook = cand.pageClientHook;
      }
      existing.evidence = [...evidence];
      existing.extractionKind = pickStrongerExtractionKind(existing.extractionKind, cand.extractionKind);
      existing.methodExplicit = Boolean(existing.methodExplicit || cand.methodExplicit);
      existing.schemaSources = [...new Set([...(existing.schemaSources || []), ...incomingSchemaSources])];

      const safetyInfo = classifySafetyDetailed({
        method: existing.method,
        pathTemplate: existing.pathTemplate,
        symbolName: existing.symbolName || '',
        operationName: existing.operationName || '',
        actionKey: existing.actionKey || '',
        graphqlType: existing.graphqlType || '',
        evidence: existing.evidence,
        span: existing.span || cand.span || undefined
      });
      existing.safety = safetyInfo.safety;
      existing.safetyConflict = safetyInfo.safetyConflict;
      existing.safetyNeedsReview = safetyInfo.safetyNeedsReview;
      existing.safetyAxes = safetyInfo.safetyAxes;
      existing.safetyEvidence = safetyInfo.safetyEvidence;

      const hasParams =
        Object.keys(existing.pathParams).length > 0 ||
        Object.keys(existing.queryParams).length > 0 ||
        Object.keys(existing.bodyParams).length > 0;
      const confInfo = computeConfidenceDetailed(evidence, {
        extractionKind: existing.extractionKind,
        methodExplicit: existing.methodExplicit,
        hasParams,
        safetyConflict: existing.safetyConflict
      });
      existing.confidence = confInfo.confidence;
      existing.confidenceEvidence = confInfo.confidenceEvidence;
      existing.schemaCompleteness = computeSchemaCompleteness(existing).schemaCompleteness;
    }
  }

  // Runtime Unresolved-Prefix Resolution Closure:
  // 1) Directly reconcile unresolved entries against concrete runtime-captured endpoints sharing the exact suffix.
  // 2) Cascade learned concrete prefixes across sibling unresolved entries sharing the same dynamic prefixTemplate.
  const learnedPrefixMap = new Map(Object.entries(explicitResolvedPrefixes));
  const learnedPrefixByOrigin = new Map(); // `${origin}|${prefixTemplate}` -> concretePrefix
  const runtimeCaps = [...byKey.values()].filter((c) => (c.evidence || []).includes('runtime'));
  let defaultOriginForUnres = '';
  if (meta.baseUrl) {
    try {
      defaultOriginForUnres = new URL(meta.baseUrl).origin;
    } catch {
      defaultOriginForUnres = '';
    }
  }
  const sameOriginScope = (aOrigin, bOrigin) => {
    const a = aOrigin || defaultOriginForUnres || '';
    const b = bOrigin || defaultOriginForUnres || '';
    return !a || !b || a === b;
  };

  // Pre-index runtimeCaps by `(method, lastPathSegment)` for O(1) suffix lookup in Pass 1!
  /** @type {Map<string, any[]>} */
  const runtimeByMethodTail = new Map();
  for (let i = 0; i < runtimeCaps.length; i++) {
    const rc = runtimeCaps[i];
    const rcPath = String(rc.pathTemplate || '').replace(/\/+$/, '');
    const slash = rcPath.lastIndexOf('/');
    const tail = slash >= 0 ? rcPath.slice(slash + 1) : rcPath;
    const bucketKey = `${rc.method}|${tail}`;
    let bucket = runtimeByMethodTail.get(bucketKey);
    if (!bucket) {
      bucket = [];
      runtimeByMethodTail.set(bucketKey, bucket);
    }
    bucket.push(rc);
  }

  // Pass 1: Direct suffix match against runtime endpoints (origin-scoped to prevent cross-host contamination)
  for (const [uKey, uEntry] of [...unresolvedByKey.entries()]) {
    const cleanRaw = String(uEntry.rawPath || '').replace(/\/+$/, '');
    if (!cleanRaw || cleanRaw === '/') continue;

    const rawSlash = cleanRaw.lastIndexOf('/');
    const rawTail = rawSlash >= 0 ? cleanRaw.slice(rawSlash + 1) : cleanRaw;
    const candidateRcs = runtimeByMethodTail.get(`${uEntry.method}|${rawTail}`) || [];

    const matchedRuntime = candidateRcs.find((rc) => {
      if (!sameOriginScope(rc.origin, uEntry.origin)) return false;
      const rcPath = String(rc.pathTemplate || '').replace(/\/+$/, '');
      if (rcPath.length <= cleanRaw.length || !rcPath.endsWith(cleanRaw)) return false;
      const prefixPart = rcPath.slice(0, rcPath.length - cleanRaw.length);
      if (!prefixPart || !prefixPart.startsWith('/')) return false;
      if (uEntry.prefixTemplate && !prefixTemplateMatchesConcrete(uEntry.prefixTemplate, prefixPart)) {
        return false;
      }
      return true;
    });

    if (matchedRuntime) {
      const rcPath = String(matchedRuntime.pathTemplate || '').replace(/\/+$/, '');
      const learnedPrefix = rcPath.slice(0, rcPath.length - cleanRaw.length);
      if (uEntry.prefixTemplate) {
        const scopeOrigin = uEntry.origin || matchedRuntime.origin || defaultOriginForUnres || '';
        learnedPrefixByOrigin.set(`${scopeOrigin}|${uEntry.prefixTemplate}`, learnedPrefix);
        if (!uEntry.origin || uEntry.origin === defaultOriginForUnres) {
          learnedPrefixMap.set(uEntry.prefixTemplate, learnedPrefix);
        }
      }

      // Fuse static unresolved metadata (params, symbolName, sources, evidence) into the concrete runtime capability
      matchedRuntime.queryParams = mergeParamMaps(uEntry.queryParams || {}, matchedRuntime.queryParams || {});
      matchedRuntime.bodyParams = mergeParamMaps(uEntry.bodyParams || {}, matchedRuntime.bodyParams || {});
      matchedRuntime.evidence = [...new Set([...(matchedRuntime.evidence || []), ...(uEntry.evidence || [])])];
      matchedRuntime.sources = [...new Set([...(matchedRuntime.sources || []), ...(uEntry.sources || [])])];
      matchedRuntime.schemaSources = [...new Set([...(matchedRuntime.schemaSources || []), ...(uEntry.schemaSources || [])])];
      if (uEntry.symbolName && !matchedRuntime.symbolName) {
        matchedRuntime.symbolName = uEntry.symbolName;
        matchedRuntime.id = generateCapabilityId({
          method: matchedRuntime.method,
          pathTemplate: matchedRuntime.pathTemplate,
          symbolName: matchedRuntime.symbolName,
          operationName: matchedRuntime.operationName || '',
          actionKey: matchedRuntime.actionKey || ''
        });
      }
      const safetyInfo = classifySafetyDetailed({
        method: matchedRuntime.method,
        pathTemplate: matchedRuntime.pathTemplate,
        symbolName: matchedRuntime.symbolName || '',
        operationName: matchedRuntime.operationName || '',
        actionKey: matchedRuntime.actionKey || '',
        graphqlType: matchedRuntime.graphqlType || '',
        evidence: matchedRuntime.evidence,
        span: matchedRuntime.span || uEntry.span
      });
      matchedRuntime.safety = safetyInfo.safety;
      matchedRuntime.safetyConflict = safetyInfo.safetyConflict;
      matchedRuntime.safetyNeedsReview = safetyInfo.safetyNeedsReview;
      matchedRuntime.safetyAxes = safetyInfo.safetyAxes;
      matchedRuntime.safetyEvidence = safetyInfo.safetyEvidence;

      const hasParams =
        Object.keys(matchedRuntime.pathParams || {}).length > 0 ||
        Object.keys(matchedRuntime.queryParams || {}).length > 0 ||
        Object.keys(matchedRuntime.bodyParams || {}).length > 0;
      const confInfo = computeConfidenceDetailed(new Set(matchedRuntime.evidence), {
        extractionKind: matchedRuntime.extractionKind,
        methodExplicit: true,
        hasParams,
        safetyConflict: matchedRuntime.safetyConflict
      });
      matchedRuntime.confidence = confInfo.confidence;
      matchedRuntime.confidenceEvidence = confInfo.confidenceEvidence;
      matchedRuntime.schemaCompleteness = computeSchemaCompleteness(matchedRuntime).schemaCompleteness;
      matchedRuntime.resolvedFromUnresolved = {
        rawPath: uEntry.rawPath,
        prefixTemplate: uEntry.prefixTemplate || undefined,
        learnedPrefix,
        source: 'runtime-direct'
      };
      unresolvedByKey.delete(uKey);
    }
  }

  // Pass 1b: Learn dynamic prefixTemplate -> concretePrefix ONCE per unique template/anchor
  // (instead of scanning all runtimeCaps for every unresolved entry — eliminates O(N*U) regex storm!)
  const anchoredPrefixMap = new Map(); // `${prefixTemplate}|${anchor}` -> concretePrefix
  if (unresolvedByKey.size > 0 && runtimeCaps.length > 0) {
    /** @type {Map<string, Set<string>>} */
    const multiObservedAnchored = new Map();
    /** @type {Map<string, Set<string>>} */
    const multiObservedTpl = new Map();
    const evaluatedAnchoredKeys = new Set();
    const evaluatedTpls = new Set();

    for (const uEntry of unresolvedByKey.values()) {
      const tpl = uEntry.prefixTemplate;
      if (!tpl) continue;

      if (isBareSingleWildcardPrefix(tpl)) {
        const anchor = extractAnchoredPrefixAnchor(uEntry.rawPath);
        if (!anchor) continue;
        const mapKey = `${tpl}|${anchor}`;
        if (!evaluatedAnchoredKeys.has(mapKey)) {
          evaluatedAnchoredKeys.add(mapKey);
          if (!anchoredPrefixMap.has(mapKey)) {
            const normTpl = tpl.startsWith('/') ? tpl : `/${tpl}`;
            const anchoredTpl = `${normTpl}${anchor}`;
            const observed = new Set();
            for (let i = 0; i < runtimeCaps.length; i++) {
              const hit = extractMatchingPrefixFromPath(anchoredTpl, runtimeCaps[i].pathTemplate);
              if (hit && hit.endsWith(anchor) && hit.length > anchor.length) {
                const concreteSeg = hit.slice(0, hit.length - anchor.length);
                if (concreteSeg && concreteSeg !== '/') observed.add(concreteSeg);
              }
            }
            if (observed.size === 1) {
              anchoredPrefixMap.set(mapKey, [...observed][0]);
            } else if (observed.size > 1) {
              multiObservedAnchored.set(mapKey, observed);
            }
          }
        }
        const multi = multiObservedAnchored.get(mapKey);
        if (multi) {
          uEntry.candidatePrefixes = [...new Set([...(uEntry.candidatePrefixes || []), ...multi])];
        }
        continue;
      }

      if (learnedPrefixMap.has(tpl)) continue;
      if (!evaluatedTpls.has(tpl)) {
        evaluatedTpls.add(tpl);
        const observedPrefixes = new Set();
        for (let i = 0; i < runtimeCaps.length; i++) {
          const hit = extractMatchingPrefixFromPath(tpl, runtimeCaps[i].pathTemplate);
          if (hit) observedPrefixes.add(hit);
        }
        if (observedPrefixes.size === 1) {
          learnedPrefixMap.set(tpl, [...observedPrefixes][0]);
        } else if (observedPrefixes.size > 1) {
          multiObservedTpl.set(tpl, observedPrefixes);
        }
      }
      const multi = multiObservedTpl.get(tpl);
      if (multi) {
        uEntry.candidatePrefixes = [...new Set([...(uEntry.candidatePrefixes || []), ...multi])];
      }
    }
  }

  // Helper: resolve a dynamic prefixTemplate (e.g. "/:systemKey-proxy" or "/:env/api")
  // against explicit prefix mappings by exact key, variable name (e.g. {"systemKey":"space-proxy"} or {"systemKey":"space"}), or "*" wildcard.
  const ensureLeadingSlash = (p) => {
    const s = String(p || '').trim().replace(/\/+$/, '');
    if (!s) return '';
    if (/^https?:\/\//i.test(s)) return s;
    return s.startsWith('/') ? s : `/${s}`;
  };
  const resolveExplicitForTemplate = (tpl) => {
    if (tpl && explicitResolvedPrefixes[tpl]) {
      return ensureLeadingSlash(explicitResolvedPrefixes[tpl]);
    }
    if (tpl && tpl.includes(':')) {
      const m = tpl.match(/^\/:([a-zA-Z_][a-zA-Z0-9_]*)([^/]*)(.*)$/);
      if (m) {
        const [, varName, segSuffix, rest] = m;
        const mapped = explicitResolvedPrefixes[varName] || explicitResolvedPrefixes[`:${varName}`];
        if (mapped) {
          const cleanVal = String(mapped).trim().replace(/^\/+|\/+$/g, '');
          if (cleanVal) {
            if (segSuffix && cleanVal.toLowerCase().endsWith(segSuffix.toLowerCase())) {
              return ensureLeadingSlash(`${cleanVal}${rest}`);
            }
            return ensureLeadingSlash(`${cleanVal}${segSuffix}${rest}`);
          }
        }
      }
    }
    if (explicitResolvedPrefixes['*']) {
      return ensureLeadingSlash(explicitResolvedPrefixes['*']);
    }
    return '';
  };

  let defaultOriginForPass2 = '';
  if (meta.baseUrl) {
    try {
      defaultOriginForPass2 = new URL(meta.baseUrl).origin;
    } catch {
      defaultOriginForPass2 = '';
    }
  }

  // Pass 2: Cascade learned concrete prefixes across remaining sibling unresolved entries
  for (const [uKey, uEntry] of [...unresolvedByKey.entries()]) {
    const anchor = isBareSingleWildcardPrefix(uEntry.prefixTemplate)
      ? extractAnchoredPrefixAnchor(uEntry.rawPath)
      : '';
    const anchoredHit = anchor ? anchoredPrefixMap.get(`${uEntry.prefixTemplate}|${anchor}`) : '';
    const explicitHit = resolveExplicitForTemplate(uEntry.prefixTemplate);
    const scopeOrigin = uEntry.origin || defaultOriginForPass2 || '';
    const scopedHit = uEntry.prefixTemplate
      ? learnedPrefixByOrigin.get(`${scopeOrigin}|${uEntry.prefixTemplate}`) ||
        (!uEntry.origin || uEntry.origin === defaultOriginForPass2 ? learnedPrefixMap.get(uEntry.prefixTemplate) : '')
      : '';
    const learnedPrefix = ensureLeadingSlash(explicitHit || scopedHit || anchoredHit || '');
    if (!learnedPrefix) continue;
    if (anchoredHit && uEntry.prefixTemplate && !learnedPrefixMap.has(`${uEntry.prefixTemplate}${anchor}`)) {
      learnedPrefixMap.set(`${uEntry.prefixTemplate}${anchor}`, `${anchoredHit}${anchor}`);
    }

    const cleanRaw = uEntry.rawPath.startsWith('/') ? uEntry.rawPath : `/${uEntry.rawPath}`;
    const concreteUrl = `${learnedPrefix.replace(/\/+$/, '')}${cleanRaw}`;
    const norm = normalizeUrlTemplate(concreteUrl);
    if (!norm) continue;

    const uOrigin = norm.origin || (typeof uEntry.origin === 'string' && /^https?:\/\//i.test(uEntry.origin) ? uEntry.origin : '');
    let uKeyHost = '';
    if (uOrigin && defaultOriginForPass2 && uOrigin !== defaultOriginForPass2) {
      try {
        uKeyHost = new URL(uOrigin).host;
      } catch {
        uKeyHost = '';
      }
    }
    const key = canonicalEndpointKey(uEntry.method, norm.pathTemplate, '', uKeyHost);
    const existingCap = byKey.get(key);
    const sourceTag = explicitHit ? 'explicit-prefix' : 'runtime-prefix-cascade';

    if (existingCap) {
      existingCap.queryParams = mergeParamMaps(uEntry.queryParams || {}, existingCap.queryParams || {});
      existingCap.bodyParams = mergeParamMaps(uEntry.bodyParams || {}, existingCap.bodyParams || {});
      existingCap.evidence = [...new Set([...(existingCap.evidence || []), ...(uEntry.evidence || [])])];
      existingCap.sources = [...new Set([...(existingCap.sources || []), ...(uEntry.sources || [])])];
      existingCap.schemaSources = [...new Set([...(existingCap.schemaSources || []), ...(uEntry.schemaSources || [])])];
      if (!existingCap.span && uEntry.span) existingCap.span = uEntry.span;
      existingCap.schemaCompleteness = computeSchemaCompleteness(existingCap).schemaCompleteness;
      existingCap.resolvedFromUnresolved = {
        rawPath: uEntry.rawPath,
        prefixTemplate: uEntry.prefixTemplate || undefined,
        learnedPrefix,
        source: sourceTag
      };
    } else {
      const pathParams = {};
      for (const p of norm.pathParams) pathParams[p] = { type: 'string', required: true };
      const evidenceSet = new Set([...(uEntry.evidence || ['bundle']), ...(sourceTag === 'runtime-prefix-cascade' ? ['runtime-prefix'] : [])]);
      const safetyInfo = classifySafetyDetailed({
        method: uEntry.method,
        pathTemplate: norm.pathTemplate,
        symbolName: uEntry.symbolName || '',
        evidence: [...evidenceSet],
        span: uEntry.span
      });
      const hasParams =
        Object.keys(pathParams).length > 0 ||
        Object.keys(uEntry.queryParams || {}).length > 0 ||
        Object.keys(uEntry.bodyParams || {}).length > 0;
      const confInfo = computeConfidenceDetailed(evidenceSet, {
        extractionKind: uEntry.extractionKind || 'object-literal',
        methodExplicit: true,
        hasParams,
        safetyConflict: safetyInfo.safetyConflict
      });
      const promoted = {
        id: generateCapabilityId({
          method: uEntry.method,
          pathTemplate: norm.pathTemplate,
          symbolName: uEntry.symbolName || ''
        }),
        canonicalKey: key,
        method: uEntry.method,
        pathTemplate: norm.pathTemplate,
        origin: uOrigin || undefined,
        protocol: 'http',
        safety: safetyInfo.safety,
        safetyConflict: safetyInfo.safetyConflict,
        safetyNeedsReview: safetyInfo.safetyNeedsReview,
        safetyAxes: safetyInfo.safetyAxes,
        safetyEvidence: safetyInfo.safetyEvidence,
        mode: 'pure-http',
        symbolName: uEntry.symbolName || undefined,
        description: '',
        requiresCsrf: false,
        pathParams,
        queryParams: mergeParamMaps({}, uEntry.queryParams || {}),
        bodyParams: mergeParamMaps({}, uEntry.bodyParams || {}),
        headers: {},
        evidence: [...evidenceSet],
        extractionKind: uEntry.extractionKind || 'object-literal',
        methodExplicit: true,
        sources: [...(uEntry.sources || [])],
        confidence: confInfo.confidence,
        confidenceEvidence: confInfo.confidenceEvidence,
        schemaSources: [...(uEntry.schemaSources || [])],
        span: uEntry.span || undefined,
        systemKeyHint: uEntry.systemKeyHint || undefined,
        resolvedFromUnresolved: {
          rawPath: uEntry.rawPath,
          prefixTemplate: uEntry.prefixTemplate || undefined,
          learnedPrefix,
          source: sourceTag
        }
      };
      promoted.schemaCompleteness = computeSchemaCompleteness(promoted).schemaCompleteness;
      byKey.set(key, promoted);
    }
    unresolvedByKey.delete(uKey);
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

  const unresolved = [...unresolvedByKey.values()].sort((a, b) => a.rawPath.localeCompare(b.rawPath));
  const resolvedPrefixesObj = Object.fromEntries(learnedPrefixMap.entries());
  const aggregatedBaseUrls = aggregateApiBaseUrls(
    [...explicitBaseUrls, ...Object.values(resolvedPrefixesObj)],
    capabilities,
    unresolved,
    prefixHints
  );
  const authHints = buildAuthHints({
    session: meta.session || null,
    staticAuthHints: meta.staticAuthHints || null,
    explicitAuthHints: meta.authHints || null,
    reason: meta.authReason || ''
  });

  // Enrich every capability & unresolved entry with v0.6.0 Join Keys + 4-tier evidenceTier
  const principalSystems = meta.session?.principal?.systems || meta.systems || [];
  const observedProxyPrefixes = [
    ...new Set(
      capabilities
        .map((c) => {
          const pm = String(c.pathTemplate || '').match(/^(\/[a-zA-Z0-9_-]+-proxy)(?=\/|$)/i);
          return pm ? pm[1] : '';
        })
        .filter(Boolean)
    )
  ];

  const extractHost = (urlLike) => {
    try {
      return urlLike ? new URL(urlLike).host : undefined;
    } catch {
      return undefined;
    }
  };
  const defaultHost = extractHost(meta.baseUrl);

  for (const cap of capabilities) {
    if (!cap.safetyAxes) {
      const si = classifySafetyDetailed({
        method: cap.method,
        pathTemplate: cap.pathTemplate,
        symbolName: cap.symbolName || '',
        operationName: cap.operationName || '',
        actionKey: cap.actionKey || '',
        graphqlType: cap.graphqlType || '',
        evidence: cap.evidence || []
      });
      cap.safetyAxes = si.safetyAxes;
    }
    cap.evidenceTier = computeEvidenceTier(cap, { authCaptured: Boolean(authHints.authCaptured) });
    cap.resolvedPathTemplate = cap.pathTemplate;
    cap.host = extractHost(cap.origin) || defaultHost;
    const sysInfo = inferSystemKeyInfo(cap.pathTemplate, {
      origin: cap.origin || meta.baseUrl || '',
      systems: principalSystems,
      resolvedFromUnresolved: cap.resolvedFromUnresolved || null
    });
    if (sysInfo.systemKeyHint && !cap.systemKeyHint) cap.systemKeyHint = sysInfo.systemKeyHint;
    if (sysInfo.systemKeyCandidates) {
      cap.systemKeyCandidates = [...new Set([...(cap.systemKeyHint ? [cap.systemKeyHint] : []), ...sysInfo.systemKeyCandidates])];
    } else if (cap.systemKeyHint) {
      cap.systemKeyCandidates = [cap.systemKeyHint];
    }
    if (sysInfo.prefixCandidates) cap.prefixCandidates = sysInfo.prefixCandidates;
  }

  for (const u of unresolved) {
    const expanded = expandPrefixCandidatesForUnresolved(u.prefixTemplate, {
      systems: principalSystems,
      observedProxyPrefixes,
      baseList: u.candidatePrefixes || []
    });
    u.prefixCandidates = expanded.prefixCandidates;
    u.candidatePrefixes = expanded.prefixCandidates;
    if (expanded.systemKeyCandidates.length > 0) {
      u.systemKeyCandidates = expanded.systemKeyCandidates;
      u.systemKeyHint = expanded.systemKeyCandidates[0];
    }
    u.evidenceTier = 'discovered';
  }

  const permissionGates = dedupePermissionGates(meta.permissionGates || []);
  const permissionAudit =
    Array.isArray(meta.expectedPermissionCodes) && meta.expectedPermissionCodes.length > 0
      ? auditPermissionGates(permissionGates, meta.expectedPermissionCodes)
      : undefined;

  const schemaCompletenessCounts = {
    full: capabilities.filter((c) => c.schemaCompleteness === 'full').length,
    partial: capabilities.filter((c) => c.schemaCompleteness === 'partial').length,
    none: capabilities.filter((c) => c.schemaCompleteness === 'none').length
  };
  const evidenceTierCounts = {
    discovered: capabilities.filter((c) => c.evidenceTier === 'discovered').length,
    authenticated_reachable: capabilities.filter((c) => c.evidenceTier === 'authenticated_reachable').length,
    pruned_403: capabilities.filter((c) => c.evidenceTier === 'pruned_403').length,
    runtime_verified: capabilities.filter((c) => c.evidenceTier === 'runtime_verified').length
  };
  const generatedAt = new Date().toISOString();
  const hostsManifest =
    Array.isArray(meta.hosts) && meta.hosts.length > 0
      ? meta.hosts
      : meta.baseUrl
        ? [{ host: defaultHost || meta.baseUrl, url: meta.baseUrl, role: 'portal' }]
        : [];

  const hasRuntimeCaps = capabilities.some((c) => c.evidence.includes('runtime') || c.evidence.includes('har'));
  const inferredRunMode =
    meta.captureMode || (authHints.authCaptured ? 'authenticated' : hasRuntimeCaps ? 'runtime-unauthenticated' : 'cold-static');

  return {
    schemaVersion: '0.7.0',
    generatedAt,
    runManifest: {
      schemaVersion: '0.7.0',
      generatedAt,
      elapsedMs: typeof meta.elapsedMs === 'number' && Number.isFinite(meta.elapsedMs) ? Math.round(meta.elapsedMs) : undefined,
      mode: inferredRunMode,
      authCaptured: Boolean(authHints.authCaptured),
      principalUsername: meta.session?.principal?.username || undefined,
      hosts: hostsManifest,
      bundleHash: meta.bundleHash || '',
      chunkCount: meta.chunkCount || 0,
      chunkHashes: meta.chunkHashes && Object.keys(meta.chunkHashes).length > 0 ? meta.chunkHashes : undefined,
      probeBreakdown: meta.probeBreakdown || undefined
    },
    target: {
      baseUrl: meta.baseUrl || '',
      apiBaseUrls: aggregatedBaseUrls,
      dynamicPrefixHints: dynamicPrefixHints.map((h) => h.prefix),
      resolvedPrefixes: Object.keys(resolvedPrefixesObj).length > 0 ? resolvedPrefixesObj : undefined,
      bundleHash: meta.bundleHash || '',
      chunkCount: meta.chunkCount || 0,
      repoPath: meta.repoPath || undefined,
      authHints
    },
    envelope: meta.envelope || {
      successCodes: [0, 200],
      authErrorCodes: [401, 40001, 10001],
      forbiddenCodes: [403]
    },
    stats: {
      total: capabilities.length,
      unresolved: unresolved.length,
      resolvedFromUnresolved: capabilities.filter((c) => Boolean(c.resolvedFromUnresolved)).length,
      read: capabilities.filter((c) => c.safety === 'READ' || c.safety === 'READ_POST').length,
      write: capabilities.filter((c) => c.safety === 'WRITE' || c.safety === 'DANGEROUS_WRITE').length,
      dangerousWrite: capabilities.filter((c) => c.safety === 'DANGEROUS_WRITE').length,
      requiresHuman: capabilities.filter((c) => Boolean(c.safetyAxes?.requiresHuman)).length,
      safetyConflicts: capabilities.filter((c) => c.safetyConflict).length,
      graphql: capabilities.filter((c) => c.protocol === 'graphql').length,
      withRepoEvidence: capabilities.filter((c) => c.evidence.includes('repo')).length,
      withRuntimeEvidence: capabilities.filter((c) => c.evidence.includes('runtime') || c.evidence.includes('har')).length,
      permissionGates: new Set(permissionGates.map((g) => g.code)).size,
      evidenceTiers: evidenceTierCounts,
      schemaCompleteness: schemaCompletenessCounts
    },
    capabilities,
    unresolved,
    permissionGates,
    ...(Array.isArray(meta.workflows) && meta.workflows.length > 0
      ? {
          workflows: [
            ...new Map(meta.workflows.filter((w) => w && w.id).map((w) => [w.id, w])).values()
          ]
        }
      : {}),
    ...(permissionAudit ? { permissionAudit } : {})
  };
}

/**
 * Incrementally reconcile an existing compiled IR's unresolved dynamic-prefix paths
 * against newly captured runtime traffic or explicit prefix mappings.
 */
export function resolveUnresolvedWithRuntimeTraffic(ir, runtimeCandidates = [], explicitPrefixes = {}) {
  const existingCandidates = (ir?.capabilities || []).map((c) => ({ ...c, url: c.pathTemplate }));
  return mergeCapabilities([...existingCandidates, ...(runtimeCandidates || [])], {
    ...(ir?.target || {}),
    unresolved: ir?.unresolved || [],
    permissionGates: ir?.permissionGates || [],
    workflows: ir?.workflows || undefined,
    hosts: ir?.runManifest?.hosts || undefined,
    chunkHashes: ir?.runManifest?.chunkHashes || undefined,
    resolvedPrefixes: {
      ...(ir?.target?.resolvedPrefixes || {}),
      ...(explicitPrefixes || {})
    }
  });
}

export function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}
