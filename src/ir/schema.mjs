import crypto from 'node:crypto';

export const VALID_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

const READ_VERBS = new Set([
  'get', 'query', 'list', 'search', 'find', 'fetch', 'lookup', 'select',
  'count', 'check', 'validate', 'verify', 'preview', 'load', 'read',
  'show', 'view', 'describe', 'export', 'download', 'whoami'
]);

const READ_NOUNS = new Set([
  'detail', 'details', 'info', 'summary', 'overview', 'stat', 'stats',
  'tree', 'options', 'page', 'paged', 'initial', 'bootstrap', 'meta', 'metadata',
  'i18n', 'locale'
]);

const DANGEROUS_VERBS = new Set([
  'delete', 'del', 'remove', 'rm', 'drop', 'purge', 'destroy', 'wipe', 'truncate',
  'refund', 'pay', 'charge', 'transfer', 'payout', 'withdraw',
  'ban', 'revoke', 'reset', 'kill', 'terminate', 'force'
]);

const WRITE_VERBS = new Set([
  'create', 'add', 'new', 'insert', 'save', 'update', 'edit', 'modify', 'set',
  'put', 'patch', 'upsert', 'approve', 'reject', 'cancel', 'submit', 'commit',
  'publish', 'unpublish', 'archive', 'unarchive', 'sync', 'import', 'upload',
  'assign', 'unassign', 'enable', 'disable', 'toggle', 'bind', 'unbind',
  'start', 'stop', 'pause', 'resume', 'restart', 'send', 'notify', 'push',
  'dispatch', 'trigger', 'exec', 'execute', 'run', 'invoke', 'dial', 'hangup',
  'login', 'logout', 'signin', 'signout', 'register', 'grant', 'close', 'open',
  'lock', 'unlock', 'move', 'copy', 'clone', 'merge', 'split', 'retry', 'redo',
  'rollback'
]);

// Verbs that strongly signal mutation when found on a GET/HEAD/OPTIONS endpoint
const GET_CONFLICT_WRITE_VERBS = new Set([
  'set', 'update', 'edit', 'modify', 'save', 'create', 'add', 'insert', 'upsert',
  'approve', 'reject', 'cancel', 'submit', 'commit', 'publish', 'unpublish',
  'archive', 'unarchive', 'sync', 'import', 'upload', 'assign', 'unassign',
  'enable', 'disable', 'toggle', 'bind', 'unbind', 'start', 'stop', 'pause',
  'resume', 'restart', 'send', 'notify', 'push', 'dispatch', 'trigger',
  'exec', 'execute', 'run', 'grant', 'rollback', 'dial', 'hangup',
  'lock', 'unlock', 'clean', 'clear',
  ...DANGEROUS_VERBS
]);

// Sensitive nouns only escalate to DANGEROUS_WRITE when paired with a mutating verb or destructive HTTP method
const SENSITIVE_NOUNS = new Set([
  'password', 'passwd', 'secret', 'secrets', 'role', 'roles',
  'permission', 'permissions', 'perm', 'perms', 'privilege', 'acl',
  'authz', 'credential', 'credentials', 'apikey'
]);

const TOKEN_NOUNS = new Set([
  'token', 'tokens', 'jwt', 'jwttoken', 'accesstoken', 'authtoken', 'csrftoken', 'refreshtoken'
]);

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
          example: rawV ? rawV.trim() : undefined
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
    inlineQueryKeys,
    inlineQueryParams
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

/**
 * Detailed safety classification with verb semantics, HTTP-method conflict detection
 * (fail-closed on GET + mutating verb), and transparent safetyEvidence.
 */
export function classifySafetyDetailed({
  method,
  pathTemplate,
  symbolName = '',
  operationName = '',
  graphqlType = '',
  evidence = []
}) {
  const m = String(method || 'GET').toUpperCase();
  const pathWords = splitIdentifierWords(pathTemplate);
  const symbolWords = splitIdentifierWords(`${symbolName} ${operationName}`);
  const words = [...pathWords, ...symbolWords];
  const staticOnly = !evidence.includes('runtime') && !evidence.includes('openapi');

  const unique = (arr) => [...new Set(arr)];
  const readVerbs = unique(words.filter((w) => READ_VERBS.has(w)));
  const readNouns = unique(words.filter((w) => READ_NOUNS.has(w)));
  const dangerousVerbs = unique(words.filter((w) => DANGEROUS_VERBS.has(w)));
  const writeVerbs = unique(words.filter((w) => WRITE_VERBS.has(w)));
  const getConflictWriteVerbs = unique(words.filter((w) => GET_CONFLICT_WRITE_VERBS.has(w)));
  const sensitiveNouns = unique(words.filter((w) => SENSITIVE_NOUNS.has(w)));
  const tokenNouns = unique(words.filter((w) => TOKEN_NOUNS.has(w)));

  const source =
    symbolWords.length > 0 && pathWords.length > 0
      ? 'path+symbol'
      : symbolWords.length > 0
        ? 'symbol'
        : 'path';

  const makeResult = (safety, rule, matchedTokens, summary, { conflict = false, needsReview = false } = {}) => ({
    safety,
    safetyConflict: conflict,
    safetyNeedsReview: needsReview || conflict,
    safetyEvidence: {
      rule,
      method: m,
      matchedTokens,
      source,
      staticOnly,
      summary
    }
  });

  if (graphqlType === 'query') {
    return makeResult('READ', 'graphql_query', ['query'], 'GraphQL query operation');
  }
  if (graphqlType === 'mutation') {
    const isDanger = dangerousVerbs.length > 0 || sensitiveNouns.length > 0;
    return makeResult(
      isDanger ? 'DANGEROUS_WRITE' : 'WRITE',
      isDanger ? 'graphql_dangerous_mutation' : 'graphql_mutation',
      isDanger ? unique([...dangerousVerbs, ...sensitiveNouns]) : ['mutation'],
      isDanger ? `GraphQL mutation matched sensitive/destructive token(s)` : 'GraphQL mutation operation'
    );
  }

  // GET / HEAD / OPTIONS: check for mutating verb conflict (e.g. GET /.../callingSetAgentInfo)
  if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') {
    const isTokenFetchPath =
      tokenNouns.length > 0 &&
      dangerousVerbs.length === 0 &&
      pathWords.length > 0 &&
      TOKEN_NOUNS.has(pathWords[pathWords.length - 1]);

    if (getConflictWriteVerbs.length > 0 && !isTokenFetchPath) {
      // Check if an explicit read verb precedes the write token in the same identifier stream (e.g. getUpdateLogs, listSendHistory)
      const isReadPrefixed = (tokenList) => {
        const firstReadIdx = tokenList.findIndex((w) => READ_VERBS.has(w));
        const firstWriteIdx = tokenList.findIndex((w) => GET_CONFLICT_WRITE_VERBS.has(w));
        return firstReadIdx !== -1 && firstWriteIdx !== -1 && firstReadIdx < firstWriteIdx;
      };
      const conflictInPath = pathWords.some((w) => GET_CONFLICT_WRITE_VERBS.has(w)) && !isReadPrefixed(pathWords);
      const conflictInSymbol = symbolWords.some((w) => GET_CONFLICT_WRITE_VERBS.has(w)) && !isReadPrefixed(symbolWords);

      if (conflictInPath || conflictInSymbol) {
        const isDanger =
          dangerousVerbs.length > 0 || (getConflictWriteVerbs.length > 0 && (sensitiveNouns.length > 0 || tokenNouns.length > 0));
        const escalated = isDanger ? 'DANGEROUS_WRITE' : 'WRITE';
        const matched = unique([...dangerousVerbs, ...getConflictWriteVerbs, ...sensitiveNouns]);
        return makeResult(
          escalated,
          'http_method_verb_conflict',
          matched,
          `${m} endpoint contains mutating verb(s) [${getConflictWriteVerbs.join(', ')}]; escalated to ${escalated} (fail-closed) pending human review`,
          { conflict: true, needsReview: true }
        );
      }
    }
    return makeResult(
      'READ',
      readVerbs.length > 0 || readNouns.length > 0 ? 'http_get_read_verb' : 'http_get_method',
      unique([...readVerbs, ...readNouns]),
      `${m} endpoint with read semantics`
    );
  }

  if (m === 'DELETE') {
    const hasOnlyReadVerb = readVerbs.length > 0 && dangerousVerbs.length === 0 && writeVerbs.length === 0;
    return makeResult(
      'DANGEROUS_WRITE',
      hasOnlyReadVerb ? 'http_delete_read_conflict' : 'http_delete_method',
      hasOnlyReadVerb ? readVerbs : unique(['delete', ...dangerousVerbs]),
      hasOnlyReadVerb
        ? `DELETE endpoint matched read verb(s) [${readVerbs.join(', ')}]; kept DANGEROUS_WRITE (fail-closed)`
        : 'HTTP DELETE treated as DANGEROUS_WRITE',
      { conflict: hasOnlyReadVerb, needsReview: hasOnlyReadVerb }
    );
  }

  if (m === 'PUT' || m === 'PATCH') {
    const isDanger = dangerousVerbs.length > 0 || sensitiveNouns.length > 0 || tokenNouns.length > 0;
    const hasOnlyReadVerb = readVerbs.length > 0 && writeVerbs.length === 0 && dangerousVerbs.length === 0;
    return makeResult(
      isDanger ? 'DANGEROUS_WRITE' : 'WRITE',
      hasOnlyReadVerb
        ? 'http_write_read_conflict'
        : isDanger
          ? 'http_write_sensitive_resource'
          : 'http_write_method',
      isDanger ? unique([...dangerousVerbs, ...sensitiveNouns, ...tokenNouns]) : writeVerbs.length ? writeVerbs : [m.toLowerCase()],
      hasOnlyReadVerb
        ? `${m} endpoint matched read verb(s) [${readVerbs.join(', ')}]; kept ${isDanger ? 'DANGEROUS_WRITE' : 'WRITE'} (fail-closed)`
        : isDanger
          ? `${m} targets destructive or sensitive resource`
          : `HTTP ${m} mutating operation`,
      { conflict: hasOnlyReadVerb, needsReview: hasOnlyReadVerb }
    );
  }

  // POST: verb-first classification (sensitive nouns alone do NOT override read/token-fetch endpoints!)
  if (dangerousVerbs.length > 0) {
    return makeResult(
      'DANGEROUS_WRITE',
      'post_dangerous_verb',
      unique([...dangerousVerbs, ...sensitiveNouns, ...tokenNouns]),
      `POST matched destructive verb(s) [${dangerousVerbs.join(', ')}]`
    );
  }
  if (writeVerbs.length > 0 && (sensitiveNouns.length > 0 || tokenNouns.length > 0)) {
    const matched = unique([...writeVerbs, ...sensitiveNouns, ...tokenNouns]);
    return makeResult(
      'DANGEROUS_WRITE',
      'post_mutating_sensitive_resource',
      matched,
      `POST mutating verb(s) [${writeVerbs.join(', ')}] combined with sensitive resource [${unique([...sensitiveNouns, ...tokenNouns]).join(', ')}]`
    );
  }
  if (writeVerbs.length > 0) {
    return makeResult(
      'WRITE',
      'post_write_verb',
      writeVerbs,
      `POST matched write verb(s) [${writeVerbs.join(', ')}]`
    );
  }
  if (readVerbs.length > 0 || readNouns.length > 0) {
    const matched = unique([...readVerbs, ...readNouns]);
    return makeResult(
      'READ_POST',
      'post_read_semantics',
      matched,
      `POST matched read token(s) [${matched.join(', ')}]`
    );
  }
  if (tokenNouns.length > 0) {
    return makeResult(
      'READ_POST',
      'post_token_acquisition',
      tokenNouns,
      `POST token acquisition endpoint [${tokenNouns.join(', ')}] without destructive verb; classified as READ_POST (advisory in cold scan)`
    );
  }

  // Fail-closed default for unknown POST endpoints
  return makeResult(
    'WRITE',
    'unknown_post_default_write',
    [],
    'Unknown POST semantics; defaulting to WRITE (fail-closed) pending confirmation',
    { needsReview: true }
  );
}

export function classifySafety(input) {
  return classifySafetyDetailed(input).safety;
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
  if (explicitAuthHints && typeof explicitAuthHints === 'object' && typeof explicitAuthHints.authCaptured === 'boolean') {
    return explicitAuthHints;
  }

  const detectedHeaders = [...new Set(staticAuthHints?.detectedHeaders || [])];
  const detectedTokenKeys = [...new Set(staticAuthHints?.detectedTokenKeys || [])];
  const usesCredentials = Boolean(staticAuthHints?.usesCredentials);
  const detectedStaticSchemes = [
    ...(usesCredentials ? ['cookie'] : []),
    ...detectedHeaders
  ];

  const hasCapturedSession = Boolean(
    session &&
      ((Array.isArray(session.cookies) && session.cookies.length > 0) ||
        session.bearerToken ||
        session.csrfToken ||
        (session.extraHeaders && Object.keys(session.extraHeaders).length > 0))
  );

  if (hasCapturedSession) {
    const schemes = [];
    if (session.cookies?.length) schemes.push('cookie');
    if (session.bearerToken) schemes.push('bearer');
    if (session.csrfToken) schemes.push('csrf');
    if (session.extraHeaders) {
      for (const h of Object.keys(session.extraHeaders)) schemes.push(h.toLowerCase());
    }
    return {
      authCaptured: true,
      schemes: [...new Set(schemes)],
      cookieNames: (session.cookies || []).map((c) => c.name),
      headerNames: [
        ...(session.csrfHeaderName ? [session.csrfHeaderName] : []),
        ...Object.keys(session.extraHeaders || {})
      ],
      hasBearerToken: Boolean(session.bearerToken),
      hasCsrfToken: Boolean(session.csrfToken),
      detectedStaticSchemes
    };
  }

  return {
    authCaptured: false,
    reason:
      reason ||
      'No authenticated browser session was captured (cold static extraction only). This does NOT imply the target requires no authentication.',
    detectedStaticSchemes,
    detectedTokenKeys: detectedTokenKeys.length > 0 ? detectedTokenKeys : undefined,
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

function prefixTemplateMatchesConcrete(prefixTemplate, concretePrefix) {
  const tpl = String(prefixTemplate || '').replace(/\/+$/, '');
  const conc = String(concretePrefix || '').replace(/\/+$/, '');
  if (!tpl || !conc) return false;
  if (tpl === conc) return true;
  if (!tpl.includes(':')) return false;
  const pattern =
    '^' +
    tpl
      .split('/')
      .map((seg) => (seg.startsWith(':') ? '[^/]+' : escapeRegexLiteral(seg)))
      .join('/') +
    '$';
  return new RegExp(pattern).test(conc);
}

function extractMatchingPrefixFromPath(prefixTemplate, concretePath) {
  const tpl = String(prefixTemplate || '').replace(/\/+$/, '');
  const conc = String(concretePath || '');
  if (!tpl || !conc || !tpl.includes(':')) return '';
  const pattern =
    '^(' +
    tpl
      .split('/')
      .map((seg) => (seg.startsWith(':') ? '[^/]+' : escapeRegexLiteral(seg)))
      .join('/') +
    ')(?=\\/|$)';
  const m = conc.match(new RegExp(pattern));
  return m ? m[1] : '';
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
          inlineQueryParams[k] = { type: 'string', required: false, example: v || undefined };
        }
      }
      cleanRawPath = rawWithQs.slice(0, qIdx);
    }

    const templateNoQs = String(item.pathTemplate || cleanRawPath).split('?')[0];
    const dedupeKey = `${method} ${templateNoQs} ${item.prefixTemplate || ''}`;
    const queryParams = mergeParamMaps(inlineQueryParams, item.queryParams || {});
    const bodyParams = { ...(item.bodyParams || {}) };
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
        unresolvedPrefix: true,
        reason: item.reason || 'Request prefix could not be statically resolved',
        candidatePrefixes,
        symbolName: item.symbolName || undefined,
        safety: safetyInfo.safety,
        safetyConflict: safetyInfo.safetyConflict,
        safetyNeedsReview: safetyInfo.safetyNeedsReview,
        safetyEvidence: safetyInfo.safetyEvidence,
        queryParams,
        bodyParams,
        evidence: [...evidence],
        extractionKind: item.extractionKind || 'object-literal',
        sources: item.sourceFile ? [item.sourceFile] : [],
        confidence: confInfo.confidence,
        confidenceEvidence: confInfo.confidenceEvidence,
        schemaSources
      };
      entry.schemaCompleteness = computeSchemaCompleteness(entry).schemaCompleteness;
      unresolvedByKey.set(dedupeKey, entry);
    } else {
      existing.queryParams = mergeParamMaps(existing.queryParams, queryParams);
      existing.bodyParams = mergeParamMaps(existing.bodyParams, bodyParams);
      if (item.sourceFile && !existing.sources.includes(item.sourceFile)) {
        existing.sources.push(item.sourceFile);
      }
      existing.candidatePrefixes = [...new Set([...existing.candidatePrefixes, ...candidatePrefixes])];
    }
  }

  for (const u of meta.unresolved || []) {
    pushUnresolved(u);
  }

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
    const key = canonicalEndpointKey(method, norm.pathTemplate, operationName);
    const existing = byKey.get(key);

    const chooseBetterPath = (a, b) => {
      const score = (p) => {
        const named = (p.match(/:(?!param\d+)[a-zA-Z_][a-zA-Z0-9_]*/g) || []).length * 10;
        const generic = (p.match(/:param\d+/g) || []).length * 3;
        return named + generic;
      };
      return score(b) > score(a) ? b : a;
    };

    const queryParams = mergeParamMaps(norm.inlineQueryParams, cand.queryParams || {});
    const pathParams = {};
    for (const p of norm.pathParams) {
      pathParams[p] = { type: 'string', required: true, ...(cand.pathParams?.[p] || {}) };
    }

    const incomingSchemaSources = new Set(cand.schemaSources || []);
    if ((cand.evidence || []).includes('openapi')) incomingSchemaSources.add('openapi');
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
        graphqlType: cand.graphqlType || '',
        evidence: [...evidence]
      });
      const extractionKind =
        cand.extractionKind ||
        (evidence.has('openapi') ? 'openapi' : evidence.has('runtime') ? 'runtime' : 'wrapper-call');
      const methodExplicit = cand.methodExplicit !== undefined ? Boolean(cand.methodExplicit) : true;
      const bodyParams = cand.bodyParams ? { ...cand.bodyParams } : {};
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
          operationName
        }),
        canonicalKey: key,
        method,
        pathTemplate: norm.pathTemplate,
        origin: norm.origin || (typeof cand.origin === 'string' && /^https?:\/\//i.test(cand.origin) ? cand.origin : undefined),
        contentType: normalizeContentType(cand.contentType) || undefined,
        responseContentType: normalizeContentType(cand.responseContentType) || (typeof cand.responseContentType === 'string' && cand.responseContentType ? cand.responseContentType.split(';')[0].trim().toLowerCase() : undefined),
        signingHeaders: Array.isArray(cand.signingHeaders) && cand.signingHeaders.length > 0 ? [...new Set(cand.signingHeaders)] : undefined,
        requiresBrowserContext: Boolean(cand.requiresBrowserContext) || undefined,
        protocol: operationName ? 'graphql' : 'http',
        operationName: operationName || undefined,
        graphqlType: cand.graphqlType || undefined,
        graphqlQuery: cand.graphqlQuery || undefined,
        safety: safetyInfo.safety,
        safetyConflict: safetyInfo.safetyConflict,
        safetyNeedsReview: safetyInfo.safetyNeedsReview,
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
        sources: cand.sourceFile ? [cand.sourceFile] : [],
        confidence: confInfo.confidence,
        confidenceEvidence: confInfo.confidenceEvidence,
        schemaSources: [...incomingSchemaSources],
        sampleResponse: cand.sampleResponse || undefined
      };
      capObj.schemaCompleteness = computeSchemaCompleteness(capObj).schemaCompleteness;
      byKey.set(key, capObj);
    } else {
      const evidence = new Set([...existing.evidence, ...(cand.evidence || [])]);
      existing.pathTemplate = chooseBetterPath(existing.pathTemplate, norm.pathTemplate);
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
          operationName: existing.operationName || ''
        });
      }
      if (cand.sampleResponse && !existing.sampleResponse) existing.sampleResponse = cand.sampleResponse;
      if (cand.sourceFile && !existing.sources.includes(cand.sourceFile)) {
        existing.sources.push(cand.sourceFile);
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
        graphqlType: existing.graphqlType || '',
        evidence: existing.evidence
      });
      existing.safety = safetyInfo.safety;
      existing.safetyConflict = safetyInfo.safetyConflict;
      existing.safetyNeedsReview = safetyInfo.safetyNeedsReview;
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
  const runtimeCaps = [...byKey.values()].filter((c) => (c.evidence || []).includes('runtime'));

  // Pass 1: Direct suffix match against runtime endpoints
  for (const [uKey, uEntry] of [...unresolvedByKey.entries()]) {
    const cleanRaw = String(uEntry.rawPath || '').replace(/\/+$/, '');
    if (!cleanRaw || cleanRaw === '/') continue;

    const matchedRuntime = runtimeCaps.find((rc) => {
      if (rc.method !== uEntry.method) return false;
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
        learnedPrefixMap.set(uEntry.prefixTemplate, learnedPrefix);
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
          operationName: matchedRuntime.operationName || ''
        });
      }
      const safetyInfo = classifySafetyDetailed({
        method: matchedRuntime.method,
        pathTemplate: matchedRuntime.pathTemplate,
        symbolName: matchedRuntime.symbolName || '',
        operationName: matchedRuntime.operationName || '',
        graphqlType: matchedRuntime.graphqlType || '',
        evidence: matchedRuntime.evidence
      });
      matchedRuntime.safety = safetyInfo.safety;
      matchedRuntime.safetyConflict = safetyInfo.safetyConflict;
      matchedRuntime.safetyNeedsReview = safetyInfo.safetyNeedsReview;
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

  // Pass 1b: Learn dynamic prefixTemplate -> concretePrefix from ANY runtime capability path
  // Supports BOTH multi-segment templates (e.g. /:gw/api/v1) AND bare single-wildcard templates
  // anchored by rawPath (e.g. /:param0 + /api/v1/account/token anchored on /:param0/api/v1 -> /sys-proxy)!
  const anchoredPrefixMap = new Map(); // `${prefixTemplate}|${anchor}` -> concretePrefix
  if (unresolvedByKey.size > 0 && runtimeCaps.length > 0) {
    for (const uEntry of unresolvedByKey.values()) {
      const tpl = uEntry.prefixTemplate;
      if (!tpl) continue;

      if (isBareSingleWildcardPrefix(tpl)) {
        const anchor = extractAnchoredPrefixAnchor(uEntry.rawPath);
        if (!anchor) continue;
        const mapKey = `${tpl}|${anchor}`;
        if (anchoredPrefixMap.has(mapKey)) continue;
        const normTpl = tpl.startsWith('/') ? tpl : `/${tpl}`;
        const anchoredTpl = `${normTpl}${anchor}`;
        const observed = new Set();
        for (const rc of runtimeCaps) {
          const hit = extractMatchingPrefixFromPath(anchoredTpl, rc.pathTemplate);
          if (hit && hit.endsWith(anchor) && hit.length > anchor.length) {
            const concreteSeg = hit.slice(0, hit.length - anchor.length);
            if (concreteSeg && concreteSeg !== '/') observed.add(concreteSeg);
          }
        }
        if (observed.size === 1) {
          anchoredPrefixMap.set(mapKey, [...observed][0]);
        } else if (observed.size > 1) {
          uEntry.candidatePrefixes = [...new Set([...(uEntry.candidatePrefixes || []), ...observed])];
        }
        continue;
      }

      if (learnedPrefixMap.has(tpl)) continue;
      const observedPrefixes = new Set();
      for (const rc of runtimeCaps) {
        const hit = extractMatchingPrefixFromPath(tpl, rc.pathTemplate);
        if (hit) observedPrefixes.add(hit);
      }
      if (observedPrefixes.size === 1) {
        learnedPrefixMap.set(tpl, [...observedPrefixes][0]);
      } else if (observedPrefixes.size > 1) {
        uEntry.candidatePrefixes = [...new Set([...(uEntry.candidatePrefixes || []), ...observedPrefixes])];
      }
    }
  }

  // Pass 2: Cascade learned concrete prefixes across remaining sibling unresolved entries
  for (const [uKey, uEntry] of [...unresolvedByKey.entries()]) {
    const anchor = isBareSingleWildcardPrefix(uEntry.prefixTemplate)
      ? extractAnchoredPrefixAnchor(uEntry.rawPath)
      : '';
    const anchoredHit = anchor ? anchoredPrefixMap.get(`${uEntry.prefixTemplate}|${anchor}`) : '';
    const learnedPrefix =
      (uEntry.prefixTemplate && learnedPrefixMap.get(uEntry.prefixTemplate)) ||
      anchoredHit ||
      (learnedPrefixMap.get('*') || '');
    if (!learnedPrefix) continue;
    if (anchoredHit && uEntry.prefixTemplate && !learnedPrefixMap.has(`${uEntry.prefixTemplate}${anchor}`)) {
      learnedPrefixMap.set(`${uEntry.prefixTemplate}${anchor}`, `${anchoredHit}${anchor}`);
    }

    const cleanRaw = uEntry.rawPath.startsWith('/') ? uEntry.rawPath : `/${uEntry.rawPath}`;
    const concreteUrl = `${learnedPrefix.replace(/\/+$/, '')}${cleanRaw}`;
    const norm = normalizeUrlTemplate(concreteUrl);
    if (!norm) continue;

    const key = canonicalEndpointKey(uEntry.method, norm.pathTemplate, '');
    const existingCap = byKey.get(key);
    const sourceTag = explicitResolvedPrefixes[uEntry.prefixTemplate || '*']
      ? 'explicit-prefix'
      : 'runtime-prefix-cascade';

    if (existingCap) {
      existingCap.queryParams = mergeParamMaps(uEntry.queryParams || {}, existingCap.queryParams || {});
      existingCap.bodyParams = mergeParamMaps(uEntry.bodyParams || {}, existingCap.bodyParams || {});
      existingCap.evidence = [...new Set([...(existingCap.evidence || []), ...(uEntry.evidence || [])])];
      existingCap.sources = [...new Set([...(existingCap.sources || []), ...(uEntry.sources || [])])];
      existingCap.schemaSources = [...new Set([...(existingCap.schemaSources || []), ...(uEntry.schemaSources || [])])];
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
        evidence: [...evidenceSet]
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
        origin: uEntry.origin || undefined,
        protocol: 'http',
        safety: safetyInfo.safety,
        safetyConflict: safetyInfo.safetyConflict,
        safetyNeedsReview: safetyInfo.safetyNeedsReview,
        safetyEvidence: safetyInfo.safetyEvidence,
        mode: 'pure-http',
        symbolName: uEntry.symbolName || undefined,
        description: '',
        requiresCsrf: false,
        pathParams,
        queryParams: { ...(uEntry.queryParams || {}) },
        bodyParams: { ...(uEntry.bodyParams || {}) },
        headers: {},
        evidence: [...evidenceSet],
        extractionKind: uEntry.extractionKind || 'object-literal',
        methodExplicit: true,
        sources: [...(uEntry.sources || [])],
        confidence: confInfo.confidence,
        confidenceEvidence: confInfo.confidenceEvidence,
        schemaSources: [...(uEntry.schemaSources || [])],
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

  const schemaCompletenessCounts = {
    full: capabilities.filter((c) => c.schemaCompleteness === 'full').length,
    partial: capabilities.filter((c) => c.schemaCompleteness === 'partial').length,
    none: capabilities.filter((c) => c.schemaCompleteness === 'none').length
  };

  return {
    schemaVersion: '0.5.1',
    generatedAt: new Date().toISOString(),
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
      safetyConflicts: capabilities.filter((c) => c.safetyConflict).length,
      graphql: capabilities.filter((c) => c.protocol === 'graphql').length,
      withRepoEvidence: capabilities.filter((c) => c.evidence.includes('repo')).length,
      withRuntimeEvidence: capabilities.filter((c) => c.evidence.includes('runtime')).length,
      schemaCompleteness: schemaCompletenessCounts
    },
    capabilities,
    unresolved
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
    resolvedPrefixes: {
      ...(ir?.target?.resolvedPrefixes || {}),
      ...(explicitPrefixes || {})
    }
  });
}

export function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}
