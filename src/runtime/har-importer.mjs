import fs from 'node:fs/promises';
import { extractFromCode } from '../extract/ast-extractor.mjs';
import { isVendorFilename } from '../extract/bundle-loader.mjs';
import { isAllowedApiOrigin } from '../cdp/browser.mjs';
import {
  classifyEnvelopeResponseStatus,
  extractLowcodeDataSourceCandidates,
  parseRuntimePostBody,
  sanitizeExampleValue,
  summarizeSampleResponse
} from '../cdp/lowcode.mjs';
import { extractPrincipalFromPayload, mergePrincipals } from './capability-graph.mjs';
import { compileWorkflowFromHar } from '../extract/workflow-compiler.mjs';
import { collapseDynamicPathSegments, computeInformativeResponseShape } from './path-collapse.mjs';
import { extractSessionSecretValues, scrubKnownSecretsFromPath } from '../ir/secret-scan.mjs';

const BLOCKED_TELEMETRY_HOSTS =
  /(^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|sentry\.io|datadoghq\.com|segment\.io|mixpanel\.com|amplitude\.com|hotjar\.com|clarity\.ms|cdn\.jsdelivr\.net|unpkg\.com|fonts\.googleapis\.com|fonts\.gstatic\.com)$/i;
const SIGNING_HEADER_RE = /^(x-sign|x-signature|signature|sign|x-nonce|x-timestamp|x-encrypt|x-sm4|x-hmac)$/i;
const EXTRA_AUTH_HEADER_RE = /^(x-token|x-access-token|access-token|x-auth-token|token|satoken|x-tenant-id|jwt|x-jwt)$/i;
const QUERY_AUTH_TOKEN_RE = /^(token|access_?token|auth_?token|id_?token|jwt|satoken|(?:sso|cas|auth|login)[_-]?ticket)$/i;
const SCRIPT_URL_EXT_RE = /\.(?:m?js|cjs)$/i;
const STATIC_NON_SCRIPT_EXT_RE =
  /\.(?:css|scss|less|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|wasm|pdf)$/i;
const NON_API_MIME_RE = /^(?:text\/html|text\/css|image\/|font\/|audio\/|video\/)/i;
const JS_MIME_RE = /(?:javascript|ecmascript)/i;
const API_LIKE_PATH_RE = /\/(api|gateway|graphql|gql|trpc|rpc|rest|v\d+|[a-z0-9_-]+-proxy)(\/|$)|\.(?:do|action|ashx|asmx)(?:$|\/)/i;
const GENERIC_DICT_STOPWORDS = new Set([
  'api', 'v1', 'v2', 'prod', 'system', 'dict', 'dicts', 'data', 'type', 'types',
  'common', 'do', 'get', 'list', 'query', 'options', 'items', 'rows', 'records', 'weaver', 'oa'
]);

function isHiddenTokenFieldName(name = '') {
  const words = String(name || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (words.length === 0) return false;
  const set = new Set(words);
  const last = words[words.length - 1];
  if (set.has('csrf') || set.has('xsrf') || set.has('nonce') || set.has('antiforgery')) return true;
  if (last === 'token' || last === 'verificationtoken') return true;
  if (last === 'guard' && (set.has('csrf') || set.has('xsrf') || set.has('form'))) return true;
  if (last === 'ticket' && (set.has('sso') || set.has('cas') || set.has('auth') || set.has('login') || set.has('form'))) {
    return true;
  }
  return false;
}

function tokenizeSemanticName(str = '') {
  return String(str || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t && t.length >= 2 && !GENERIC_DICT_STOPWORDS.has(t));
}

function extractHtmlFormMetadata(htmlText = '') {
  const hiddenTokens = [];
  const dicts = [];
  if (!htmlText || typeof htmlText !== 'string') return { hiddenTokens, dicts };

  // 1. Extract hidden input token field NAMES only (never raw secret values!)
  for (const m of htmlText.matchAll(/<input\b[^>]*type=["']?hidden["']?[^>]*>/gi)) {
    const nameM = m[0].match(/\bname=(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/i);
    if (!nameM) continue;
    const fieldName = (nameM[1] || nameM[2] || nameM[3] || '').trim();
    if (fieldName && isHiddenTokenFieldName(fieldName)) {
      hiddenTokens.push(fieldName);
    }
  }

  // 2. Extract <select name="..."><option value="...">label</option></select>
  for (const sm of htmlText.matchAll(/<select\b([^>]*)>([\s\S]*?)<\/select>/gi)) {
    const attrs = sm[1] || '';
    const inner = sm[2] || '';
    const nameM = attrs.match(/\bname=["']([^"']+)["']/i);
    if (!nameM) continue;
    const fieldName = nameM[1].trim();
    const entries = [];
    for (const om of inner.matchAll(/<option\b([^>]*)>([\s\S]*?)<\/option>/gi)) {
      const valM = (om[1] || '').match(/\bvalue=["']([^"']*)["']/i);
      const val = valM ? valM[1].trim() : '';
      const label = (om[2] || '').replace(/<[^>]+>/g, '').trim();
      if (val && !entries.some((e) => e.value === val)) {
        entries.push({ value: val, label: label || val });
      }
    }
    if (entries.length >= 2) {
      dicts.push({
        sourceKind: 'html-select',
        exactFieldName: fieldName.toLowerCase(),
        hintTokens: new Set(tokenizeSemanticName(fieldName)),
        entries
      });
    }
  }

  return { hiddenTokens, dicts };
}

function extractJsonDictCandidates(parsedResp, parsedUrl) {
  const dicts = [];
  if (!parsedResp || typeof parsedResp !== 'object') return dicts;

  const urlHintStr = [
    parsedUrl?.pathname || '',
    ...[...(parsedUrl?.searchParams?.entries() || [])]
      .filter(([k]) => !/^(method|action|cmd|op|token|sign|t|ts|timestamp|_)$/i.test(k))
      .map(([k, v]) => `${k} ${v}`)
  ].join(' ');
  const baseHintTokens = tokenizeSemanticName(urlHintStr);

  const visit = (node, keyHint = '', depth = 0) => {
    if (depth > 3 || node == null || dicts.length >= 20) return;
    if (Array.isArray(node)) {
      if (node.length >= 2 && node.length <= 100 && node.every((it) => it && typeof it === 'object' && !Array.isArray(it))) {
        const entries = [];
        for (const it of node) {
          const rawVal = it.dictValue ?? it.value ?? it.code ?? it.key;
          const rawLabel = it.dictLabel ?? it.label ?? it.text ?? it.name ?? it.title;
          if (rawVal === undefined || rawVal === null || rawLabel === undefined || rawLabel === null) continue;
          const val = String(rawVal).trim();
          const label = String(rawLabel).trim();
          if (!val || val.length > 64 || !label || label.length > 64) continue;
          if (!entries.some((e) => e.value === val)) entries.push({ value: val, label });
        }
        if (entries.length >= 2 && entries.length >= Math.ceil(node.length * 0.8)) {
          const hintTokens = new Set([...baseHintTokens, ...tokenizeSemanticName(keyHint)]);
          dicts.push({
            sourceKind: 'json-dict',
            exactFieldName: '',
            hintTokens,
            entries
          });
          return;
        }
      }
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        visit(v, k, depth + 1);
      }
    }
  };
  visit(parsedResp);
  return dicts;
}

function groundObservedDictsOntoCandidates(candidates, observedDicts) {
  if (!Array.isArray(observedDicts) || observedDicts.length === 0) return;
  for (const cand of candidates || []) {
    for (const paramMap of [cand.bodyParams, cand.queryParams]) {
      if (!paramMap || typeof paramMap !== 'object') continue;
      for (const [paramName, meta] of Object.entries(paramMap)) {
        if (!meta || (Array.isArray(meta.enum) && meta.enum.length > 0)) continue;
        const ex = meta.example !== undefined && meta.example !== null ? String(meta.example).trim() : '';
        const paramLower = paramName.toLowerCase();
        const paramTokens = tokenizeSemanticName(paramName);

        let best = null;
        let bestScore = 0;
        for (const dict of observedDicts) {
          const valSet = new Set(dict.entries.map((e) => e.value));
          const valMatched = Boolean(ex && valSet.has(ex));
          let score = 0;
          if (dict.exactFieldName && dict.exactFieldName === paramLower) {
            // Never ground an incompatible <select> enum when observed non-empty example is outside valSet!
            if (valMatched) score = 100;
            else if (!ex) score = 80;
          } else if (valMatched && paramTokens.length > 0) {
            const overlap = paramTokens.filter((t) => dict.hintTokens.has(t));
            if (overlap.length > 0) {
              // Require either non-trivial value length (>= 3) or >= 1 specific semantic token match
              score = overlap.length * 20 + (ex.length >= 3 ? 10 : 5);
            }
          }
          if (score > bestScore) {
            bestScore = score;
            best = dict;
          }
        }

        if (best) {
          meta.enum = best.entries.map((e) => e.value);
          meta.enumLabels = Object.fromEntries(best.entries.map((e) => [e.value, e.label]));
          if (!meta.description) {
            meta.description = best.entries
              .slice(0, 6)
              .map((e) => `${e.label}(${e.value})`)
              .join(' / ');
          }
        }
      }
    }
  }
}

function headersArrayToMap(arr = []) {
  const map = {};
  for (const h of arr || []) {
    if (!h?.name) continue;
    const key = String(h.name).toLowerCase();
    if (key.startsWith(':')) continue; // HTTP/2 pseudo-headers
    const val = String(h.value ?? '');
    // Preserve multiple HTTP/2 `cookie` header entries instead of overwriting
    if (key === 'cookie' && map.cookie) {
      map.cookie = `${map.cookie}; ${val}`;
    } else {
      map[key] = val;
    }
  }
  return map;
}

function parseHarPostData(postData = null, rawContentType = '') {
  if (!postData) return parseRuntimePostBody('', rawContentType);
  if (Array.isArray(postData.params) && postData.params.length > 0 && !postData.text) {
    const ct = String(rawContentType || postData.mimeType || '').toLowerCase();
    const bodyParams = {};
    for (const p of postData.params) {
      if (!p?.name) continue;
      bodyParams[p.name] = {
        type: p.fileName ? 'file' : 'string',
        required: false,
        example: p.fileName ? undefined : sanitizeExampleValue(p.name, p.value)
      };
    }
    return {
      bodyParams,
      operationName: '',
      graphqlType: '',
      graphqlQuery: '',
      contentType: ct.includes('multipart') ? 'multipart/form-data' : 'application/x-www-form-urlencoded'
    };
  }
  return parseRuntimePostBody(String(postData.text || ''), rawContentType || postData.mimeType || '');
}

function decodeHarContent(content) {
  if (!content || typeof content.text !== 'string') return '';
  if (content.encoding === 'base64') {
    try {
      return Buffer.from(content.text, 'base64').toString('utf8');
    } catch {
      return '';
    }
  }
  return content.text;
}

/**
 * Import a HAR 1.2 JSON object into WebGraft's runtime_verified capture pipeline.
 * Immune to browser CDP / about:srcdoc / document-reload interruptions while recovering full
 * XHR traffic, redacted request/response schemas, auth session, principal portrait, lowcode
 * dataSources, and AST-extracted endpoints & permissionGates from allowed-origin JS bundles.
 */
export function importHarObject(harJson, options = {}) {
  const entries = Array.isArray(harJson?.log?.entries) ? harJson.log.entries : [];
  if (entries.length === 0) {
    throw new Error('HAR contains no log.entries');
  }

  let primaryOrigin = '';
  if (options.baseUrl) {
    try {
      primaryOrigin = new URL(options.baseUrl).origin;
    } catch {
      primaryOrigin = '';
    }
  }
  if (!primaryOrigin) {
    for (const e of entries) {
      try {
        const u = new URL(String(e?.request?.url || ''));
        if (!/^https?:$/i.test(u.protocol) || BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) continue;
        primaryOrigin = u.origin;
        break;
      } catch {
        // continue
      }
    }
  }
  if (!primaryOrigin) {
    throw new Error('Could not determine a valid HTTP(S) origin from HAR entries');
  }

  const allowedApiOrigins = [
    ...new Set(
      (options.apiBaseUrls || [])
        .map((u) => {
          try {
            return /^https?:\/\//i.test(String(u)) ? new URL(String(u)).origin : '';
          } catch {
            return '';
          }
        })
        .filter(Boolean)
    )
  ];
  const allowCrossOrigin = Boolean(options.allowCrossOrigin);
  const harvestScripts = options.harvestRuntimeScripts !== false;
  const maxScripts = options.maxRuntimeScripts ?? 40;
  const maxScriptBytes = options.maxRuntimeScriptBytes ?? 8 * 1024 * 1024;

  const isTrustedAuthOrigin = (candOrigin) =>
    candOrigin === primaryOrigin ||
    allowedApiOrigins.includes(candOrigin) ||
    isAllowedApiOrigin(candOrigin, primaryOrigin, { allowedApiOrigins, allowCrossOrigin: false });

  const cookieMap = new Map();
  const observedApiOrigins = new Set([primaryOrigin, ...allowedApiOrigins]);
  let csrfHeaderName = '';
  let csrfToken = '';
  let bearerToken = '';
  const extraHeaders = {};
  const queryTokens = {};
  let principal = null;

  const runtimeCandidates = [];
  const runtimeScriptCandidates = [];
  const runtimeScriptUnresolved = [];
  const runtimeScriptPermissionGates = [];
  const runtimeScriptPrefixHints = [];
  const runtimeScriptBaseUrls = new Set();
  const seenScriptUrls = new Set();
  const hiddenFormTokens = new Set();
  const observedDicts = [];
  let runtimeScriptCount = 0;

  const addCookie = (name, value, domain = '', cookiePath = '/') => {
    const cleanName = String(name || '').trim();
    if (!cleanName) return;
    const key = `${cleanName}|${domain}|${cookiePath}`;
    cookieMap.set(key, {
      name: cleanName,
      value: String(value ?? ''),
      domain: domain || undefined,
      path: cookiePath || '/'
    });
  };

  for (const entry of entries) {
    const req = entry?.request;
    const res = entry?.response;
    if (!req?.url) continue;

    const method = String(req.method || 'GET').toUpperCase();
    if (method === 'OPTIONS') continue; // Skip CORS preflights

    let parsedUrl;
    try {
      parsedUrl = new URL(String(req.url));
    } catch {
      continue;
    }
    if (!/^https?:$/i.test(parsedUrl.protocol)) continue;
    if (BLOCKED_TELEMETRY_HOSTS.test(parsedUrl.hostname)) continue;

    const status = Number(res?.status || 0);
    // Skip aborted (status 0) and 3xx redirects (e.g. SSO login bounce)
    if (status === 0 || (status >= 300 && status < 400)) continue;

    const reqHeaders = headersArrayToMap(req.headers);
    const respHeaders = headersArrayToMap(res?.headers);
    const respMime = String(respHeaders['content-type'] || res?.content?.mimeType || '')
      .split(';')[0]
      .trim()
      .toLowerCase();
    const bodyText = decodeHarContent(res?.content);

    // Harvest JS scripts ONLY from allowed origins (never third-party CDN/ad bundles)
    const isJsResp = JS_MIME_RE.test(respMime) || SCRIPT_URL_EXT_RE.test(parsedUrl.pathname);
    if (isJsResp) {
      if (
        harvestScripts &&
        bodyText &&
        isAllowedApiOrigin(parsedUrl.origin, primaryOrigin, { allowedApiOrigins, allowCrossOrigin }) &&
        !seenScriptUrls.has(parsedUrl.toString()) &&
        !isVendorFilename(parsedUrl.pathname) &&
        runtimeScriptCount < maxScripts &&
        Buffer.byteLength(bodyText, 'utf8') <= maxScriptBytes
      ) {
        seenScriptUrls.add(parsedUrl.toString());
        const shortName = `har-script:${parsedUrl.pathname.replace(/^\/+/, '') || 'chunk.js'}`;
        try {
          const ext = extractFromCode(bodyText, shortName, { evidenceTag: 'bundle', gateSource: 'har' });
          runtimeScriptCount += 1;
          runtimeScriptCandidates.push(...ext.capabilities);
          runtimeScriptUnresolved.push(...(ext.unresolved || []));
          runtimeScriptPermissionGates.push(...(ext.permissionGates || []));
          for (const ph of ext.prefixHints || []) runtimeScriptPrefixHints.push({ ...ph, sourceFile: shortName });
          for (const b of ext.baseUrls || []) runtimeScriptBaseUrls.add(b);
        } catch {
          // ignore malformed script
        }
      }
      continue;
    }

    if (STATIC_NON_SCRIPT_EXT_RE.test(parsedUrl.pathname)) continue;
    if (NON_API_MIME_RE.test(respMime)) {
      if (isTrustedAuthOrigin(parsedUrl.origin)) {
        for (const c of req.cookies || []) addCookie(c.name, c.value, c.domain || parsedUrl.hostname, c.path || '/');
      }
      if (
        respMime === 'text/html' &&
        bodyText &&
        isAllowedApiOrigin(parsedUrl.origin, primaryOrigin, { allowedApiOrigins, allowCrossOrigin })
      ) {
        const htmlMeta = extractHtmlFormMetadata(bodyText);
        for (const tok of htmlMeta.hiddenTokens) hiddenFormTokens.add(tok);
        for (const d of htmlMeta.dicts) observedDicts.push(d);
      }
      continue;
    }

    const resourceType = String(entry._resourceType || '').toLowerCase();
    const isExplicitApi =
      resourceType === 'xhr' ||
      resourceType === 'fetch' ||
      /json|graphql|xml/i.test(respMime) ||
      API_LIKE_PATH_RE.test(parsedUrl.pathname);
    if (!isExplicitApi) continue;

    if (!isAllowedApiOrigin(parsedUrl.origin, primaryOrigin, { allowedApiOrigins, allowCrossOrigin })) {
      continue;
    }
    observedApiOrigins.add(parsedUrl.origin);

    const trustedAuth = isTrustedAuthOrigin(parsedUrl.origin);
    if (trustedAuth) {
      for (const c of req.cookies || []) {
        addCookie(c.name, c.value, c.domain || parsedUrl.hostname, c.path || '/');
      }
      if (reqHeaders.cookie) {
        for (const pair of reqHeaders.cookie.split(';')) {
          const eq = pair.indexOf('=');
          if (eq > 0) addCookie(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim(), parsedUrl.hostname, '/');
        }
      }
      for (const c of res?.cookies || []) {
        addCookie(c.name, c.value, c.domain || parsedUrl.hostname, c.path || '/');
      }
    }

    const signingHeaders = [];
    const rawContentType = reqHeaders['content-type'] || req.postData?.mimeType || '';
    for (const [hk, hv] of Object.entries(reqHeaders)) {
      if (!hv) continue;
      if (SIGNING_HEADER_RE.test(hk)) signingHeaders.push(hk);
      if (!trustedAuth) continue;
      if (hk === 'x-csrf-token' || hk === 'x-xsrf-token') {
        csrfHeaderName = hk;
        csrfToken = hv;
      } else if (hk === 'authorization') {
        const val = hv.trim();
        if (/^Bearer\s+/i.test(val)) bearerToken = val.replace(/^Bearer\s+/i, '').trim();
        else extraHeaders.authorization = val;
      } else if (EXTRA_AUTH_HEADER_RE.test(hk)) {
        extraHeaders[hk] = hv;
      }
    }

    let parsedResp = null;
    if (bodyText) {
      try {
        parsedResp = JSON.parse(bodyText);
        if (trustedAuth && parsedResp?.csrfToken && !csrfToken) {
          csrfHeaderName = csrfHeaderName || 'x-csrf-token';
          csrfToken = String(parsedResp.csrfToken);
        }
        if (trustedAuth && status >= 200 && status < 300) {
          const foundPrincipal = extractPrincipalFromPayload(parsedUrl.pathname, parsedResp);
          if (foundPrincipal) {
            principal = mergePrincipals(principal, foundPrincipal);
          }
        }
        const lowcodeExtracted = extractLowcodeDataSourceCandidates(parsedResp, parsedUrl.pathname);
        if (lowcodeExtracted.candidates.length > 0 || lowcodeExtracted.unresolved.length > 0) {
          runtimeScriptCandidates.push(...lowcodeExtracted.candidates);
          runtimeScriptUnresolved.push(...lowcodeExtracted.unresolved);
        }
        if (status >= 200 && status < 300) {
          const jsonDicts = extractJsonDictCandidates(parsedResp, parsedUrl);
          for (const d of jsonDicts) observedDicts.push(d);
        }
      } catch {
        // non-json response
      }
    }

    const queryParams = {};
    const effectiveStatusPre = classifyEnvelopeResponseStatus(status, parsedResp);
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      queryParams[k] = { type: 'string', required: false, example: sanitizeExampleValue(k, v) };
      if (
        trustedAuth &&
        effectiveStatusPre >= 200 &&
        effectiveStatusPre < 300 &&
        QUERY_AUTH_TOKEN_RE.test(k) &&
        v &&
        v !== '<redacted>' &&
        v !== '<redacted-jwt>' &&
        !/^\{\{.*\}\}$/.test(v)
      ) {
        queryTokens[k] = v;
      }
    }
    for (const qp of req.queryString || []) {
      if (qp?.name && !queryParams[qp.name]) {
        queryParams[qp.name] = { type: 'string', required: false, example: sanitizeExampleValue(qp.name, qp.value) };
        const qv = String(qp.value ?? '');
        if (
          trustedAuth &&
          effectiveStatusPre >= 200 &&
          effectiveStatusPre < 300 &&
          QUERY_AUTH_TOKEN_RE.test(qp.name) &&
          qv &&
          qv !== '<redacted>' &&
          qv !== '<redacted-jwt>' &&
          !/^\{\{.*\}\}$/.test(qv)
        ) {
          queryTokens[qp.name] = qv;
        }
      }
    }

    const parsedBody = parseHarPostData(req.postData, rawContentType);
    const effectiveContentType =
      parsedBody.contentType ||
      (rawContentType ? rawContentType.split(';')[0].trim().toLowerCase() : '');

    const hasCsrfHeader = Boolean(reqHeaders['x-csrf-token'] || reqHeaders['x-xsrf-token']);

    // Honest evidence grading by effective HTTP status + enterprise HTTP-200 JSON error envelopes:
    // 2xx -> runtime_verified; 403 (HTTP or envelope) -> pruned_403; 401/404/5xx -> discovered!
    const effectiveStatus = classifyEnvelopeResponseStatus(status, parsedResp);
    let readiness;
    let evidence;
    if (effectiveStatus === 403) {
      readiness = 'FORBIDDEN';
      evidence = ['runtime', 'har'];
    } else if (effectiveStatus >= 200 && effectiveStatus < 300) {
      readiness = 'VERIFIED_READY';
      evidence = ['runtime', 'har'];
    } else if (effectiveStatus === 401) {
      readiness = 'AUTH_REQUIRED';
      evidence = ['bundle'];
    } else {
      readiness = 'FAILED';
      evidence = ['bundle'];
    }

    const sampleResponse = summarizeSampleResponse(status, parsedResp);
    runtimeCandidates.push({
      method,
      url: parsedUrl.pathname,
      origin: parsedUrl.origin !== primaryOrigin ? parsedUrl.origin : undefined,
      contentType: effectiveContentType || undefined,
      responseContentType: respMime || undefined,
      signingHeaders: signingHeaders.length > 0 ? [...new Set(signingHeaders)] : undefined,
      requiresBrowserContext: signingHeaders.length > 0 ? true : undefined,
      operationName: parsedBody.operationName,
      graphqlType: parsedBody.graphqlType,
      graphqlQuery: parsedBody.graphqlQuery,
      queryParams,
      bodyParams: parsedBody.bodyParams,
      requiresCsrf: hasCsrfHeader,
      readiness,
      evidence,
      sourceFile: options.harName || 'import.har',
      sampleResponse,
      _responseShape: computeInformativeResponseShape(parsedResp, sampleResponse)
    });
  }

  groundObservedDictsOntoCandidates(runtimeCandidates, observedDicts);

  const hiddenFormTokenList = [...hiddenFormTokens];
  const extraApiOrigins = [...observedApiOrigins].filter((o) => o !== primaryOrigin);
  const session = {
    origin: primaryOrigin,
    apiOrigins: extraApiOrigins.length > 0 ? extraApiOrigins : undefined,
    cookies: [...cookieMap.values()],
    csrfHeaderName: csrfHeaderName || 'x-csrf-token',
    csrfToken,
    bearerToken,
    extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
    queryTokens: Object.keys(queryTokens).length > 0 ? queryTokens : undefined,
    hiddenFormTokens: hiddenFormTokenList.length > 0 ? hiddenFormTokenList : undefined,
    principal: principal || undefined,
    updatedAt: new Date().toISOString()
  };

  // Reverse credential scrubbing on captured URL paths + response-shape dynamic path parameter collapsing
  const knownSecrets = extractSessionSecretValues(session);
  for (const cand of runtimeCandidates) {
    if (typeof cand.url === 'string') {
      cand.url = scrubKnownSecretsFromPath(cand.url, knownSecrets);
    }
  }
  collapseDynamicPathSegments(runtimeCandidates);

  const compiledWorkflows = [];
  if (options.compileWorkflow !== false) {
    const wf = compileWorkflowFromHar(harJson, {
      baseUrl: primaryOrigin,
      apiBaseUrls: allowedApiOrigins,
      allowCrossOrigin,
      goal: options.workflowGoal || '',
      workflowId: options.workflowId || ''
    });
    const explicitWorkflowRequested = Boolean(options.workflowGoal || options.workflowId);
    if (wf && ((explicitWorkflowRequested && wf.steps.length >= 1) || (wf.steps.length >= 2 && wf.totalDataFlowEdges >= 1))) {
      compiledWorkflows.push(wf);
    }
  }

  return {
    origin: primaryOrigin,
    session,
    runtimeCandidates,
    runtimeScriptCandidates,
    runtimeScriptUnresolved,
    runtimeScriptPermissionGates,
    runtimeScriptPrefixHints,
    runtimeScriptBaseUrls: [...runtimeScriptBaseUrls],
    hiddenFormTokens: hiddenFormTokenList,
    workflows: compiledWorkflows,
    runtimeScriptCount,
    trafficCount: runtimeCandidates.length,
    totalHarEntries: entries.length,
    source: 'har'
  };
}

export async function importHarFile(harPath, options = {}) {
  const raw = await fs.readFile(harPath, 'utf8');
  const parsed = JSON.parse(raw);
  return importHarObject(parsed, { ...options, harName: harPath });
}
