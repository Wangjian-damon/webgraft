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

const BLOCKED_TELEMETRY_HOSTS =
  /(^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|sentry\.io|datadoghq\.com|segment\.io|mixpanel\.com|amplitude\.com|hotjar\.com|clarity\.ms|cdn\.jsdelivr\.net|unpkg\.com|fonts\.googleapis\.com|fonts\.gstatic\.com)$/i;
const SIGNING_HEADER_RE = /^(x-sign|x-signature|signature|sign|x-nonce|x-timestamp|x-encrypt|x-sm4|x-hmac)$/i;
const EXTRA_AUTH_HEADER_RE = /^(x-token|x-access-token|access-token|x-auth-token|token|satoken|x-tenant-id)$/i;
const SCRIPT_URL_EXT_RE = /\.(?:m?js|cjs)$/i;
const STATIC_NON_SCRIPT_EXT_RE =
  /\.(?:css|scss|less|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|wasm|pdf)$/i;
const NON_API_MIME_RE = /^(?:text\/html|text\/css|image\/|font\/|audio\/|video\/)/i;
const JS_MIME_RE = /(?:javascript|ecmascript)/i;
const API_LIKE_PATH_RE = /\/(api|gateway|graphql|gql|trpc|rpc|rest|v\d+|[a-z0-9_-]+-proxy)(\/|$)/i;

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
  let principal = null;

  const runtimeCandidates = [];
  const runtimeScriptCandidates = [];
  const runtimeScriptUnresolved = [];
  const runtimeScriptPermissionGates = [];
  const runtimeScriptPrefixHints = [];
  const runtimeScriptBaseUrls = new Set();
  const seenScriptUrls = new Set();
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
      } catch {
        // non-json response
      }
    }

    const queryParams = {};
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      queryParams[k] = { type: 'string', required: false, example: sanitizeExampleValue(k, v) };
    }
    for (const qp of req.queryString || []) {
      if (qp?.name && !queryParams[qp.name]) {
        queryParams[qp.name] = { type: 'string', required: false, example: sanitizeExampleValue(qp.name, qp.value) };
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
      sampleResponse: summarizeSampleResponse(status, parsedResp)
    });
  }

  const extraApiOrigins = [...observedApiOrigins].filter((o) => o !== primaryOrigin);
  const session = {
    origin: primaryOrigin,
    apiOrigins: extraApiOrigins.length > 0 ? extraApiOrigins : undefined,
    cookies: [...cookieMap.values()],
    csrfHeaderName: csrfHeaderName || 'x-csrf-token',
    csrfToken,
    bearerToken,
    extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
    principal: principal || undefined,
    updatedAt: new Date().toISOString()
  };

  return {
    origin: primaryOrigin,
    session,
    runtimeCandidates,
    runtimeScriptCandidates,
    runtimeScriptUnresolved,
    runtimeScriptPermissionGates,
    runtimeScriptPrefixHints,
    runtimeScriptBaseUrls: [...runtimeScriptBaseUrls],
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
