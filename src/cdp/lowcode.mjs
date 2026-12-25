export const SENSITIVE_EXAMPLE_FIELD_RE =
  /(?:^|[_.-])(password|passwd|pwd|paypwd|newpassword|oldpassword|newpwd|oldpwd|secret|clientsecret|appsecret|token|authtoken|accesstoken|refreshtoken|idtoken|jwt|auth|authorization|cookie|csrf|xsrf|otp|captcha|verifycode|smscode|pin|idcard|ssn|apikey|privatekey)(?:$|[_.-])/i;

export const RAW_JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/;
export const SAFE_TEMPLATE_PLACEHOLDER_RE =
  /^\{\{\s*\$?[a-zA-Z_][a-zA-Z0-9_-]{0,31}(?:\.[a-zA-Z_][a-zA-Z0-9_-]{0,31}){0,3}\s*\}\}$/;

export function isSafeTemplatePlaceholder(val) {
  return typeof val === 'string' && !RAW_JWT_RE.test(val) && SAFE_TEMPLATE_PLACEHOLDER_RE.test(val.trim());
}

const SENSITIVE_SUBSTR_TOKEN_RE =
  /(?:^|[a-z0-9])(Password|Passwd|Pwd|Secret|Token|Jwt|Cookie|Csrf|ApiKey|PrivateKey|AuthKey|VerifyCode|SmsCode|IdCard)$/;

export function isSensitiveParamKey(fieldName) {
  const s = String(fieldName || '').trim();
  if (!s) return false;
  if (SENSITIVE_EXAMPLE_FIELD_RE.test(s)) return true;
  if (SENSITIVE_SUBSTR_TOKEN_RE.test(s)) return true;
  return false;
}

export function sanitizeExampleValue(fieldName, val, depth = 0) {
  if (val === undefined || val === null) return undefined;
  if (isSafeTemplatePlaceholder(val)) return val;
  if (isSensitiveParamKey(fieldName)) return '<redacted>';
  if (typeof val === 'string') {
    if (val === '<redacted>' || val === '<redacted-jwt>') return val;
    if (RAW_JWT_RE.test(val)) return '<redacted-jwt>';
    return val;
  }
  if (depth >= 4) return undefined;
  if (Array.isArray(val)) {
    return val.slice(0, 8).map((item) => sanitizeExampleValue('', item, depth + 1));
  }
  if (typeof val === 'object') {
    /** @type {Record<string, any>} */
    const cleaned = {};
    for (const [k, v] of Object.entries(val).slice(0, 24)) {
      cleaned[k] = sanitizeExampleValue(k, v, depth + 1);
    }
    return cleaned;
  }
  return val;
}

const AUTH_ENVELOPE_CODES = new Set([401, 40001, 10001, 10002]);
const FORBIDDEN_ENVELOPE_CODES = new Set([403, 40003]);

/**
 * Normalize combined HTTP status + enterprise HTTP-200 JSON error envelopes
 * (e.g. `{ code: 403 }`, `{ code: 401 }`, `{ code: 40001 }`) into effective status.
 */
export function classifyEnvelopeResponseStatus(httpStatus, parsedResp) {
  const status = Number(httpStatus || 0);
  if (status === 403) return 403;
  if (status === 401) return 401;
  if (status >= 200 && status < 300 && parsedResp && typeof parsedResp === 'object' && !Array.isArray(parsedResp)) {
    const rawCode = parsedResp.code ?? parsedResp.errcode ?? parsedResp.statusCode ?? parsedResp.status;
    const numCode = typeof rawCode === 'number' ? rawCode : typeof rawCode === 'string' && /^\d+$/.test(rawCode.trim()) ? Number(rawCode.trim()) : NaN;
    if (FORBIDDEN_ENVELOPE_CODES.has(numCode)) return 403;
    if (AUTH_ENVELOPE_CODES.has(numCode)) return 401;
    if (parsedResp.success === false && /forbidden|no\s+permission|无权限|权限不足/i.test(String(parsedResp.message || parsedResp.msg || ''))) {
      return 403;
    }
    if (parsedResp.success === false && /unauthorized|not\s+logged\s+in|token\s+expired|未登录|登录已过期/i.test(String(parsedResp.message || parsedResp.msg || ''))) {
      return 401;
    }
  }
  return status;
}

export function parseRuntimePostBody(postData, rawContentType = '') {
  const ct = String(rawContentType || '').toLowerCase();
  const bodyParams = {};
  let operationName = '';
  let graphqlType = '';
  let graphqlQuery = '';
  let detectedContentType = '';

  if (!postData) {
    if (ct.includes('multipart/form-data')) detectedContentType = 'multipart/form-data';
    else if (ct.includes('application/x-www-form-urlencoded')) detectedContentType = 'application/x-www-form-urlencoded';
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  if (ct.includes('multipart/form-data') || /Content-Disposition:\s*form-data/i.test(postData)) {
    detectedContentType = 'multipart/form-data';
    for (const m of postData.matchAll(/Content-Disposition:\s*form-data;\s*name="([^"]+)"(?:;\s*filename="([^"]+)")?/gi)) {
      const fieldName = m[1];
      const isFile = Boolean(m[2]);
      bodyParams[fieldName] = { type: isFile ? 'file' : 'string', required: false };
    }
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  if (ct.includes('application/x-www-form-urlencoded') || (!postData.trim().startsWith('{') && /^[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)*$/.test(postData.trim()))) {
    detectedContentType = 'application/x-www-form-urlencoded';
    try {
      const sp = new URLSearchParams(postData);
      for (const [k, v] of sp.entries()) {
        bodyParams[k] = { type: 'string', required: false, example: sanitizeExampleValue(k, v) };
      }
    } catch {
      // ignore malformed
    }
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  try {
    const bodyObj = JSON.parse(postData);
    detectedContentType = 'application/json';
    if (bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj)) {
      if (bodyObj.operationName || bodyObj.query) {
        operationName = String(bodyObj.operationName || '');
        graphqlQuery = String(bodyObj.query || '');
        graphqlType = /^\s*mutation\b/i.test(graphqlQuery) ? 'mutation' : 'query';
        if (bodyObj.variables && typeof bodyObj.variables === 'object') {
          for (const [vk, vv] of Object.entries(bodyObj.variables)) {
            bodyParams[vk] = { type: typeof vv, required: false, example: sanitizeExampleValue(vk, vv) };
          }
        }
      } else {
        for (const [bk, bv] of Object.entries(bodyObj)) {
          bodyParams[bk] = { type: typeof bv, required: false, example: sanitizeExampleValue(bk, bv) };
        }
      }
    }
  } catch {
    // non-JSON
  }

  return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
}

export function summarizeSampleResponse(status, parsedResp) {
  if (!parsedResp || typeof parsedResp !== 'object') return undefined;
  if (Array.isArray(parsedResp)) {
    const firstKeys =
      parsedResp[0] && typeof parsedResp[0] === 'object' && !Array.isArray(parsedResp[0])
        ? Object.keys(parsedResp[0]).slice(0, 10)
        : undefined;
    return { status, keys: [], dataKeys: firstKeys, isList: true };
  }
  const keys = Object.keys(parsedResp).slice(0, 10);
  const dataVal = parsedResp.data;
  let dataKeys;
  let isList = false;
  if (Array.isArray(dataVal)) {
    isList = true;
    if (dataVal[0] && typeof dataVal[0] === 'object' && !Array.isArray(dataVal[0])) {
      dataKeys = Object.keys(dataVal[0]).slice(0, 10);
    }
  } else if (dataVal && typeof dataVal === 'object') {
    dataKeys = Object.keys(dataVal).slice(0, 10);
    const listArr = dataVal.list || dataVal.items || dataVal.records || dataVal.rows;
    if (Array.isArray(listArr)) {
      isList = true;
      if (listArr[0] && typeof listArr[0] === 'object' && !Array.isArray(listArr[0])) {
        dataKeys = [...new Set([...dataKeys, ...Object.keys(listArr[0])])].slice(0, 12);
      }
    }
  } else if (Array.isArray(parsedResp.list || parsedResp.items || parsedResp.records)) {
    isList = true;
  }
  return {
    status,
    keys,
    dataKeys: dataKeys && dataKeys.length > 0 ? dataKeys : undefined,
    isList: isList || undefined
  };
}

const LOWCODE_STATIC_EXT_RE =
  /\.(css|scss|less|js|mjs|cjs|png|jpe?g|svg|gif|webp|woff2?|ttf|eot|ico|html?|map|mp4|mp3|pdf|wasm|md|txt|xml)$/i;

function extractPlainObjectFields(obj) {
  const out = {};
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return out;
  for (const [k, v] of Object.entries(obj)) {
    if (!k || k.length > 64) continue;
    const isExpr = typeof v === 'object' && v !== null && v.type === 'JSExpression';
    out[k] = {
      type: isExpr ? 'string' : v === null ? 'string' : Array.isArray(v) ? 'array' : typeof v,
      required: false,
      example:
        !isExpr && (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
          ? sanitizeExampleValue(k, v)
          : undefined
    };
  }
  return out;
}

function normalizeLowcodeUri(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length < 2 || s.length > 260) return null;

  const dynLeading = s.match(/^(\/?[a-zA-Z0-9_.-]*(?:\{\{[^}]+\}\}|\$\{[^}]+\})[a-zA-Z0-9_.-]*)(\/[a-zA-Z0-9_.:/{}$-]+(?:\?.*)?)$/);
  if (dynLeading) {
    const prefixNorm = dynLeading[1].replace(/(?:\{\{\s*([^}]+)\s*\}\}|\$\{\s*([^}]+)\s*\})/g, (_, a, b) => {
      const token = String(a || b || 'param0').split(/[.[\]\s]+/).filter(Boolean).pop() || 'param0';
      return `:${token.replace(/[^a-zA-Z0-9_]/g, '') || 'param0'}`;
    });
    const prefixTemplate = prefixNorm.startsWith('/') ? prefixNorm : `/${prefixNorm}`;
    const tail = dynLeading[2].replace(/(?:\{\{\s*([^}]+)\s*\}\}|\$\{\s*([^}]+)\s*\})/g, (_, a, b) => {
      const token = String(a || b || 'param').split(/[.[\]\s]+/).filter(Boolean).pop() || 'param';
      return `:${token.replace(/[^a-zA-Z0-9_]/g, '') || 'param'}`;
    });
    if (LOWCODE_STATIC_EXT_RE.test(tail.split('?')[0])) return null;
    return { dynamicPrefix: true, prefixTemplate, rawPath: tail, pathTemplate: `${prefixTemplate}${tail}` };
  }

  const normalized = s.replace(/(?:\{\{\s*([^}]+)\s*\}\}|\$\{\s*([^}]+)\s*\})/g, (_, a, b) => {
    const token = String(a || b || 'param').split(/[.[\]\s]+/).filter(Boolean).pop() || 'param';
    return `:${token.replace(/[^a-zA-Z0-9_]/g, '') || 'param'}`;
  });
  const noQs = normalized.split('?')[0];
  if (LOWCODE_STATIC_EXT_RE.test(noQs)) return null;
  if (/^https?:\/\//i.test(normalized)) {
    const pathOnly = noQs.replace(/^https?:\/\/[^/]+/i, '');
    if (!pathOnly || pathOnly === '/') return null;
    return { dynamicPrefix: false, url: normalized };
  }
  if (!normalized.startsWith('/') || normalized === '/' || normalized.startsWith('//')) return null;
  if (!/^\/[a-zA-Z0-9_.:/-]+(\?.*)?$/.test(normalized) || !/[a-zA-Z]/.test(noQs)) return null;
  return { dynamicPrefix: false, url: normalized };
}

/**
 * Extract declarative API endpoints from Alibaba Lowcode Engine / enterprise lowcode page-schema
 * JSON payloads (`dataSource.list[].options.uri` / `url`, including JSON-stringified `schema`/`content`).
 */
export function extractLowcodeDataSourceCandidates(payload, sourcePathname = '') {
  const candidates = [];
  const unresolved = [];
  if (!payload || typeof payload !== 'object') return { candidates, unresolved };

  const schemaRoots = [];
  const tryPushRoot = (obj) => {
    if (!obj) return;
    if (typeof obj === 'string') {
      if (obj.length > 20 && obj.length <= 2 * 1024 * 1024 && obj.includes('dataSource') && obj.trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(obj);
          if (parsed && typeof parsed === 'object') schemaRoots.push(parsed);
        } catch {
          // ignore non-JSON string
        }
      }
      return;
    }
    if (typeof obj === 'object' && !Array.isArray(obj)) {
      schemaRoots.push(obj);
    }
  };

  tryPushRoot(payload);
  tryPushRoot(payload.data);
  tryPushRoot(payload.schema);
  tryPushRoot(payload.content);
  tryPushRoot(payload.pageSchema);
  if (payload.data && typeof payload.data === 'object') {
    tryPushRoot(payload.data.schema);
    tryPushRoot(payload.data.content);
    tryPushRoot(payload.data.pageSchema);
    tryPushRoot(payload.data.config);
  }

  const seenLists = new Set();
  const seenKeys = new Set();
  const sourceFile = `lowcode-schema:${String(sourcePathname || '').replace(/^\/+/, '') || 'page-schema'}`;

  for (const root of schemaRoots) {
    const list = root?.dataSource?.list;
    if (!Array.isArray(list) || list.length === 0 || seenLists.has(list)) continue;
    seenLists.add(list);

    for (const item of list.slice(0, 200)) {
      if (!item || typeof item !== 'object') continue;
      const opts = item.options && typeof item.options === 'object' ? item.options : item;
      const rawUri =
        typeof opts.uri === 'string'
          ? opts.uri
          : typeof opts.url === 'string'
            ? opts.url
            : typeof opts.path === 'string'
              ? opts.path
              : '';
      if (!rawUri) continue;

      const hasLowcodeSignal =
        /^(fetch|jsonp|http|request|ajax|axios)$/i.test(String(item.type || '')) ||
        typeof opts.method === 'string' ||
        opts.params !== undefined ||
        opts.data !== undefined ||
        opts.isInit !== undefined ||
        item.isInit !== undefined;
      if (!hasLowcodeSignal) continue;

      const norm = normalizeLowcodeUri(rawUri);
      if (!norm) continue;

      const rawMethod = String(opts.method || (opts.data || opts.body ? 'POST' : 'GET')).trim().toUpperCase();
      const method = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(rawMethod) ? rawMethod : 'GET';
      const isBodyMethod = method === 'POST' || method === 'PUT' || method === 'PATCH';
      const rawParamsObj = extractPlainObjectFields(opts.params);
      const rawBodyObj = extractPlainObjectFields(opts.data || opts.body);
      const queryParams = isBodyMethod && Object.keys(rawBodyObj).length === 0 ? {} : rawParamsObj;
      const bodyParams = isBodyMethod
        ? Object.keys(rawBodyObj).length > 0
          ? rawBodyObj
          : rawParamsObj
        : {};
      const symbolName = typeof item.id === 'string' ? item.id.slice(0, 64) : '';
      const dedupeKey = `${method}|${norm.dynamicPrefix ? norm.pathTemplate : norm.url}|${symbolName}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      if (norm.dynamicPrefix) {
        unresolved.push({
          method,
          methodExplicit: Boolean(opts.method),
          rawPath: norm.rawPath,
          pathTemplate: norm.pathTemplate,
          prefixTemplate: norm.prefixTemplate,
          unresolvedPrefix: true,
          reason: `Dynamic prefix in lowcode dataSource "${symbolName || 'unnamed'}" could not be statically resolved`,
          symbolName,
          queryParams,
          bodyParams,
          evidence: ['bundle'],
          extractionKind: 'object-literal',
          schemaSources: Object.keys(queryParams).length > 0 || Object.keys(bodyParams).length > 0 ? ['bundle-callsite'] : [],
          sourceFile
        });
      } else {
        candidates.push({
          method,
          methodExplicit: Boolean(opts.method),
          url: norm.url,
          symbolName,
          queryParams,
          bodyParams,
          evidence: ['bundle'],
          extractionKind: 'object-literal',
          schemaSources: Object.keys(queryParams).length > 0 || Object.keys(bodyParams).length > 0 ? ['bundle-callsite'] : [],
          sourceFile
        });
      }
    }
  }

  return { candidates, unresolved };
}
