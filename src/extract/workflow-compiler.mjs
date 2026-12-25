/**
 * Trace-to-Workflow Composite Business Capability Compiler.
 *
 * Compiles a noisy browser HAR 1.2 recording of a real business flow into a deterministic,
 * parameterized, zero-secret Composite Workflow IR:
 *   1. Enforces origin allowlisting (`isAllowedApiOrigin`) and prunes static assets, CORS
 *      preflights, telemetry, background polling & failed requests.
 *   2. Splits single-URL OA RPC actions (?method=... / body action=...) cleanly.
 *   3. Synthesizes cross-step data-flow bindings (including HTML hidden formTokens and
 *      data-flow-driven dynamic path segments with unique multi-segment placeholders)
 *      while rejecting coincidental value traps and requiring key/code affinity for dict enums.
 *   4. Never downgrades mutating HTML-returning POST/PUT/DELETE steps to READ.
 *   5. Performs causal backward slicing, sanitizes defaults/dicts against secret leaks,
 *      and collapses multi-step writes into a single fail-closed human approval gate.
 */

import { isAllowedApiOrigin } from '../cdp/browser.mjs';
import {
  classifyEnvelopeResponseStatus,
  isSafeTemplatePlaceholder,
  isSensitiveParamKey,
  RAW_JWT_RE,
  sanitizeExampleValue
} from '../cdp/lowcode.mjs';
import {
  classifySafetyDetailed,
  detectRpcActionParam,
  isMutatingSafety,
  splitIdentifierWords
} from '../ir/schema.mjs';

const BLOCKED_TELEMETRY_HOSTS =
  /(^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|sentry\.io|datadoghq\.com|segment\.io|mixpanel\.com|amplitude\.com|hotjar\.com|clarity\.ms|cdn\.jsdelivr\.net|unpkg\.com|fonts\.googleapis\.com|fonts\.gstatic\.com)$/i;
const STATIC_EXT_RE =
  /\.(?:js|mjs|cjs|css|scss|less|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|wasm|pdf)$/i;
const NOISE_PATH_RE =
  /(?:^|\/)(?:heartbeat|ping|health|healthz|readyz|metrics|beacon|telemetry|analytics|log\/collect|unread|notify\/poll|socket\.io|sockjs)(?:\/|$)/i;
const PAGINATION_OR_BOILERPLATE_KEYS = new Set([
  'page', 'pageno', 'pagenum', 'pagesize', 'limit', 'offset', 'size', 'perpage',
  'sort', 'sortby', 'orderby', 'order', 'dir', 'direction', 't', 'ts', 'timestamp', '_',
  'dicttype', 'dictcode', 'locale', 'lang', 'language'
]);
const TRIVIAL_UNBINDABLE_VALUES = new Set([
  '', '0', '1', '2', '3', '5', '10', '20', '50', '100', '200', '404', '500',
  'true', 'false', 'null', 'undefined', 'ok', 'success', 'fail', 'error',
  'asc', 'desc', 'zh', 'en', 'zh-cn', 'en-us', 'pending', 'active', 'draft', 'open', 'closed'
]);
const HEX_ID_SEG_RE = /^[0-9a-f]{16,}$/i;
const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ULID_SEG_RE = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i;
const ENTERPRISE_CODE_SEG_RE = /^(?:[A-Z]{2,8}[-_]\d{2,}[A-Za-z0-9_-]*|[A-Z]{2,8}(?:[-_][A-Z0-9]{2,}){1,3})$/;
const GATEWAY_OR_SERVICE_SEG_RE =
  /(?:^|[-_])(?:proxy|gateway|service|svc|portal|admin|console|micro|subapp|node\d*)(?:$|[-_])|^v\d+(?:\.\d+)?$/i;
const ENVELOPE_SCAFFOLD_FIELD_RE = /^actions\[\d+\]\.(?:type|url|method)$/i;
const ENVELOPE_HEADER_FIELD_RE = /(?:^|\.)headers\.[^.]+$/i;
const GENERIC_DICT_WORDS = new Set([
  'api', 'v1', 'v2', 'prod', 'system', 'dict', 'dicts', 'data', 'type', 'types',
  'common', 'do', 'get', 'list', 'query', 'options', 'items', 'rows', 'records', 'weaver', 'oa'
]);

const HIDDEN_TOKEN_EXACT_WORDS = new Set([
  'token',
  'verificationtoken',
  'jwt',
  'jwttoken',
  'satoken',
  'accesstoken',
  'authtoken',
  'idtoken',
  'refreshtoken',
  'csrftoken',
  'xsrftoken',
  'xtoken',
  'ssoticket',
  'casticket',
  'authticket',
  'loginticket'
]);
const CSRF_EXACT_WORDS = new Set(['csrf', 'xsrf', 'antiforgery', 'verificationtoken', 'csrftoken', 'xsrftoken']);
const TRANSPORT_ACTION_TYPES = new Set(['fetch', 'http', 'https', 'request', 'ajax', 'axios', 'jsonp', 'xhr', 'rpc', 'call', 'api']);

function isHiddenTokenFieldName(name = '') {
  const words = splitIdentifierWords(name);
  if (words.length === 0) return false;
  const set = new Set(words);
  const last = words[words.length - 1];
  if (set.has('csrf') || set.has('xsrf') || set.has('nonce') || set.has('antiforgery')) return true;
  if (HIDDEN_TOKEN_EXACT_WORDS.has(last) || set.has('csrftoken') || set.has('xsrftoken')) return true;
  if (last === 'guard' && (set.has('csrf') || set.has('xsrf') || set.has('form'))) return true;
  if (last === 'ticket' && (set.has('sso') || set.has('cas') || set.has('auth') || set.has('login') || set.has('form'))) {
    return true;
  }
  return false;
}

function classifySessionTokenSource(name = '') {
  const words = splitIdentifierWords(name);
  const set = new Set(words);
  const last = words[words.length - 1] || '';
  if (
    CSRF_EXACT_WORDS.has(last) ||
    [...set].some((w) => CSRF_EXACT_WORDS.has(w)) ||
    (last === 'guard' && (set.has('csrf') || set.has('xsrf') || set.has('form')))
  ) {
    return 'csrf';
  }
  return 'token';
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

function getHeader(headers = [], name = '') {
  const target = name.toLowerCase();
  for (const h of headers || []) {
    if (String(h?.name || '').toLowerCase() === target) return String(h.value || '');
  }
  return '';
}

function parseRequestBody(postData, rawContentType = '') {
  if (!postData) return { kind: 'none', contentType: '', parsed: null };
  const ct = String(rawContentType || postData.mimeType || '').split(';')[0].trim().toLowerCase();
  const text = String(postData.text || '');

  if (ct.includes('json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
    try {
      return { kind: 'json', contentType: 'application/json', parsed: JSON.parse(text) };
    } catch {
      // fall through
    }
  }
  if (ct.includes('x-www-form-urlencoded') || (Array.isArray(postData.params) && postData.params.length > 0 && !ct.includes('multipart'))) {
    const obj = {};
    if (Array.isArray(postData.params) && postData.params.length > 0 && !text) {
      for (const p of postData.params) {
        if (p?.name) obj[p.name] = p.value ?? '';
      }
    } else {
      for (const [k, v] of new URLSearchParams(text)) obj[k] = v;
    }
    return { kind: 'form-urlencoded', contentType: 'application/x-www-form-urlencoded', parsed: obj };
  }
  if (ct.includes('multipart')) {
    const obj = {};
    if (Array.isArray(postData.params) && postData.params.length > 0) {
      for (const p of postData.params) {
        if (p?.name) obj[p.name] = p.fileName ? `<file:${p.fileName}>` : String(p.value ?? '');
      }
    } else {
      for (const m of text.matchAll(/name="([^"]+)"(?:\s*;\s*filename="([^"]+)")?[\r\n]+(?:[^\r\n]+[\r\n]+)*[\r\n]+([^\r\n]*)/g)) {
        obj[m[1]] = m[2] ? `<file:${m[2]}>` : m[3] || '';
      }
    }
    return { kind: 'multipart', contentType: 'multipart/form-data', parsed: obj };
  }
  return { kind: ct || 'raw', contentType: ct, parsed: null };
}

function isDictOptionArray(arr) {
  if (!Array.isArray(arr) || arr.length < 2 || arr.length > 100) return false;
  let valid = 0;
  for (const it of arr) {
    if (!it || typeof it !== 'object' || Array.isArray(it)) return false;
    const rawVal = it.dictValue ?? it.value ?? it.code ?? it.key;
    const rawLabel = it.dictLabel ?? it.label ?? it.text ?? it.name ?? it.title;
    if (rawVal !== undefined && rawVal !== null && rawLabel !== undefined && rawLabel !== null) {
      valid += 1;
    }
  }
  return valid >= 2 && valid >= Math.ceil(arr.length * 0.8);
}

function extractDictEntriesFromArray(arr) {
  const out = [];
  for (const it of arr) {
    const val = String(it.dictValue ?? it.value ?? it.code ?? it.key ?? '').trim();
    const label = String(it.dictLabel ?? it.label ?? it.text ?? it.name ?? it.title ?? '').trim();
    if (!val || val.length > 64 || label.length > 64) continue;
    if (RAW_JWT_RE.test(val) || RAW_JWT_RE.test(label)) continue;
    if (!out.some((e) => e.value === val)) out.push({ value: val, label: label || val });
  }
  return out;
}

/**
 * Flatten JSON object leaves while flagging multi-item dict/options arrays separately so
 * option values are treated as selectable enum choices rather than hardcoded plumbing bindings.
 */
function inspectJsonResponse(parsed, hintBaseTokens = []) {
  const scalarLeaves = [];
  const dictArrays = [];

  const visit = (node, p = '', keyHint = '', depth = 0) => {
    if (depth > 5 || node == null || scalarLeaves.length > 300) return;
    if (Array.isArray(node)) {
      if (isDictOptionArray(node)) {
        const entries = extractDictEntriesFromArray(node);
        if (entries.length >= 2) {
          const hintTokens = new Set([
            ...hintBaseTokens,
            ...splitIdentifierWords(keyHint).filter((w) => w.length >= 2 && !GENERIC_DICT_WORDS.has(w))
          ]);
          dictArrays.push({ path: p, entries, hintTokens });
        }
        return; // Do NOT emit options[0].value as a deterministic single-value binding!
      }
      for (let i = 0; i < Math.min(node.length, 5); i++) {
        visit(node[i], `${p}[${i}]`, keyHint, depth + 1);
      }
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        visit(v, p ? `${p}.${k}` : k, k, depth + 1);
      }
      return;
    }
    scalarLeaves.push({
      path: p,
      leafKey: p.split('.').pop()?.replace(/\[\d+\]$/, '') || '',
      val: node,
      strVal: String(node),
      type: typeof node
    });
  };
  visit(parsed);
  return { scalarLeaves, dictArrays };
}

function flattenRequestLeaves(obj, prefix = '', depth = 0, out = []) {
  if (depth > 4 || obj == null || out.length > 200) return out;
  if (Array.isArray(obj)) {
    for (let i = 0; i < Math.min(obj.length, 5); i++) flattenRequestLeaves(obj[i], `${prefix}[${i}]`, depth + 1, out);
    return out;
  }
  if (typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) flattenRequestLeaves(v, prefix ? `${prefix}.${k}` : k, depth + 1, out);
    return out;
  }
  out.push({ path: prefix, leafKey: prefix.split('.').pop()?.replace(/\[\d+\]$/, '') || '', val: obj, strVal: String(obj), type: typeof obj });
  return out;
}

function extractHtmlHiddenInputs(htmlText = '') {
  const out = [];
  for (const m of htmlText.matchAll(/<input\b[^>]*type=["']?hidden["']?[^>]*>/gi)) {
    const nameM = m[0].match(/\bname=(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/i);
    const valM = m[0].match(/\bvalue=(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i);
    const name = (nameM?.[1] || nameM?.[2] || nameM?.[3] || '').trim();
    const value = valM?.[1] ?? valM?.[2] ?? valM?.[3] ?? '';
    if (name && value) {
      out.push({ name, value });
    }
  }
  return out;
}

function hasKeyAffinity(targetKey = '', sourceKey = '') {
  const a = splitIdentifierWords(targetKey);
  const b = splitIdentifierWords(sourceKey);
  if (a.length === 0 || b.length === 0) return false;
  const setB = new Set(b);
  const generic = new Set(['id', 'code', 'no', 'num', 'name', 'type', 'val', 'value', 'data', 'key', 'status']);
  const exactOverlap = a.filter((w) => setB.has(w));
  if (exactOverlap.some((w) => !generic.has(w))) return true;
  if (targetKey.toLowerCase() === sourceKey.toLowerCase()) return true;
  return false;
}

function matchesDictWithAffinity(paramName, rawStrVal, dictHit) {
  if (!dictHit) return false;
  const pTokens = splitIdentifierWords(paramName).filter((w) => w.length >= 2 && !GENERIC_DICT_WORDS.has(w));
  if (pTokens.some((t) => dictHit.hintTokens.has(t))) return true;
  // Allow non-numeric domain-specific codes (e.g. "LV_ANNUAL", "TRAVEL") even when URL has no dictType hint;
  // NEVER bind bare short digits ("1", "2") onto unrelated params like `days: 2`!
  if (rawStrVal.length >= 3 && !/^\d+(?:\.\d+)?$/.test(rawStrVal) && /[a-zA-Z]/.test(rawStrVal)) {
    return true;
  }
  return false;
}

function isBindableValue(producer, targetKey = '') {
  const s = String(producer.strVal ?? '').trim();
  if (!s || s.length < 3 || s.length > 160) return false;
  if (TRIVIAL_UNBINDABLE_VALUES.has(s.toLowerCase())) return false;
  if (producer.type === 'boolean') return false;

  if (producer.type === 'number' || /^\d+(?:\.\d+)?$/.test(s)) {
    const num = Number(s);
    if (!Number.isFinite(num) || Math.abs(num) <= 100) return false;
    return hasKeyAffinity(targetKey, producer.leafKey) || /^\d{4,}$/.test(s);
  }

  return true;
}

function looksLikeDynamicIdSegment(seg = '') {
  if (!seg || seg.length < 2) return false;
  if (GATEWAY_OR_SERVICE_SEG_RE.test(seg)) return false;
  if (/^\d+$/.test(seg)) return true;
  if (UUID_SEG_RE.test(seg)) return true;
  if (HEX_ID_SEG_RE.test(seg) && /\d/.test(seg)) return true;
  if (ULID_SEG_RE.test(seg) && /\d/.test(seg) && /[a-z]/i.test(seg)) return true;
  if (ENTERPRISE_CODE_SEG_RE.test(seg) && /\d/.test(seg)) return true;
  return false;
}

function classifyEnvelopeBatchSafety(method, bodyParsed, baseSafetyInfo) {
  if (method !== 'POST' || !bodyParsed || typeof bodyParsed !== 'object' || Array.isArray(bodyParsed)) {
    return baseSafetyInfo;
  }
  if (!Array.isArray(bodyParsed.actions) || bodyParsed.actions.length === 0) {
    return baseSafetyInfo;
  }
  // Never downgrade a path that already has an explicit mutating/dangerous verb!
  const baseRule = baseSafetyInfo?.safetyEvidence?.rule || '';
  const canInspectInner = baseRule === 'unknown_post_default_write' || baseSafetyInfo.safety === 'READ_POST';
  let sawDangerous = baseSafetyInfo.safety === 'DANGEROUS_WRITE';
  let sawWrite = baseSafetyInfo.safety === 'WRITE' && baseRule !== 'unknown_post_default_write';
  let allRead = canInspectInner;

  for (const act of bodyParsed.actions) {
    if (!act || typeof act !== 'object' || Array.isArray(act)) {
      sawWrite = true;
      allRead = false;
      continue;
    }
    const innerMethod = typeof act.method === 'string' && act.method.trim() ? act.method.trim().toUpperCase() : 'POST';
    const rawInnerUrl = typeof act.url === 'string' ? act.url.trim() : '';
    const innerType = typeof act.type === 'string' ? act.type.trim() : '';
    if (!rawInnerUrl) {
      sawWrite = true;
      allRead = false;
      continue;
    }

    let innerPath = rawInnerUrl;
    const innerQueryMeta = {};
    try {
      const parsedInner = new URL(rawInnerUrl, 'http://envelope.local');
      innerPath = parsedInner.pathname || rawInnerUrl;
      for (const [k, v] of parsedInner.searchParams.entries()) {
        innerQueryMeta[k] = { type: 'string', example: v };
      }
    } catch {
      innerPath = rawInnerUrl.split('?')[0] || rawInnerUrl;
    }
    if (act.query && typeof act.query === 'object' && !Array.isArray(act.query)) {
      for (const [k, v] of Object.entries(act.query)) {
        if (v !== undefined && v !== null && typeof v !== 'object') {
          innerQueryMeta[k] = { type: typeof v, example: String(v) };
        }
      }
    }
    const innerBodyMeta = {};
    const innerPayload = act.body ?? act.data ?? act.params;
    if (innerPayload && typeof innerPayload === 'object' && !Array.isArray(innerPayload)) {
      for (const [k, v] of Object.entries(innerPayload)) {
        if (v !== undefined && v !== null && typeof v !== 'object') {
          innerBodyMeta[k] = { type: typeof v, example: String(v) };
        }
      }
    }

    const innerRpc = detectRpcActionParam({
      pathTemplate: innerPath,
      queryParams: innerQueryMeta,
      bodyParams: innerBodyMeta,
      forceRpc: true
    });
    const semanticActionKey =
      innerRpc?.actionKey ||
      (innerType && !TRANSPORT_ACTION_TYPES.has(innerType.toLowerCase()) ? `type=${innerType}` : '');

    const innerSafety = classifySafetyDetailed({
      method: innerMethod,
      pathTemplate: innerPath,
      actionKey: semanticActionKey,
      evidence: ['runtime', 'har']
    });
    if (innerSafety.safety === 'DANGEROUS_WRITE') {
      sawDangerous = true;
      allRead = false;
    } else if (isMutatingSafety(innerSafety.safety)) {
      sawWrite = true;
      allRead = false;
    } else if (innerMethod !== 'GET' && innerMethod !== 'HEAD' && innerSafety.safety !== 'READ_POST') {
      sawWrite = true;
      allRead = false;
    }
  }

  if (sawDangerous) {
    return { ...baseSafetyInfo, safety: 'DANGEROUS_WRITE' };
  }
  if (sawWrite) {
    return { ...baseSafetyInfo, safety: 'WRITE' };
  }
  if (allRead) {
    return { ...baseSafetyInfo, safety: 'READ_POST' };
  }
  return baseSafetyInfo;
}

function pickBestProducer(candidates, targetKey = '', isPathTarget = false) {
  if (!candidates || candidates.length === 0) return null;
  let best = null;
  let bestScore = -1;
  for (const prod of candidates) {
    if (!isBindableValue(prod, targetKey)) continue;
    let score = 10;
    if (prod.isHtmlHidden) score += 25;
    if (!isPathTarget && targetKey) {
      if (targetKey.toLowerCase() === prod.leafKey.toLowerCase()) score += 40;
      else if (hasKeyAffinity(targetKey, prod.leafKey)) score += 20;
    }
    score += prod.stepIndex * 0.01;
    if (score > bestScore) {
      bestScore = score;
      best = prod;
    }
  }
  return best;
}

function generateWorkflowId(steps, goal = '') {
  const lastMutating = [...steps].reverse().find((s) => isMutatingSafety(s.safety));
  const anchor = lastMutating || steps[steps.length - 1];
  if (!anchor) return 'workflow.custom';
  const segs = anchor.path.split('/').filter((s) => s && !/^api$/i.test(s) && !/^v\d+$/i.test(s) && !s.startsWith(':'));
  const domain = (segs[0] || 'workflow').replace(/[^a-zA-Z0-9_]/g, '_').toLowerCase();
  const action = anchor.actionKey
    ? anchor.actionKey.split('=').slice(1).join('=')
    : segs.slice(1).join('_') || anchor.method.toLowerCase();
  const cleanAction = action.replace(/[^a-zA-Z0-9_]/g, '_').replace(/^_+|_+$/g, '');
  if (cleanAction) return `${domain}.${cleanAction}`;
  const goalSlug = splitIdentifierWords(goal).slice(0, 3).join('_');
  return `${domain}.${goalSlug || 'flow'}`;
}

/**
 * Compile a HAR 1.2 recording into a single Composite Workflow IR.
 * Returns `null` when the recording has fewer than 1 valid causal steps.
 *
 * @param {any} harJson
 * @param {{ baseUrl?: string, apiBaseUrls?: string[], allowCrossOrigin?: boolean, goal?: string, workflowId?: string }} [options]
 */
export function compileWorkflowFromHar(harJson, options = {}) {
  const entries = Array.isArray(harJson?.log?.entries) ? harJson.log.entries : [];
  if (entries.length === 0) return null;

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
        if (/^https?:$/i.test(u.protocol) && !BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) {
          primaryOrigin = u.origin;
          break;
        }
      } catch {
        // continue
      }
    }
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

  // Pass 1: Enforce origin allowlist, filter noise & extract raw structured records
  const rawRecords = [];
  for (const entry of entries) {
    const req = entry?.request;
    const res = entry?.response;
    if (!req?.url) continue;

    const method = String(req.method || 'GET').toUpperCase();
    if (method === 'OPTIONS' || method === 'HEAD') continue;

    let u;
    try {
      u = new URL(String(req.url));
    } catch {
      continue;
    }
    if (!/^https?:$/i.test(u.protocol)) continue;
    if (BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) continue;
    if (
      primaryOrigin &&
      !isAllowedApiOrigin(u.origin, primaryOrigin, { allowedApiOrigins, allowCrossOrigin })
    ) {
      continue;
    }
    if (STATIC_EXT_RE.test(u.pathname)) continue;
    if (NOISE_PATH_RE.test(u.pathname)) continue;

    const status = Number(res?.status || 0);
    if (status < 200 || status >= 300) continue;

    const respMime = String(getHeader(res?.headers, 'content-type') || res?.content?.mimeType || '')
      .split(';')[0]
      .trim()
      .toLowerCase();
    if (/^(?:image|font|audio|video)\/|text\/css|javascript|ecmascript/i.test(respMime)) continue;

    const rawCt = getHeader(req.headers, 'content-type') || req.postData?.mimeType || '';
    const body = parseRequestBody(req.postData, rawCt);
    const queryObj = Object.fromEntries([...u.searchParams.entries()]);
    const queryParamMeta = Object.fromEntries(
      Object.entries(queryObj).map(([k, v]) => [k, { type: 'string', example: v }])
    );
    const bodyLeaves = body.parsed && typeof body.parsed === 'object' ? flattenRequestLeaves(body.parsed) : [];
    const bodyParamMeta = Object.fromEntries(
      bodyLeaves.map((l) => [l.path, { type: l.type, example: l.val }])
    );

    const respText = decodeHarContent(res?.content);
    let respKind = 'other';
    let parsedResp = null;
    let htmlHiddenInputs = [];
    if (respMime.includes('json') || respText.trim().startsWith('{') || respText.trim().startsWith('[')) {
      try {
        parsedResp = JSON.parse(respText);
        respKind = 'json';
      } catch {
        // ignore
      }
    } else if (respMime.includes('html') || /^\s*<!doctype|^\s*<html/i.test(respText)) {
      respKind = 'html';
      htmlHiddenInputs = extractHtmlHiddenInputs(respText);
      // Only drop read-only GET HTML navigations with no hidden tokens; NEVER silently drop mutating POST/PUT/DELETE HTML responses!
      const preRpc = detectRpcActionParam({ pathTemplate: u.pathname, queryParams: queryParamMeta, bodyParams: bodyParamMeta });
      const preSafety = classifySafetyDetailed({
        method,
        pathTemplate: u.pathname,
        actionKey: preRpc?.actionKey || '',
        evidence: ['runtime', 'har']
      });
      if (htmlHiddenInputs.length === 0 && !isMutatingSafety(preSafety.safety)) continue;
    }

    if (respKind === 'json' && parsedResp) {
      const effStatus = classifyEnvelopeResponseStatus(status, parsedResp);
      if (effStatus < 200 || effStatus >= 300) continue;
    }

    const urlHintStr = [
      u.pathname,
      ...[...u.searchParams.entries()]
        .filter(([k]) => !/^(method|action|cmd|op|token|sign|t|ts|timestamp|_)$/i.test(k))
        .map(([k, v]) => `${k} ${v}`)
    ].join(' ');
    const hintBaseTokens = splitIdentifierWords(urlHintStr).filter((w) => w.length >= 2 && !GENERIC_DICT_WORDS.has(w));
    const jsonInfo =
      respKind === 'json' && parsedResp
        ? inspectJsonResponse(parsedResp, hintBaseTokens)
        : { scalarLeaves: [], dictArrays: [] };

    rawRecords.push({
      method,
      origin: u.origin,
      host: u.host,
      pathname: u.pathname,
      queryObj,
      queryParamMeta,
      body,
      bodyLeaves,
      bodyParamMeta,
      respKind,
      htmlHiddenInputs,
      scalarLeaves: jsonInfo.scalarLeaves,
      dictArrays: jsonInfo.dictArrays
    });
  }

  if (rawRecords.length === 0) return null;

  // Detect multi-action RPC on plain paths across records
  const rpcActionSets = new Map();
  for (const r of rawRecords) {
    const rpc = detectRpcActionParam({
      pathTemplate: r.pathname,
      queryParams: r.queryParamMeta,
      bodyParams: r.bodyParamMeta,
      forceRpc: true
    });
    if (rpc) {
      const k = `${r.host}|${r.method} ${r.pathname}`;
      if (!rpcActionSets.has(k)) rpcActionSets.set(k, new Set());
      rpcActionSets.get(k).add(rpc.actionKey);
    }
  }
  const multiActionKeys = new Set([...rpcActionSets.entries()].filter(([, s]) => s.size >= 2).map(([k]) => k));

  // Pass 2: Forward data-flow synthesis across rawRecords
  const producersByVal = new Map();
  const dictLookupByVal = new Map();
  const compiledRecords = [];

  for (let i = 0; i < rawRecords.length; i++) {
    const r = rawRecords[i];
    const forceRpc = multiActionKeys.has(`${r.host}|${r.method} ${r.pathname}`);
    const rpc = detectRpcActionParam({
      pathTemplate: r.pathname,
      queryParams: r.queryParamMeta,
      bodyParams: r.bodyParamMeta,
      forceRpc
    });
    const actionKey = rpc?.actionKey || '';
    const actionParam = rpc ? { in: rpc.in, name: rpc.name, value: rpc.value } : undefined;

    const bindings = [];
    const seenEdge = new Set();
    const pathInputs = [];
    const consumedDictSteps = new Set();

    // 2a. Path segments: unique placeholders (:id for first dynamic seg, :id2, :id3... for subsequent ones!)
    const segs = r.pathname.split('/');
    let dynSegCount = 0;
    const normSegs = segs.map((seg) => {
      if (!seg) return '';
      let decodedSeg = seg;
      try {
        if (seg.includes('%')) decodedSeg = decodeURIComponent(seg);
      } catch {
        // keep raw seg
      }
      const prod =
        pickBestProducer(producersByVal.get(seg), 'id', true) ||
        (decodedSeg !== seg ? pickBestProducer(producersByVal.get(decodedSeg), 'id', true) : null);
      if (prod) {
        dynSegCount += 1;
        const placeholder = dynSegCount === 1 ? 'id' : `id${dynSegCount}`;
        const edgeSig = `path.:${placeholder}<-${prod.rawIdx}:${prod.path}`;
        if (!seenEdge.has(edgeSig)) {
          seenEdge.add(edgeSig);
          bindings.push({ target: `path.:${placeholder}`, fromRawIdx: prod.rawIdx, fromPath: prod.path });
        }
        return `:${placeholder}`;
      }
      if (looksLikeDynamicIdSegment(decodedSeg)) {
        dynSegCount += 1;
        const placeholder = dynSegCount === 1 ? 'id' : `id${dynSegCount}`;
        const selfMatch = r.scalarLeaves.find((l) => (l.strVal === seg || l.strVal === decodedSeg) && l.leafKey);
        const inferredName = selfMatch ? selfMatch.leafKey : placeholder;
        pathInputs.push({ name: inferredName, segPlaceholder: placeholder, rawVal: decodedSeg });
        return `:${placeholder}`;
      }
      return seg;
    });
    const pathTemplate = normSegs.join('/') || '/';

    // 2b. Query params
    const unboundQuery = [];
    for (const [k, v] of Object.entries(r.queryObj)) {
      if (actionParam && actionParam.in === 'query' && actionParam.name.toLowerCase() === k.toLowerCase()) continue;
      const prod = pickBestProducer(producersByVal.get(v), k, false);
      if (prod) {
        const edgeSig = `query.${k}<-${prod.rawIdx}:${prod.path}`;
        if (!seenEdge.has(edgeSig)) {
          seenEdge.add(edgeSig);
          bindings.push({ target: `query.${k}`, fromRawIdx: prod.rawIdx, fromPath: prod.path });
        }
      } else {
        const dictHits = (dictLookupByVal.get(v) || []).filter((d) => matchesDictWithAffinity(k, v, d));
        for (const d of dictHits) consumedDictSteps.add(d.rawIdx);
        unboundQuery.push({ name: k, val: v, type: 'string', dictHit: dictHits[dictHits.length - 1] || null });
      }
    }

    // 2c. Body params
    const unboundBody = [];
    for (const leaf of r.bodyLeaves) {
      if (actionParam && actionParam.in === 'body' && actionParam.name.toLowerCase() === leaf.path.toLowerCase()) continue;
      const prod = pickBestProducer(producersByVal.get(leaf.strVal), leaf.leafKey, false);
      if (prod) {
        const edgeSig = `body.${leaf.path}<-${prod.rawIdx}:${prod.path}`;
        if (!seenEdge.has(edgeSig)) {
          seenEdge.add(edgeSig);
          bindings.push({ target: `body.${leaf.path}`, fromRawIdx: prod.rawIdx, fromPath: prod.path });
        }
      } else {
        const dictHits = (dictLookupByVal.get(leaf.strVal) || []).filter((d) =>
          matchesDictWithAffinity(leaf.leafKey || leaf.path, leaf.strVal, d)
        );
        for (const d of dictHits) consumedDictSteps.add(d.rawIdx);
        unboundBody.push({
          name: leaf.path,
          leafKey: leaf.leafKey,
          val: leaf.val,
          type: leaf.type,
          dictHit: dictHits[dictHits.length - 1] || null
        });
      }
    }

    // NEVER downgrade mutating POST/PUT/DELETE or mutating-verb GET to READ just because respKind === 'html'!
    const baseSafetyInfo = classifySafetyDetailed({
      method: r.method,
      pathTemplate,
      actionKey,
      evidence: ['runtime', 'har']
    });
    const safetyInfo = classifyEnvelopeBatchSafety(r.method, r.body?.parsed, baseSafetyInfo);

    compiledRecords.push({
      rawIdx: i,
      method: r.method,
      origin: r.origin,
      host: r.host,
      path: pathTemplate,
      contentType: r.body.contentType || undefined,
      respKind: r.respKind,
      actionKey: actionKey || undefined,
      actionParam,
      safety: safetyInfo.safety,
      bindings,
      pathInputs,
      unboundQuery,
      unboundBody,
      consumedDictSteps
    });

    // Register outputs of record i for downstream steps.
    // Bounded deduplication by (leafKey, isHtmlHidden) per value: a newer producer with the same
    // leafKey strictly dominates older ones in pickBestProducer (higher recency, identical affinity),
    // eliminating O(E^2) bucket growth on large HARs while preserving exact data-flow edges!
    const registerProducer = (valStr, rec) => {
      let bucket = producersByVal.get(valStr);
      if (!bucket) {
        bucket = [];
        producersByVal.set(valStr, bucket);
      }
      const matchIdx = bucket.findIndex((p) => p.leafKey === rec.leafKey && p.isHtmlHidden === rec.isHtmlHidden);
      if (matchIdx !== -1) {
        bucket[matchIdx] = rec;
        return;
      }
      if (bucket.length >= 16) {
        bucket.shift();
      }
      bucket.push(rec);
    };

    for (const hi of r.htmlHiddenInputs) {
      registerProducer(hi.value, {
        rawIdx: i,
        stepIndex: i,
        path: `html.hidden.${hi.name}`,
        leafKey: hi.name,
        type: 'string',
        strVal: hi.value,
        isHtmlHidden: true
      });
    }
    for (const leaf of r.scalarLeaves) {
      registerProducer(leaf.strVal, {
        rawIdx: i,
        stepIndex: i,
        path: leaf.path,
        leafKey: leaf.leafKey,
        type: leaf.type,
        strVal: leaf.strVal,
        isHtmlHidden: false
      });
    }
    for (const d of r.dictArrays) {
      const dictKey = `${d.path}|${[...(d.hintTokens || [])].sort().join(',')}`;
      for (const e of d.entries) {
        let bucket = dictLookupByVal.get(e.value);
        if (!bucket) {
          bucket = [];
          dictLookupByVal.set(e.value, bucket);
        }
        const existingIdx = bucket.findIndex((x) => x.dictKey === dictKey);
        const rec = { rawIdx: i, dictKey, dictPath: d.path, entries: d.entries, hintTokens: d.hintTokens };
        if (existingIdx !== -1) bucket[existingIdx] = rec;
        else {
          if (bucket.length >= 16) bucket.shift();
          bucket.push(rec);
        }
      }
    }
  }

  // Pass 3: Causal Backward Slicing (Dead-Step Elimination)
  const mutatingIdxs = compiledRecords.filter((r) => isMutatingSafety(r.safety)).map((r) => r.rawIdx);
  const keptRawIdxs = new Set();

  if (mutatingIdxs.length > 0) {
    const queue = [...mutatingIdxs];
    for (const idx of queue) keptRawIdxs.add(idx);
    while (queue.length > 0) {
      const curIdx = queue.shift();
      const rec = compiledRecords[curIdx];
      for (const b of rec.bindings) {
        if (!keptRawIdxs.has(b.fromRawIdx)) {
          keptRawIdxs.add(b.fromRawIdx);
          queue.push(b.fromRawIdx);
        }
      }
      for (const dictIdx of rec.consumedDictSteps) {
        if (!keptRawIdxs.has(dictIdx)) {
          keptRawIdxs.add(dictIdx);
          queue.push(dictIdx);
        }
      }
    }
  } else {
    const connected = new Set();
    for (const rec of compiledRecords) {
      if (rec.bindings.length > 0) {
        connected.add(rec.rawIdx);
        for (const b of rec.bindings) connected.add(b.fromRawIdx);
      }
    }
    if (connected.size > 0) {
      for (const idx of connected) keptRawIdxs.add(idx);
    } else {
      for (const rec of compiledRecords) {
        if (rec.respKind !== 'html') keptRawIdxs.add(rec.rawIdx);
      }
    }
  }

  // Keep mutating HTML steps unconditionally; keep read-only HTML steps only if referenced by a downstream step
  const keptList = compiledRecords.filter((rec) => {
    if (!keptRawIdxs.has(rec.rawIdx)) return false;
    if (rec.respKind === 'html' && !isMutatingSafety(rec.safety)) {
      return compiledRecords.some(
        (other) => keptRawIdxs.has(other.rawIdx) && other.bindings.some((b) => b.fromRawIdx === rec.rawIdx)
      );
    }
    return true;
  });

  if (keptList.length === 0) return null;

  // Pass 4: Assign sequential step IDs (s1..sN), collect inputs, sanitized defaults & plumbing params
  const rawIdxToStepId = new Map();
  keptList.forEach((rec, idx) => rawIdxToStepId.set(rec.rawIdx, `s${idx + 1}`));

  const plumbingSet = new Set();
  const inputMap = new Map();
  const steps = [];

  const registerInput = (name, meta) => {
    if (!name || PAGINATION_OR_BOILERPLATE_KEYS.has(name.toLowerCase()) || isHiddenTokenFieldName(name)) return false;
    const prev = inputMap.get(name);
    if (!prev) {
      inputMap.set(name, {
        name,
        type: meta.type || 'string',
        required: true,
        ...(meta.enum ? { enum: meta.enum } : {}),
        ...(meta.enumLabels ? { enumLabels: meta.enumLabels } : {}),
        ...(meta.enumRef ? { enumRef: meta.enumRef } : {})
      });
    } else {
      if (meta.enum && !prev.enum) prev.enum = meta.enum;
      if (meta.enumLabels && !prev.enumLabels) prev.enumLabels = meta.enumLabels;
      if (meta.enumRef && !prev.enumRef) prev.enumRef = meta.enumRef;
    }
    return true;
  };

  const distinctHosts = new Set(keptList.map((r) => r.host));

  for (const rec of keptList) {
    const stepId = rawIdxToStepId.get(rec.rawIdx);
    const stepBindings = [];
    for (const b of rec.bindings) {
      const fromStep = rawIdxToStepId.get(b.fromRawIdx);
      if (!fromStep) continue;
      stepBindings.push({
        target: b.target,
        fromStep,
        fromPath: b.fromPath
      });
      const leafName = b.target.split('.').pop();
      if (leafName && !leafName.startsWith(':')) plumbingSet.add(leafName);
    }

    const staticDefaults = {};
    const inputBindings = [];
    const sessionBindings = [];
    const seenSessionTargets = new Set();
    const addSessionBinding = (target, paramName, source) => {
      if (seenSessionTargets.has(target)) return;
      seenSessionTargets.add(target);
      sessionBindings.push({ target, paramName, source });
    };

    for (const pi of rec.pathInputs) {
      if (registerInput(pi.name, { type: 'string' })) {
        inputBindings.push({ target: `path.:${pi.segPlaceholder}`, inputName: pi.name });
      }
    }
    for (const q of rec.unboundQuery) {
      if (isSafeTemplatePlaceholder(q.val)) {
        staticDefaults[`query.${q.name}`] = q.val;
        continue;
      }
      if (PAGINATION_OR_BOILERPLATE_KEYS.has(q.name.toLowerCase())) {
        const safeVal = sanitizeExampleValue(q.name, q.val);
        if (!isSensitiveParamKey(q.name) && safeVal !== '<redacted>' && safeVal !== '<redacted-jwt>') {
          staticDefaults[`query.${q.name}`] = safeVal;
        }
        continue;
      }
      if (isHiddenTokenFieldName(q.name)) {
        plumbingSet.add(q.name);
        addSessionBinding(`query.${q.name}`, q.name, classifySessionTokenSource(q.name));
        continue;
      }
      const enumRef =
        q.dictHit && rawIdxToStepId.has(q.dictHit.rawIdx)
          ? `${rawIdxToStepId.get(q.dictHit.rawIdx)}:${q.dictHit.dictPath}`
          : undefined;
      if (
        registerInput(q.name, {
          type: q.type,
          enum: q.dictHit ? q.dictHit.entries.map((e) => e.value) : undefined,
          enumLabels: q.dictHit ? Object.fromEntries(q.dictHit.entries.map((e) => [e.value, e.label])) : undefined,
          enumRef
        })
      ) {
        inputBindings.push({ target: `query.${q.name}`, inputName: q.name });
      }
    }
    for (const b of rec.unboundBody) {
      const leafKey = b.leafKey || b.name.split('.').pop() || b.name;
      const isTemplatePlaceholder = isSafeTemplatePlaceholder(b.val);

      if (isTemplatePlaceholder) {
        staticDefaults[`body.${b.name}`] = b.val;
        continue;
      }
      if (ENVELOPE_HEADER_FIELD_RE.test(b.name)) {
        if (isHiddenTokenFieldName(leafKey) || isSensitiveParamKey(leafKey)) {
          plumbingSet.add(leafKey);
          addSessionBinding(`body.${b.name}`, leafKey, classifySessionTokenSource(leafKey));
          continue;
        }
        const lowerLeaf = leafKey.toLowerCase();
        if (
          (lowerLeaf === 'domain' || lowerLeaf === 'host') &&
          typeof b.val === 'string' &&
          b.val.trim().toLowerCase() === String(rec.host || '').toLowerCase()
        ) {
          plumbingSet.add(leafKey);
          addSessionBinding(`body.${b.name}`, leafKey, 'step.host');
          continue;
        }
        const safeVal = sanitizeExampleValue(leafKey, b.val);
        if (safeVal !== undefined && safeVal !== '<redacted>' && safeVal !== '<redacted-jwt>') {
          staticDefaults[`body.${b.name}`] = safeVal;
        }
        continue;
      }
      if (ENVELOPE_SCAFFOLD_FIELD_RE.test(b.name)) {
        const safeVal = sanitizeExampleValue(leafKey, b.val);
        if (!isSensitiveParamKey(leafKey) && safeVal !== undefined && safeVal !== '<redacted>' && safeVal !== '<redacted-jwt>') {
          staticDefaults[`body.${b.name}`] = safeVal;
        }
        continue;
      }
      if (PAGINATION_OR_BOILERPLATE_KEYS.has(b.name.toLowerCase()) || PAGINATION_OR_BOILERPLATE_KEYS.has(leafKey.toLowerCase())) {
        const safeVal = sanitizeExampleValue(leafKey, b.val);
        if (!isSensitiveParamKey(leafKey) && safeVal !== '<redacted>' && safeVal !== '<redacted-jwt>') {
          staticDefaults[`body.${b.name}`] = safeVal;
        }
        continue;
      }
      if (isHiddenTokenFieldName(leafKey) || isHiddenTokenFieldName(b.name)) {
        plumbingSet.add(leafKey);
        addSessionBinding(`body.${b.name}`, leafKey, classifySessionTokenSource(leafKey));
        continue;
      }
      const enumRef =
        b.dictHit && rawIdxToStepId.has(b.dictHit.rawIdx)
          ? `${rawIdxToStepId.get(b.dictHit.rawIdx)}:${b.dictHit.dictPath}`
          : undefined;
      if (
        registerInput(b.name, {
          type: b.type,
          enum: b.dictHit ? b.dictHit.entries.map((e) => e.value) : undefined,
          enumLabels: b.dictHit ? Object.fromEntries(b.dictHit.entries.map((e) => [e.value, e.label])) : undefined,
          enumRef
        })
      ) {
        inputBindings.push({ target: `body.${b.name}`, inputName: b.name });
      }
    }

    steps.push({
      stepId,
      method: rec.method,
      origin: rec.origin,
      ...(distinctHosts.size > 1 ? { host: rec.host } : {}),
      path: rec.path,
      ...(rec.contentType ? { contentType: rec.contentType } : {}),
      ...(rec.respKind === 'html' ? { responseKind: 'html' } : {}),
      ...(rec.actionKey ? { actionKey: rec.actionKey } : {}),
      ...(rec.actionParam ? { actionParam: rec.actionParam } : {}),
      safety: rec.safety,
      bindings: stepBindings,
      inputBindings,
      ...(sessionBindings.length > 0 ? { sessionBindings } : {}),
      ...(Object.keys(staticDefaults).length > 0 ? { staticDefaults } : {})
    });
  }

  const mutatingStepIds = steps.filter((s) => isMutatingSafety(s.safety)).map((s) => s.stepId);
  const requiresApproval = mutatingStepIds.length > 0;
  const totalDataFlowEdges = steps.reduce((n, s) => n + s.bindings.length, 0);

  return {
    id: options.workflowId || generateWorkflowId(steps, options.goal || ''),
    goal: options.goal || '',
    hosts: [...distinctHosts],
    steps,
    inputs: [...inputMap.values()],
    plumbingParams: [...plumbingSet],
    totalDataFlowEdges,
    approvalCollapse: {
      requiresApproval,
      mutatingStepIds,
      collapsedApprovalCount: requiresApproval ? 1 : 0
    }
  };
}
