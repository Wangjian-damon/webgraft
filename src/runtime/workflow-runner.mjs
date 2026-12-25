/**
 * Composite Business Workflow Execution Runtime.
 *
 * Executes compiled multi-step workflows (single-system or cross-system) over pure HTTP:
 *   - Gate 0: Refuses unauthenticated cold-scan / empty-session execution (`NEEDS_AUTH`).
 *   - Gate 1: Pre-flight validates required inputs, primitive types & dict enums BEFORE touching backend.
 *   - Phase A: Runs leading non-mutating steps silently with strict per-origin session isolation
 *              (zero cross-origin credential fallback) and halts fail-closed on any 401/403/SSO-HTML/
 *              HTTP-200 business error.
 *   - Phase B: Collapses all mutating steps into ONE fail-closed human confirmation cryptographically
 *              bound to RAW args & ALL mutating origins; fails closed on any unknown `approvalMode`.
 *   - Phase C: Executes approved mutating steps sequentially with ZERO silent auto-retry on failure,
 *              redacts HTML hidden tokens from output receipts, and appends audit events to `audit.jsonl`.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { isMutatingSafety } from '../ir/schema.mjs';
import { buildAuthHeaders, buildCookieHeaderForUrl } from './session-store.mjs';
import { detectResponseAnomaly } from './executor.mjs';
import {
  canUseNativeOsDialog,
  createApprovalTicket,
  requestNativeOsApproval,
  verifyAndConsumeApproval
} from './approval.mjs';
import { sanitizeExampleValue } from '../cdp/lowcode.mjs';

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const HTML_LOGIN_PASSWORD_INPUT_RE = /<input\b[^>]*\btype\s*=\s*["']?password["']?/i;
const HTML_SSO_HOST_RE = /(?:^|\.)(?:sso|idp|cas|auth|login|oauth|accounts?)\./i;
const HTML_SSO_PATH_RE = /(?:^|\/)(?:sso|cas|oauth2?|saml|login|sign-?in|auth\/login|authorize|idp)(?:\.[a-z0-9]+)?(?:\/|$)/i;
const HTML_SSO_HASH_RE = /#\/?(?:login|sign-?in|sso|oauth|auth)\b/i;
const HTML_FORM_ACTION_RE = /<form\b[^>]*\baction\s*=\s*(?:["']([^"']*)["']|([^\s>]+))/gi;
const HTML_LOGIN_ACTION_SEGMENT_RE = /(?:^|[/?#&=._-])(?:login|sign-?in|sso|oauth2?|cas|saml)(?:[/?#&=._-]|$)/i;
const HTML_QR_OR_SSO_PROMPT_RE = /扫码登录|统一身份认证|请先登录/;
const HTML_TITLE_LOGIN_RE = /<title[^>]*>[^<]*(?:sign\s*in|log\s*in|sso|single\s*sign|登录|统一认证|身份认证)[^<]*<\/title>/i;
const MAX_SAME_ORIGIN_REDIRECTS = 5;

function isSafeWorkflowStepPath(p) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.startsWith('//')) return false;
  if (p.includes('\\') || /[\x00-\x1f\x7f\s]/.test(p)) return false;
  if (/(?:^|\/)\.\.(?:\/|$)/.test(p)) return false;
  return true;
}

function isSsoRedirectUrl(targetUrlObj, origUrlObj) {
  if (!targetUrlObj) return false;
  if (origUrlObj && targetUrlObj.origin !== origUrlObj.origin) return true;
  if (HTML_SSO_HOST_RE.test(targetUrlObj.hostname || '')) return true;
  if (HTML_SSO_PATH_RE.test(targetUrlObj.pathname || '')) return true;
  if (HTML_SSO_HASH_RE.test(targetUrlObj.hash || '')) return true;
  return false;
}

function isHtmlSsoOrLoginPage(rawHtml) {
  const html = String(rawHtml || '');
  const visibleHtml = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ');
  if (HTML_LOGIN_PASSWORD_INPUT_RE.test(visibleHtml)) return true;
  if (HTML_QR_OR_SSO_PROMPT_RE.test(visibleHtml)) return true;
  if (HTML_TITLE_LOGIN_RE.test(visibleHtml)) return true;
  HTML_FORM_ACTION_RE.lastIndex = 0;
  let m;
  while ((m = HTML_FORM_ACTION_RE.exec(visibleHtml)) !== null) {
    const actionVal = m[1] ?? m[2] ?? '';
    if (HTML_LOGIN_ACTION_SEGMENT_RE.test(actionVal)) return true;
  }
  return false;
}

async function appendWorkflowAuditLog(auditLogPath, record) {
  if (!auditLogPath) return;
  try {
    await fs.mkdir(path.dirname(auditLogPath), { recursive: true, mode: 0o700 });
    await fs.appendFile(auditLogPath, `${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600 });
  } catch {
    // non-fatal audit write failure
  }
}

function hasLiveAuthMaterial(session) {
  if (!session || typeof session !== 'object') return false;
  return Boolean(
    (Array.isArray(session.cookies) && session.cookies.length > 0) ||
      session.bearerToken ||
      session.csrfToken ||
      (session.extraHeaders && Object.keys(session.extraHeaders).length > 0) ||
      (session.queryTokens && Object.keys(session.queryTokens).length > 0)
  );
}

const TOKEN_HEADER_FALLBACK_KEYS = ['token', 'x-token', 'access-token', 'x-access-token', 'x-auth-token', 'satoken', 'jwt', 'x-jwt'];
const TOKEN_QUERY_FALLBACK_KEYS = ['token', 'access_token', 'accesstoken', 'auth_token', 'jwt', 'satoken'];
const CSRF_COOKIE_FALLBACK_KEYS = ['xsrf-token', 'csrftoken', '_csrf', 'csrf_token'];

function lookupCaseInsensitiveMap(mapObj, keyName) {
  if (!mapObj || typeof mapObj !== 'object' || !keyName) return undefined;
  const target = String(keyName).toLowerCase();
  for (const [k, v] of Object.entries(mapObj)) {
    if (k.toLowerCase() === target && v !== undefined && v !== null && String(v) !== '') {
      return String(v);
    }
  }
  return undefined;
}

function lookupScopedCookieValue(session, urlStr, candidateNames = []) {
  if (!session || !Array.isArray(session.cookies) || session.cookies.length === 0) return undefined;
  const cookieHeader = buildCookieHeaderForUrl(session.cookies, urlStr, session.origin || '');
  if (!cookieHeader) return undefined;
  const pairs = new Map();
  for (const seg of cookieHeader.split(';')) {
    const eq = seg.indexOf('=');
    if (eq <= 0) continue;
    const k = seg.slice(0, eq).trim().toLowerCase();
    const v = seg.slice(eq + 1).trim();
    if (k && v) pairs.set(k, v);
  }
  for (const cand of candidateNames) {
    const hit = pairs.get(String(cand || '').toLowerCase());
    if (hit) return hit;
  }
  return undefined;
}

function resolveSessionBindingValue(binding, stepSession, stepUrlObj) {
  const source = String(binding?.source || 'token');
  const paramName = String(binding?.paramName || String(binding?.target || '').split('.').pop() || '');
  if (source === 'step.host') {
    return stepUrlObj?.host || undefined;
  }
  if (!stepSession || typeof stepSession !== 'object') return undefined;
  const urlStr = stepUrlObj ? stepUrlObj.toString() : stepSession.origin || '';

  if (source === 'csrf') {
    if (stepSession.csrfToken) return String(stepSession.csrfToken);
    const cookieVal = lookupScopedCookieValue(stepSession, urlStr, [paramName, ...CSRF_COOKIE_FALLBACK_KEYS]);
    if (cookieVal) return cookieVal;
    const hdrVal = lookupCaseInsensitiveMap(stepSession.extraHeaders, paramName);
    if (hdrVal) return hdrVal;
    const qVal = lookupCaseInsensitiveMap(stepSession.queryTokens, paramName);
    if (qVal) return qVal;
    return undefined;
  }

  // Default: session auth token (strictly origin-scoped to `stepSession`)
  const exactQuery = lookupCaseInsensitiveMap(stepSession.queryTokens, paramName);
  if (exactQuery) return exactQuery;
  const exactHdr = lookupCaseInsensitiveMap(stepSession.extraHeaders, paramName);
  if (exactHdr) return exactHdr;
  if (stepSession.bearerToken) return String(stepSession.bearerToken);
  for (const k of TOKEN_HEADER_FALLBACK_KEYS) {
    const v = lookupCaseInsensitiveMap(stepSession.extraHeaders, k);
    if (v) return v;
  }
  for (const k of TOKEN_QUERY_FALLBACK_KEYS) {
    const v = lookupCaseInsensitiveMap(stepSession.queryTokens, k);
    if (v) return v;
  }
  const exactCookie = lookupScopedCookieValue(stepSession, urlStr, [paramName]);
  if (exactCookie) return exactCookie;
  return undefined;
}

function resolvePathValue(obj, pathStr = '') {
  if (obj == null || !pathStr) return undefined;
  const tokens = [];
  for (const part of String(pathStr).split('.')) {
    const matches = [...part.matchAll(/([^[\]]+)|\[(\d+)\]/g)];
    for (const m of matches) {
      if (m[1] !== undefined) tokens.push(m[1]);
      else if (m[2] !== undefined) tokens.push(Number(m[2]));
    }
  }
  let cur = obj;
  for (const tok of tokens) {
    if (cur == null || typeof cur !== 'object') return undefined;
    if (typeof tok === 'string' && FORBIDDEN_PROTO_KEYS.has(tok)) return undefined;
    cur = cur[tok];
  }
  return cur;
}

function setNestedField(obj, dottedPath, value) {
  const tokens = [];
  for (const part of String(dottedPath || '').split('.').filter(Boolean)) {
    const matches = [...part.matchAll(/([^[\]]+)|\[(\d+)\]/g)];
    for (const m of matches) {
      if (m[1] !== undefined) tokens.push(m[1]);
      else if (m[2] !== undefined) tokens.push(Number(m[2]));
    }
  }
  if (tokens.length === 0) return;
  for (const tok of tokens) {
    if (typeof tok === 'string' && FORBIDDEN_PROTO_KEYS.has(tok)) {
      throw new Error(`FORBIDDEN_KEY: Refusing prototype-polluting field "${dottedPath}"`);
    }
  }
  let cur = obj;
  for (let i = 0; i < tokens.length - 1; i++) {
    const k = tokens[i];
    const nextTok = tokens[i + 1];
    if (cur[k] == null || typeof cur[k] !== 'object') {
      cur[k] = typeof nextTok === 'number' ? [] : {};
    }
    cur = cur[k];
  }
  cur[tokens[tokens.length - 1]] = value;
}

function extractHtmlHiddenMap(htmlText = '') {
  const hidden = {};
  for (const m of String(htmlText || '').matchAll(/<input\b[^>]*type=["']?hidden["']?[^>]*>/gi)) {
    const nameM = m[0].match(/\bname=(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/i);
    const valM = m[0].match(/\bvalue=(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i);
    const name = (nameM?.[1] || nameM?.[2] || nameM?.[3] || '').trim();
    const val = valM?.[1] ?? valM?.[2] ?? valM?.[3];
    if (name && val !== undefined) hidden[name] = val;
  }
  return hidden;
}

function sessionMatchesOrigin(session, stepOrigin) {
  if (!session || !stepOrigin) return false;
  if (session.origin === stepOrigin) return true;
  if (Array.isArray(session.apiOrigins) && session.apiOrigins.includes(stepOrigin)) return true;
  return false;
}

/**
 * Strict origin-scoped session resolution: NEVER falls back to an unrelated host's session,
 * preventing cross-origin Cookie / Bearer / CSRF / extraHeaders leakage!
 */
function resolveSessionForOrigin(stepOrigin, primarySession, allSessions = []) {
  if (!stepOrigin) return primarySession || null;
  if (sessionMatchesOrigin(primarySession, stepOrigin)) {
    return primarySession;
  }
  for (const s of allSessions || []) {
    if (sessionMatchesOrigin(s, stepOrigin)) {
      return s;
    }
  }
  return null;
}

export function validateWorkflowInputs(workflow, rawArgs = {}) {
  const violations = [];
  const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
  for (const inp of workflow?.inputs || []) {
    const name = typeof inp === 'string' ? inp : inp?.name;
    if (!name) continue;
    const val = args[name];
    if (inp.required !== false && (val === undefined || val === null || val === '')) {
      violations.push({
        field: name,
        code: 'MISSING_REQUIRED',
        message: `Missing required workflow input "${name}"`
      });
      continue;
    }
    if (val === undefined || val === null || val === '') continue;
    if (Array.isArray(inp.enum) && inp.enum.length > 0 && !inp.enum.includes(String(val)) && !inp.enum.includes(val)) {
      const allowed = inp.enum
        .map((v) => (inp.enumLabels?.[v] ? `${v}(${inp.enumLabels[v]})` : String(v)))
        .join(', ');
      violations.push({
        field: name,
        code: 'INVALID_ENUM',
        allowedValues: inp.enum,
        actual: val,
        message: `Invalid value "${val}" for "${name}". Allowed values: ${allowed}`
      });
    }
    if (inp.type === 'number' && typeof val !== 'number' && Number.isNaN(Number(val))) {
      violations.push({
        field: name,
        code: 'INVALID_TYPE',
        expected: 'number',
        actual: typeof val,
        message: `Workflow input "${name}" expects a number, got "${val}"`
      });
    }
    if (inp.type === 'boolean' && typeof val !== 'boolean' && val !== 'true' && val !== 'false') {
      violations.push({
        field: name,
        code: 'INVALID_TYPE',
        expected: 'boolean',
        actual: typeof val,
        message: `Workflow input "${name}" expects a boolean, got "${val}"`
      });
    }
  }
  return { passed: violations.length === 0, violations };
}

function replacePathPlaceholder(resolvedPath, pName, value) {
  const re = new RegExp(`:${pName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=/|$)`);
  return resolvedPath.replace(re, encodeURIComponent(String(value)));
}

function buildWorkflowStepRequest(step, { defaultBaseUrl, userArgs, stepOutputs, stepSession = null }) {
  const safeUserArgs = userArgs && typeof userArgs === 'object' && !Array.isArray(userArgs) ? userArgs : {};
  const stepBase = step.origin || defaultBaseUrl;
  if (!stepBase) throw new Error(`Workflow step "${step.stepId}" missing target origin`);
  const expectedOrigin = new URL(stepBase).origin;

  // Enforce case-insensitive RPC action pinning against user args to block action smuggling
  const pinnedRpc = step.actionParam && step.actionParam.name && step.actionParam.value ? step.actionParam : null;
  if (pinnedRpc) {
    const pinnedLower = pinnedRpc.name.toLowerCase();
    for (const [argKey, argVal] of Object.entries(safeUserArgs)) {
      if (argKey.toLowerCase() === pinnedLower && argVal !== undefined && String(argVal) !== String(pinnedRpc.value)) {
        throw new Error(
          `RPC_ACTION_MISMATCH: Cannot override pinned workflow RPC action "${pinnedRpc.name}=${pinnedRpc.value}" with "${argKey}=${argVal}"`
        );
      }
    }
  }

  let resolvedPath = String(step.path || '');
  if (!isSafeWorkflowStepPath(resolvedPath)) {
    throw new Error(
      `INVALID_STEP_PATH: Step "${step.stepId}" path "${resolvedPath}" must start with a single "/" without control chars, backslashes, or ".." segments`
    );
  }

  const declaredCt = String(step.contentType || 'application/json').toLowerCase();
  const isFormFlat = declaredCt.includes('x-www-form-urlencoded') || declaredCt.includes('multipart');
  const queryMap = {};
  const bodyMap = {};

  const assignBodyField = (keyPath, val) => {
    if (isFormFlat) {
      if (FORBIDDEN_PROTO_KEYS.has(keyPath)) {
        throw new Error(`FORBIDDEN_KEY: Refusing prototype-polluting field "${keyPath}"`);
      }
      bodyMap[keyPath] = val;
    } else {
      setNestedField(bodyMap, keyPath, val);
    }
  };

  // 1. Static defaults
  for (const [target, val] of Object.entries(step.staticDefaults || {})) {
    if (target.startsWith('query.')) queryMap[target.slice(6)] = val;
    else if (target.startsWith('body.')) assignBodyField(target.slice(5), val);
  }

  // 2. User input bindings
  for (const ib of step.inputBindings || []) {
    const val = safeUserArgs[ib.inputName];
    if (val === undefined) continue;
    if (ib.target.startsWith('path.:')) {
      resolvedPath = replacePathPlaceholder(resolvedPath, ib.target.slice(6), val);
    } else if (ib.target.startsWith('query.')) {
      queryMap[ib.target.slice(6)] = val;
    } else if (ib.target.startsWith('body.')) {
      assignBodyField(ib.target.slice(5), val);
    }
  }

  // 2.5. Origin-scoped session plumbing bindings (e.g. query.token, body.csrfToken, body.headers.Domain)
  const previewStepUrlObj = new URL(isSafeWorkflowStepPath(resolvedPath) ? resolvedPath : '/', stepBase);
  for (const sb of step.sessionBindings || []) {
    if (!sb?.target) continue;
    const resolvedVal = resolveSessionBindingValue(sb, stepSession, previewStepUrlObj);
    if (resolvedVal === undefined || resolvedVal === null || resolvedVal === '') {
      throw new Error(
        `WORKFLOW_AUTH_BINDING_MISSING: Step "${step.stepId}" requires session material (${sb.source || 'token'}) for "${sb.target}", but the authenticated session for "${expectedOrigin}" has none captured.`
      );
    }
    if (sb.target.startsWith('query.')) {
      queryMap[sb.target.slice(6)] = resolvedVal;
    } else if (sb.target.startsWith('body.')) {
      assignBodyField(sb.target.slice(5), resolvedVal);
    }
  }

  // 3. Cross-step data-flow bindings (override defaults & session bindings)
  for (const b of step.bindings || []) {
    const resolvedVal = resolvePathValue(stepOutputs[b.fromStep], b.fromPath);
    if (resolvedVal === undefined) {
      throw new Error(
        `WORKFLOW_BINDING_MISSING: Step "${step.stepId}" could not resolve "${b.target}" from "${b.fromStep}:${b.fromPath}"`
      );
    }
    if (b.target.startsWith('path.:')) {
      resolvedPath = replacePathPlaceholder(resolvedPath, b.target.slice(6), resolvedVal);
    } else if (b.target.startsWith('query.')) {
      queryMap[b.target.slice(6)] = resolvedVal;
    } else if (b.target.startsWith('body.')) {
      assignBodyField(b.target.slice(5), resolvedVal);
    }
  }

  if (/:[a-zA-Z_][a-zA-Z0-9_]*(?=\/|$)/.test(resolvedPath)) {
    throw new Error(`WORKFLOW_PATH_PARAM_UNRESOLVED: Step "${step.stepId}" still contains unresolved placeholder in "${resolvedPath}"`);
  }

  // 4. Pinned RPC action discriminator (strip any case-variant keys first, then inject pinned exact key/value)
  if (pinnedRpc) {
    const pinnedLower = pinnedRpc.name.toLowerCase();
    for (const k of Object.keys(queryMap)) {
      if (k.toLowerCase() === pinnedLower) delete queryMap[k];
    }
    for (const k of Object.keys(bodyMap)) {
      if (k.toLowerCase() === pinnedLower) delete bodyMap[k];
    }
    if (pinnedRpc.in === 'query') queryMap[pinnedRpc.name] = pinnedRpc.value;
    else if (pinnedRpc.in === 'body') bodyMap[pinnedRpc.name] = pinnedRpc.value;
  }

  if (!isSafeWorkflowStepPath(resolvedPath)) {
    throw new Error(
      `INVALID_STEP_PATH: Resolved step "${step.stepId}" path "${resolvedPath}" contains unsafe path syntax`
    );
  }

  const url = new URL(resolvedPath, stepBase);
  if (url.origin !== expectedOrigin) {
    throw new Error(
      `INVALID_STEP_PATH: Step "${step.stepId}" resolved origin "${url.origin}" differs from bound origin "${expectedOrigin}"`
    );
  }
  for (const [k, v] of Object.entries(queryMap)) {
    if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
  }

  let body;
  let contentType = '';
  const upperMethod = String(step.method || 'GET').toUpperCase();
  if (!['GET', 'HEAD', 'DELETE'].includes(upperMethod) && Object.keys(bodyMap).length > 0) {
    if (declaredCt.includes('multipart')) {
      const form = new FormData();
      for (const [k, v] of Object.entries(bodyMap)) {
        if (v !== undefined && v !== null) form.set(k, typeof v === 'object' ? JSON.stringify(v) : String(v));
      }
      body = form;
      contentType = ''; // let native fetch emit boundary header
    } else if (declaredCt.includes('x-www-form-urlencoded')) {
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(bodyMap)) {
        if (v !== undefined && v !== null) params.set(k, typeof v === 'object' ? JSON.stringify(v) : String(v));
      }
      body = params.toString();
      contentType = 'application/x-www-form-urlencoded';
    } else {
      body = JSON.stringify(bodyMap);
      contentType = 'application/json';
    }
  }

  return { method: upperMethod, url: url.toString(), body, contentType, bodyMap, queryMap };
}

async function runSingleWorkflowStep(step, { ir, defaultBaseUrl, userArgs, stepOutputs, primarySession, allSessions }) {
  const stepBase = step.origin || defaultBaseUrl;
  if (!stepBase) throw new Error(`Workflow step "${step.stepId}" missing target origin`);
  const expectedOrigin = new URL(stepBase).origin;
  const stepSession = resolveSessionForOrigin(expectedOrigin, primarySession, allSessions);
  if (!stepSession || !hasLiveAuthMaterial(stepSession)) {
    return {
      ok: false,
      status: 401,
      error: 'MISSING_ORIGIN_SESSION',
      message: `No authenticated session available for workflow step "${step.stepId}" origin "${expectedOrigin}" (refusing cross-origin credential fallback).`
    };
  }
  const reqSpec = buildWorkflowStepRequest(step, { defaultBaseUrl, userArgs, stepOutputs, stepSession });

  const headers = buildAuthHeaders(
    stepSession,
    {
      accept: step.responseKind === 'html' ? 'text/html,application/xhtml+xml,*/*' : 'application/json,text/plain,*/*',
      ...(reqSpec.contentType ? { 'content-type': reqSpec.contentType } : {})
    },
    { url: reqSpec.url }
  );

  const reqUrlObj = new URL(reqSpec.url);
  let currentUrl = reqSpec.url;
  let currentMethod = reqSpec.method;
  let currentBody = reqSpec.body;
  let res = null;
  for (let hop = 0; hop <= MAX_SAME_ORIGIN_REDIRECTS; hop++) {
    const hopHeaders =
      hop === 0
        ? headers
        : buildAuthHeaders(
            stepSession,
            {
              accept: step.responseKind === 'html' ? 'text/html,application/xhtml+xml,*/*' : 'application/json,text/plain,*/*',
              ...(currentBody && reqSpec.contentType ? { 'content-type': reqSpec.contentType } : {})
            },
            { url: currentUrl }
          );
    res = await fetch(currentUrl, {
      method: currentMethod,
      headers: hopHeaders,
      body: currentBody,
      redirect: 'manual'
    });
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) break;
      let nextUrlObj;
      try {
        nextUrlObj = new URL(location, currentUrl);
      } catch {
        return {
          ok: false,
          status: res.status,
          error: 'AUTH_EXPIRED',
          message: `Step "${step.stepId}" returned an invalid redirect location.`
        };
      }
      // Never follow cross-origin redirects (prevents leaking custom auth headers like x-token/satoken to IdP/third-party hosts)
      if (isSsoRedirectUrl(nextUrlObj, reqUrlObj)) {
        return {
          ok: false,
          status: res.status,
          error: 'AUTH_EXPIRED',
          message: `Step "${step.stepId}" redirected to SSO/external endpoint "${nextUrlObj.origin}${nextUrlObj.pathname}".`
        };
      }
      if (hop === MAX_SAME_ORIGIN_REDIRECTS) {
        return {
          ok: false,
          status: res.status,
          error: 'TOO_MANY_REDIRECTS',
          message: `Step "${step.stepId}" exceeded maximum same-origin redirects (${MAX_SAME_ORIGIN_REDIRECTS}).`
        };
      }
      currentUrl = nextUrlObj.toString();
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && currentMethod === 'POST')) {
        currentMethod = 'GET';
        currentBody = undefined;
      }
      continue;
    }
    break;
  }

  const finalUrl = res.url || currentUrl;
  const respCt = String(res.headers.get('content-type') || '').toLowerCase();
  const rawText = await res.text();
  const envelopeCfg = ir?.envelope || {};

  // HTML step handling: ALWAYS fail closed on password/QR/SSO login pages (stripped of script/style noise) and 401/403
  const isHtmlStep =
    step.responseKind === 'html' ||
    (respCt.includes('text/html') && step.method === 'GET' && !isMutatingSafety(step.safety));
  if (isHtmlStep) {
    if (res.status === 401) {
      return { ok: false, status: 401, error: 'AUTH_EXPIRED', message: `HTML step "${step.stepId}" returned HTTP 401.` };
    }
    if (res.status === 403) {
      return { ok: false, status: 403, error: 'FORBIDDEN', message: `HTML step "${step.stepId}" returned HTTP 403.` };
    }
    if (isHtmlSsoOrLoginPage(rawText)) {
      return {
        ok: false,
        status: res.status,
        error: 'AUTH_EXPIRED',
        message: 'HTML step returned an SSO/login page (password, login form, or QR auth prompt).'
      };
    }
    try {
      const finalUrlObj = new URL(finalUrl);
      if (finalUrlObj.href !== reqUrlObj.href && isSsoRedirectUrl(finalUrlObj, reqUrlObj)) {
        return {
          ok: false,
          status: res.status,
          error: 'AUTH_EXPIRED',
          message: `HTML step redirected to SSO/login endpoint "${finalUrlObj.origin}${finalUrlObj.pathname}".`
        };
      }
    } catch {
      // ignore invalid URL
    }
    const hidden = extractHtmlHiddenMap(rawText);
    return {
      ok: res.ok,
      status: res.status,
      isHtmlOutput: true,
      output: { html: { hidden } },
      redactedSummary: { kind: 'html-form', status: res.status, hiddenKeys: Object.keys(hidden) }
    };
  }

  // API step: try JSON parse, otherwise pass raw text directly into detectResponseAnomaly (so HTTP-200 HTML SSO detection fires!)
  let parsed = null;
  let isJson = false;
  if (rawText) {
    try {
      parsed = JSON.parse(rawText);
      isJson = true;
    } catch {
      parsed = null;
    }
  }

  const anomaly = detectResponseAnomaly(res.status, isJson ? parsed : rawText, envelopeCfg, respCt, finalUrl);
  if (anomaly) {
    return {
      ok: false,
      status: res.status,
      error: anomaly.kind || 'WORKFLOW_STEP_FAILED',
      message: anomaly.detail || `Workflow step "${step.stepId}" failed`,
      data: isJson ? parsed : undefined // Never echo raw HTML bodies (may contain hidden tokens/SSO fragments)
    };
  }

  return {
    ok: true,
    status: res.status,
    isHtmlOutput: !isJson && respCt.includes('text/html'),
    output: isJson ? parsed : { status: res.status, contentType: respCt || 'text/plain' },
    redactedSummary: isJson ? undefined : { kind: 'non-json', status: res.status, contentType: respCt || 'text/plain' }
  };
}

/**
 * Execute a compiled Composite Workflow with fail-closed pre-flight reads & single collapsed human approval.
 */
export async function executeWorkflow({
  ir,
  appName = '',
  workflowId,
  args = {},
  session = null,
  allSessions = [],
  approvalMode = 'os-dialog',
  approvalTicketId = '',
  approvalStoreDir = path.resolve('.webgraft/approvals'),
  nativeApprovalHandler = null,
  impactSummary = '',
  locale = '',
  auditLogPath = null
}) {
  const startedAt = performance.now();
  const safeArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
  const workflow = (ir?.workflows || []).find((w) => w.id === workflowId);
  if (!workflow) {
    return { ok: false, error: 'WORKFLOW_NOT_FOUND', message: `Unknown workflow "${workflowId}"` };
  }

  // Gate 0: Refuse unauthenticated cold-scan or empty-shell session execution
  const anyLiveSession = hasLiveAuthMaterial(session) || (allSessions || []).some((s) => hasLiveAuthMaterial(s));
  if (ir?.target?.authHints?.authCaptured === false || !anyLiveSession) {
    return {
      ok: false,
      error: 'NEEDS_AUTH',
      workflowId,
      message: 'Workflow cannot execute without a live authenticated session.'
    };
  }

  // Gate 1: Pre-flight validate user business inputs, primitive types & dict enums
  const preFlight = validateWorkflowInputs(workflow, safeArgs);
  if (!preFlight.passed) {
    return {
      ok: false,
      error: 'WORKFLOW_PREFLIGHT_FAILED',
      workflowId,
      violations: preFlight.violations,
      message: preFlight.violations.map((v) => v.message).join('; ')
    };
  }

  const steps = Array.isArray(workflow.steps) ? workflow.steps : [];
  const firstMutatingIdx = steps.findIndex((s) => isMutatingSafety(s.safety));
  const preFlightSteps = firstMutatingIdx === -1 ? steps : steps.slice(0, firstMutatingIdx);
  const postApprovalSteps = firstMutatingIdx === -1 ? [] : steps.slice(firstMutatingIdx);
  const defaultBaseUrl = ir?.target?.baseUrl || '';

  const stepOutputs = {};
  const stepSafeSummaries = {};
  const completedSteps = [];

  // Phase A: Execute leading non-mutating steps silently using topological DAG wave parallelism
  // (independent pre-flight reads execute concurrently via Promise.all; dependent steps wait for
  //  their upstream `bindings[].fromStepId`; mutating Phase C steps remain strictly sequential!)
  const preFlightIdSet = new Set(preFlightSteps.map((s) => s.stepId));
  const remainingPre = preFlightSteps.map((step, order) => {
    const deps = new Set();
    for (const b of step.bindings || []) {
      const depStepId = b?.fromStep || b?.fromStepId;
      if (depStepId && preFlightIdSet.has(depStepId) && depStepId !== step.stepId) {
        deps.add(depStepId);
      }
    }
    return { step, order, deps };
  });
  const donePreIds = new Set();
  const MAX_PREFLIGHT_WAVE = 6;

  while (remainingPre.length > 0) {
    const readyWave = [];
    for (let i = 0; i < remainingPre.length && readyWave.length < MAX_PREFLIGHT_WAVE; i++) {
      let allDepsDone = true;
      for (const dep of remainingPre[i].deps) {
        if (!donePreIds.has(dep)) {
          allDepsDone = false;
          break;
        }
      }
      if (allDepsDone) {
        readyWave.push(remainingPre[i]);
      }
    }
    // Guard against malformed cyclic bindings: fall back to executing the next step in recorded order
    if (readyWave.length === 0) {
      readyWave.push(remainingPre[0]);
    }
    const readySet = new Set(readyWave);
    for (let i = remainingPre.length - 1; i >= 0; i--) {
      if (readySet.has(remainingPre[i])) remainingPre.splice(i, 1);
    }

    const waveResults = await Promise.all(
      readyWave.map(async ({ step }) => {
        try {
          const stepRes = await runSingleWorkflowStep(step, {
            ir,
            defaultBaseUrl,
            userArgs: safeArgs,
            stepOutputs,
            primarySession: session,
            allSessions
          });
          return { step, stepRes, thrown: null };
        } catch (err) {
          return { step, stepRes: null, thrown: err };
        }
      })
    );

    // Process results in deterministic recorded order and fail closed on the first failure
    for (const { step, stepRes, thrown } of waveResults) {
      if (thrown) {
        const failRes = {
          ok: false,
          error: 'WORKFLOW_PREFLIGHT_STEP_ERROR',
          workflowId,
          failedStepId: step.stepId,
          completedSteps,
          message: thrown?.message || String(thrown),
          latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
        };
        await appendWorkflowAuditLog(auditLogPath, { ts: new Date().toISOString(), event: 'WORKFLOW_FAILED', workflowId, failedStepId: step.stepId, error: failRes.error });
        return failRes;
      }
      if (!stepRes.ok) {
        const failRes = {
          ok: false,
          error: stepRes.error || 'WORKFLOW_STEP_FAILED',
          workflowId,
          failedStepId: step.stepId,
          status: stepRes.status,
          completedSteps,
          message: stepRes.message || `Pre-flight step "${step.stepId}" failed`,
          latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
        };
        await appendWorkflowAuditLog(auditLogPath, { ts: new Date().toISOString(), event: 'WORKFLOW_FAILED', workflowId, failedStepId: step.stepId, error: failRes.error });
        return failRes;
      }
      donePreIds.add(step.stepId);
      stepOutputs[step.stepId] = stepRes.output;
      stepSafeSummaries[step.stepId] = stepRes.isHtmlOutput ? stepRes.redactedSummary : stepRes.output;
      completedSteps.push({ stepId: step.stepId, safety: step.safety, status: stepRes.status });
    }
  }

  // Phase B: Single collapsed fail-closed human approval before ANY mutating step fires
  let approvalsUsed = 0;
  let approvedBy = null;
  let approvalSatisfied = postApprovalSteps.length === 0;
  if (postApprovalSteps.length > 0) {
    const mutatingSteps = postApprovalSteps.filter((s) => isMutatingSafety(s.safety));
    const maxSafety = mutatingSteps.some((s) => s.safety === 'DANGEROUS_WRITE') ? 'DANGEROUS_WRITE' : 'WRITE';
    const mutatingOrigins = [
      ...new Set(mutatingSteps.map((s) => String(s.origin || defaultBaseUrl || '').trim().toLowerCase()).filter(Boolean))
    ].sort();
    const boundOriginKey = mutatingOrigins.join('|');
    const syntheticCap = {
      id: `workflow:${workflow.id}`,
      method: mutatingSteps[mutatingSteps.length - 1]?.method || 'POST',
      pathTemplate: mutatingSteps.map((s) => `${s.method} ${s.path}${s.actionKey ? `#${s.actionKey}` : ''}`).join(' -> '),
      origin: boundOriginKey,
      safety: maxSafety,
      description: workflow.goal || workflow.id
    };
    const safeArgsForDisplay = {};
    for (const [k, v] of Object.entries(safeArgs)) {
      safeArgsForDisplay[k] = sanitizeExampleValue(k, v);
    }
    const richPreview = {
      workflowId: workflow.id,
      origins: mutatingOrigins,
      mutatingSteps: mutatingSteps.map((s) => ({
        stepId: s.stepId,
        method: s.method,
        origin: s.origin || defaultBaseUrl,
        path: s.path,
        ...(s.actionKey ? { actionKey: s.actionKey } : {})
      })),
      args: safeArgsForDisplay
    };
    const summaryText =
      impactSummary ||
      workflow.goal ||
      `Execute workflow ${workflow.id} (${mutatingSteps.length} write step(s))`;

    let effectiveMode = approvalMode;
    if (effectiveMode === 'os-dialog') {
      const dialogFn = nativeApprovalHandler || (canUseNativeOsDialog() ? requestNativeOsApproval : null);
      if (dialogFn) {
        const decision = await dialogFn({
          appName: appName || defaultBaseUrl || 'portal',
          capability: syntheticCap,
          impactSummary: summaryText,
          preview: richPreview,
          args: safeArgsForDisplay,
          locale
        });
        if (decision?.approved) {
          approvalsUsed = 1;
          approvedBy = decision.decidedBy || 'human-os-dialog';
          approvalSatisfied = true;
        } else if (decision?.unavailable) {
          effectiveMode = 'ticket';
        } else {
          await appendWorkflowAuditLog(auditLogPath, {
            ts: new Date().toISOString(),
            event: 'WORKFLOW_APPROVAL_DENIED',
            workflowId,
            code: decision?.code || 'APPROVAL_DENIED_BY_HUMAN'
          });
          return {
            ok: false,
            blockedBySafetyGate: true,
            deniedByHuman: true,
            error: decision?.code || 'APPROVAL_DENIED_BY_HUMAN',
            workflowId,
            completedSteps,
            message: decision?.message || 'Human denied composite workflow execution. Zero write steps fired.',
            latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
          };
        }
      } else {
        effectiveMode = 'ticket';
      }
    }

    if (effectiveMode === 'host-native') {
      approvalsUsed = 1;
      approvedBy = 'agent-harness-native';
      approvalSatisfied = true;
    } else if (effectiveMode === 'ticket') {
      // Cryptographically bind ticket to RAW args & ALL mutating origins (never pre-redacted placeholders!)
      if (!approvalTicketId) {
        const ticket = await createApprovalTicket({
          storeDir: approvalStoreDir,
          capability: syntheticCap,
          origin: boundOriginKey,
          args: safeArgs,
          preview: richPreview,
          reason: summaryText
        });
        await appendWorkflowAuditLog(auditLogPath, {
          ts: new Date().toISOString(),
          event: 'WORKFLOW_APPROVAL_TICKET_CREATED',
          workflowId,
          ticketId: ticket.ticketId,
          mutatingSteps: mutatingSteps.map((s) => s.stepId)
        });
        return {
          ok: false,
          blockedBySafetyGate: true,
          approvalRequired: true,
          error: 'APPROVAL_REQUIRED',
          workflowId,
          ticketId: ticket.ticketId,
          expiresAt: ticket.expiresAt,
          completedSteps,
          message: `Workflow "${workflow.id}" requires 1 human approval before firing ${mutatingSteps.length} write step(s).`
        };
      }
      const verified = await verifyAndConsumeApproval({
        storeDir: approvalStoreDir,
        ticketId: approvalTicketId,
        capability: syntheticCap,
        origin: boundOriginKey,
        args: safeArgs
      });
      if (!verified.ok) {
        await appendWorkflowAuditLog(auditLogPath, {
          ts: new Date().toISOString(),
          event: 'WORKFLOW_APPROVAL_REJECTED',
          workflowId,
          code: verified.code || 'APPROVAL_INVALID'
        });
        return {
          ok: false,
          blockedBySafetyGate: true,
          error: verified.code || 'APPROVAL_INVALID',
          workflowId,
          completedSteps,
          message: verified.message || 'Workflow approval ticket invalid or expired.'
        };
      }
      approvalsUsed = 1;
      approvedBy = verified.ticket?.decidedBy || 'human-ticket';
      approvalSatisfied = true;
    } else if (effectiveMode !== 'os-dialog') {
      // Fail-closed on any unknown/empty/unhandled approvalMode!
      return {
        ok: false,
        blockedBySafetyGate: true,
        error: 'INVALID_APPROVAL_MODE',
        workflowId,
        completedSteps,
        message: `Unsupported workflow approvalMode "${String(effectiveMode)}" (fail-closed; zero write steps fired).`,
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
    }

    if (!approvalSatisfied) {
      return {
        ok: false,
        blockedBySafetyGate: true,
        error: 'APPROVAL_NOT_SATISFIED',
        workflowId,
        completedSteps,
        message: 'Human approval was not satisfied (fail-closed; zero write steps fired).',
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
    }
  }

  // Phase C: Execute remaining (mutating & post-write) steps sequentially — ZERO silent auto-retry!
  let finalData = null;
  for (const step of postApprovalSteps) {
    let stepRes;
    try {
      stepRes = await runSingleWorkflowStep(step, {
        ir,
        defaultBaseUrl,
        userArgs: safeArgs,
        stepOutputs,
        primarySession: session,
        allSessions
      });
    } catch (err) {
      const failRes = {
        ok: false,
        error: 'WORKFLOW_WRITE_STEP_ERROR',
        workflowId,
        failedStepId: step.stepId,
        completedSteps,
        approvalsUsed,
        message: err?.message || String(err),
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
      await appendWorkflowAuditLog(auditLogPath, { ts: new Date().toISOString(), event: 'WORKFLOW_FAILED', workflowId, failedStepId: step.stepId, error: failRes.error });
      return failRes;
    }

    if (!stepRes.ok) {
      const failRes = {
        ok: false,
        error: stepRes.error || 'WORKFLOW_STEP_FAILED',
        workflowId,
        failedStepId: step.stepId,
        status: stepRes.status,
        completedSteps,
        approvalsUsed,
        data: stepRes.data,
        message: stepRes.message || `Workflow step "${step.stepId}" failed`,
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
      await appendWorkflowAuditLog(auditLogPath, { ts: new Date().toISOString(), event: 'WORKFLOW_FAILED', workflowId, failedStepId: step.stepId, error: failRes.error });
      return failRes;
    }
    stepOutputs[step.stepId] = stepRes.output;
    stepSafeSummaries[step.stepId] = stepRes.isHtmlOutput ? stepRes.redactedSummary : stepRes.output;
    // Never return raw HTML hidden form tokens in finalData!
    finalData = stepSafeSummaries[step.stepId];
    completedSteps.push({ stepId: step.stepId, safety: step.safety, status: stepRes.status });
  }

  if (postApprovalSteps.length === 0 && preFlightSteps.length > 0) {
    const lastId = preFlightSteps[preFlightSteps.length - 1].stepId;
    finalData = stepSafeSummaries[lastId] ?? null;
  }

  const latencyMs = Math.round((performance.now() - startedAt) * 10) / 10;
  await appendWorkflowAuditLog(auditLogPath, {
    ts: new Date().toISOString(),
    event: 'WORKFLOW_COMPLETED',
    workflowId,
    stepsExecuted: completedSteps.length,
    approvalsUsed,
    approvedBy: approvedBy || undefined,
    latencyMs
  });

  return {
    ok: true,
    workflowId,
    stepsExecuted: completedSteps.length,
    completedSteps,
    approvalsUsed,
    approvedBy: approvedBy || undefined,
    data: finalData,
    outcomeReceipt: {
      kind: postApprovalSteps.length > 0 ? 'WORKFLOW_WRITE_COMPLETED' : 'WORKFLOW_READ_COMPLETED',
      appName: appName || defaultBaseUrl,
      workflowId,
      goal: workflow.goal || workflow.id,
      stepsExecuted: completedSteps.length,
      approvalsUsed,
      latencyMs
    },
    latencyMs
  };
}
