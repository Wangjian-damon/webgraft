import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { computeSchemaCompleteness, isMutatingSafety } from '../ir/schema.mjs';
import { buildAuthHeaders } from './session-store.mjs';
import { healCapabilityFromBundleDiff } from './self-heal.mjs';
import {
  canUseNativeOsDialog,
  createApprovalTicket,
  requestNativeOsApproval,
  verifyAndConsumeApproval
} from './approval.mjs';
import { createPageFetchPool, executePageFetchViaCdp } from '../cdp/browser.mjs';
import {
  applyPersonalScopeToIr,
  buildTaskFeasibilityAdvisory,
  evaluateCapabilityAccess,
  extractPrincipalFromPayload,
  humanizeCapability,
  mergePrincipals
} from './capability-graph.mjs';
import { resolveLocale } from './locale.mjs';

const SIGNATURE_OR_WAF_RE = /\b(sign|signature|x-sign|nonce|hmac|sm4|aes|encrypt|encrypted|anti[-_]?replay|browser[-_\s]?context|waf|cors)\b/i;
const BINARY_CONTENT_TYPE_RE = /^(application\/(pdf|octet-stream|zip|gzip|vnd\.ms-excel|vnd\.openxmlformats-officedocument\.|msword)|image\/|audio\/|video\/)/i;

/** @type {WeakMap<object, { len: number, firstId: string, lastId: string, byId: Map<string, any> }>} */
const CAP_BY_ID_CACHE = new WeakMap();

export function findCapabilityById(ir, capabilityId) {
  const caps = ir?.capabilities || [];
  if (!ir || typeof ir !== 'object') return caps.find((c) => c.id === capabilityId);
  const len = caps.length;
  const firstId = caps[0]?.id || '';
  const lastId = caps[len - 1]?.id || '';
  let cached = CAP_BY_ID_CACHE.get(ir);
  if (!cached || cached.len !== len || cached.firstId !== firstId || cached.lastId !== lastId) {
    const byId = new Map();
    for (let i = 0; i < len; i++) byId.set(caps[i].id, caps[i]);
    cached = { len, firstId, lastId, byId };
    CAP_BY_ID_CACHE.set(ir, cached);
  }
  return cached.byId.get(capabilityId);
}

let sharedPageFetchPool = null;
function getSharedPageFetchPool() {
  if (!sharedPageFetchPool) {
    sharedPageFetchPool = createPageFetchPool({ idleTtlMs: 45000 });
  }
  return sharedPageFetchPool;
}

export async function closeDefaultPageFetchPool() {
  if (sharedPageFetchPool) {
    const p = sharedPageFetchPool;
    sharedPageFetchPool = null;
    await p.closeAll();
  }
}

const HTML_CONTENT_TYPE_RE = /\b(?:text\/html|application\/xhtml\+xml)\b/i;
const HTML_DOC_PREFIX_RE = /^\s*(?:<!doctype\s+html\b|<html\b)/i;
const HTML_LOGIN_PASSWORD_INPUT_RE = /<input\b[^>]*\btype\s*=\s*["']?password["']?/i;
const HTML_LOGIN_FORM_ACTION_RE = /<form\b[^>]*\baction\s*=\s*["'][^"']*(?:login|signin|sign-in|sso|oauth|cas|saml|auth)[^"']*["']/i;
const HTML_LOGIN_TITLE_RE = /<title\b[^>]*>[^<]*(?:\blogin\b|\bsign\s*in\b|\bsso\b|single\s*sign|登录|统一认证|统一身份认证)[^<]*<\/title>/i;
const LOGIN_REDIRECT_URL_RE = /\/(?:login|signin|sign-in|sso|cas\/login|oauth2?\/authorize|saml)\b/i;

export function detectResponseAnomaly(httpStatus, jsonBody, envelopeCfg = {}, contentType = '', finalUrl = '') {
  const authCodes = new Set(envelopeCfg.authErrorCodes || [401, 40001, 10001]);
  const forbiddenCodes = new Set(envelopeCfg.forbiddenCodes || [403]);
  const successCodes = new Set(envelopeCfg.successCodes || [0, 200]);

  if (httpStatus === 0) {
    return { kind: 'NETWORK_ERROR', detail: String(jsonBody?.error || 'Network or DNS error') };
  }
  if (httpStatus === 401) return { kind: 'AUTH_EXPIRED', detail: 'HTTP 401 Unauthorized' };
  if (httpStatus === 429) {
    const msg = String(jsonBody?.msg || jsonBody?.message || (typeof jsonBody === 'string' ? jsonBody.slice(0, 200) : ''));
    return { kind: 'ANTI_BOT_OR_RATE_LIMIT', detail: msg || 'HTTP 429 Too Many Requests / Anti-Bot' };
  }
  if (httpStatus === 403) {
    const msg = String(jsonBody?.msg || jsonBody?.message || jsonBody?.errors?.[0]?.message || (typeof jsonBody === 'string' ? jsonBody.slice(0, 200) : ''));
    if (/csrf/i.test(msg)) return { kind: 'CSRF_INVALID', detail: msg };
    if (SIGNATURE_OR_WAF_RE.test(msg) || /captcha|cloudflare|turnstile|bot|challenge|waf/i.test(msg)) {
      return { kind: 'BROWSER_CONTEXT_REQUIRED', detail: msg };
    }
    return { kind: 'FORBIDDEN', detail: msg || 'HTTP 403 Forbidden' };
  }
  if (httpStatus === 404) return { kind: 'ENDPOINT_DRIFT', detail: jsonBody?.msg || 'HTTP 404 Not Found' };
  if (httpStatus === 400) {
    const msg = String(jsonBody?.msg || jsonBody?.message || '');
    if (SIGNATURE_OR_WAF_RE.test(msg)) return { kind: 'BROWSER_CONTEXT_REQUIRED', detail: msg };
    if (/unknown|parameter|field|expected|deprecated|schema/i.test(msg)) {
      return { kind: 'SCHEMA_DRIFT', detail: msg };
    }
    return { kind: 'CLIENT_ERROR', detail: msg || 'HTTP 400 Bad Request' };
  }
  if (httpStatus === 405) {
    return { kind: 'METHOD_NOT_ALLOWED', detail: String(jsonBody?.msg || jsonBody?.message || 'HTTP 405 Method Not Allowed') };
  }
  if (httpStatus >= 400 && httpStatus < 500) {
    return { kind: 'CLIENT_ERROR', detail: String(jsonBody?.msg || jsonBody?.message || `HTTP ${httpStatus}`) };
  }
  if (httpStatus >= 500) return { kind: 'SERVER_ERROR', detail: `HTTP ${httpStatus}` };

  // Inspect HTTP-200 HTML SSO / login redirect pages (enterprise gateways that 302->200 to an IdP login page)
  if (typeof jsonBody === 'string') {
    const isHtml = HTML_CONTENT_TYPE_RE.test(String(contentType || '')) || HTML_DOC_PREFIX_RE.test(jsonBody);
    if (isHtml) {
      const sample = jsonBody.slice(0, 16384);
      const redirectedToLogin = Boolean(finalUrl && LOGIN_REDIRECT_URL_RE.test(String(finalUrl)));
      if (
        HTML_LOGIN_PASSWORD_INPUT_RE.test(sample) ||
        HTML_LOGIN_FORM_ACTION_RE.test(sample) ||
        HTML_LOGIN_TITLE_RE.test(sample) ||
        redirectedToLogin
      ) {
        return {
          kind: 'AUTH_EXPIRED',
          detail: redirectedToLogin
            ? `HTTP ${httpStatus} HTML login/SSO redirect (${finalUrl})`
            : `HTTP ${httpStatus} HTML login/SSO page returned instead of API response`
        };
      }
    }
  }

  // Inspect enterprise HTTP-200 JSON error envelopes
  if (jsonBody && typeof jsonBody === 'object' && !jsonBody.binary) {
    const code = jsonBody.code ?? jsonBody.errcode ?? jsonBody.errno;
    const msg = String(jsonBody.msg || jsonBody.message || jsonBody.errmsg || '');
    if (typeof code === 'number' && !successCodes.has(code)) {
      if (SIGNATURE_OR_WAF_RE.test(msg)) {
        return { kind: 'BROWSER_CONTEXT_REQUIRED', detail: `Envelope code=${code} (${msg})` };
      }
      if (authCodes.has(code) || /session|expired|unauth|login/i.test(msg)) {
        return { kind: 'AUTH_EXPIRED', detail: `Envelope code=${code} (${msg})` };
      }
      if (forbiddenCodes.has(code) || /forbidden|permission|admin/i.test(msg)) {
        return { kind: 'FORBIDDEN', detail: `Envelope code=${code} (${msg})` };
      }
      if (code === 404) {
        return { kind: 'ENDPOINT_DRIFT', detail: `Envelope code=404 (${msg})` };
      }
      return { kind: 'BUSINESS_ERROR', detail: `Envelope code=${code} (${msg})` };
    }
    if (jsonBody.success === false) {
      if (SIGNATURE_OR_WAF_RE.test(msg)) {
        return { kind: 'BROWSER_CONTEXT_REQUIRED', detail: msg };
      }
      return { kind: 'BUSINESS_ERROR', detail: msg || 'Envelope success=false' };
    }
  }

  return null;
}

function resolveApiOrigin(ir, cap = null) {
  if (cap?.origin && /^https?:\/\//i.test(cap.origin)) return cap.origin;
  const explicitOrigin = (ir.target?.apiBaseUrls || []).find((u) => /^https?:\/\//i.test(u));
  return explicitOrigin || ir.target?.baseUrl || '';
}

/**
 * Gate 1 — Pre-Flight Deterministic Schema & Type Quality Gate:
 * Validates required parameters, enum bounds, and primitive types in <0.1ms BEFORE
 * sending a single byte over HTTP, preventing hallucinated LLM payloads from hitting prod.
 */
export function validatePreFlight(cap, rawArgs = {}) {
  const aliases = cap.paramAliases || {};
  const args = {};
  for (const [k, v] of Object.entries(rawArgs || {})) {
    args[aliases[k] || k] = v;
  }

  const violations = [];
  const pathKeys = Object.keys(cap.pathParams || {});
  const allParams = [
    ...Object.entries(cap.pathParams || {}).map(([k, m]) => ({ location: 'path', name: k, meta: m })),
    ...Object.entries(cap.queryParams || {}).map(([k, m]) => ({ location: 'query', name: k, meta: m })),
    ...Object.entries(cap.bodyParams || {}).map(([k, m]) => ({ location: 'body', name: k, meta: m }))
  ];

  // Fail-closed RPC Action Pinning (case-insensitive to block Method=/ACTION= smuggling)
  const pinnedRpc = cap.actionParam && cap.actionParam.name && cap.actionParam.value ? cap.actionParam : null;
  if (pinnedRpc) {
    const pinnedLower = pinnedRpc.name.toLowerCase();
    for (const [argKey, argVal] of Object.entries(args)) {
      if (argKey.toLowerCase() === pinnedLower && argVal !== undefined && String(argVal) !== String(pinnedRpc.value)) {
        violations.push({
          field: argKey,
          location: pinnedRpc.in === 'body' ? 'body' : 'query',
          code: 'RPC_ACTION_MISMATCH',
          expected: pinnedRpc.value,
          actual: argVal,
          message: `Cannot override pinned RPC action "${pinnedRpc.name}=${pinnedRpc.value}" with "${argKey}=${argVal}"`
        });
      }
    }
  }

  for (const { location, name, meta } of allParams) {
    let val = args[name];
    if (pinnedRpc && pinnedRpc.name === name && pinnedRpc.in === location && (val === undefined || val === null || val === '')) {
      val = pinnedRpc.value;
    }
    if (location === 'path' && val === undefined && pathKeys.length === 1 && args.id !== undefined) {
      val = args.id;
    }

    if (meta.required && (val === undefined || val === null || val === '')) {
      violations.push({
        field: name,
        location,
        code: 'MISSING_REQUIRED',
        message: `Missing required ${location} parameter "${name}"`
      });
      continue;
    }

    if (val === undefined || val === null || val === '') continue;

    if (Array.isArray(meta.enum) && meta.enum.length > 0 && !meta.enum.includes(val) && !meta.enum.includes(String(val))) {
      const formattedAllowed = meta.enum
        .map((v) => (meta.enumLabels?.[v] ? `${v}(${meta.enumLabels[v]})` : String(v)))
        .join(', ');
      violations.push({
        field: name,
        location,
        code: 'INVALID_ENUM',
        allowedValues: meta.enum,
        actual: val,
        message: `Invalid value "${val}" for "${name}". Allowed values: ${formattedAllowed}`
      });
    }

    if (meta.type === 'number' && typeof val !== 'number' && Number.isNaN(Number(val))) {
      violations.push({
        field: name,
        location,
        code: 'INVALID_TYPE',
        expected: 'number',
        actual: typeof val,
        message: `Parameter "${name}" expects a number, got "${val}"`
      });
    }

    if (meta.type === 'boolean' && typeof val !== 'boolean' && val !== 'true' && val !== 'false') {
      violations.push({
        field: name,
        location,
        code: 'INVALID_TYPE',
        expected: 'boolean',
        actual: typeof val,
        message: `Parameter "${name}" expects a boolean, got "${val}"`
      });
    }
  }

  const schemaCompleteness = cap.schemaCompleteness || computeSchemaCompleteness(cap).schemaCompleteness;
  const warnings = [];
  const expectsBody = ['POST', 'PUT', 'PATCH'].includes(String(cap.method || '').toUpperCase());
  const hasOpenApi = (cap.schemaSources || []).includes('openapi') || (cap.evidence || []).includes('openapi');
  const bodyParamCount = Object.keys(cap.bodyParams || {}).length;

  if (isMutatingSafety(cap.safety) && (schemaCompleteness === 'none' || (expectsBody && bodyParamCount === 0 && !hasOpenApi))) {
    warnings.push({
      code: 'MISSING_BODY_SCHEMA',
      severity: 'warning',
      schemaCompleteness,
      message: `Write capability "${cap.id}" has no extracted body parameter schema (schemaCompleteness=${schemaCompleteness}); Gate 1 could not pre-validate request body fields.`
    });
  }

  if (cap.safetyConflict) {
    warnings.push({
      code: 'SAFETY_METHOD_CONFLICT',
      severity: 'warning',
      message:
        cap.safetyEvidence?.summary ||
        `HTTP method ${cap.method} conflicts with endpoint verb semantics; escalated to ${cap.safety} (fail-closed).`
    });
  }

  return {
    passed: violations.length === 0,
    schemaCompleteness,
    violations,
    warnings
  };
}

function canonicalResourcePath(pathTemplate = '') {
  return String(pathTemplate || '')
    .replace(/:[a-zA-Z_][a-zA-Z0-9_]*/g, ':*')
    .replace(/\/+$/, '');
}

/**
 * Find a companion single-entity READ detail endpoint for post-write read-back verification
 * (e.g. after POST /api/v1/orders/:id/approve, accurately locate GET /api/v1/orders/:id
 * rather than accidentally grabbing /api/v1/orders/:id/logs or /invoice).
 */
export function findCompanionReadDetailCap(ir, writeCap, args = {}) {
  const domain = writeCap.id.split('.')[0];
  const writePathKeys = Object.keys(writeCap.pathParams || {});
  const entityId = (writePathKeys.length === 1 ? args[writePathKeys[0]] : undefined) ?? args.id;
  if (!entityId) return null;

  const writeCanonical = canonicalResourcePath(writeCap.pathTemplate);
  const lastParamIdx = writeCanonical.lastIndexOf(':*');
  const expectedParentPath = lastParamIdx !== -1 ? writeCanonical.slice(0, lastParamIdx + 2) : '';

  const candidates = (ir.capabilities || []).filter((c) => {
    if (c.safety !== 'READ' || c.method !== 'GET') return false;
    if (c.id === writeCap.id) return false;
    if (c.id.split('.')[0] !== domain) return false;
    const pKeys = Object.keys(c.pathParams || {});
    return pKeys.length === 1;
  });

  if (candidates.length === 0) return null;

  const scored = candidates
    .map((c) => {
      const candCanonical = canonicalResourcePath(c.pathTemplate);
      let score = 0;
      if (expectedParentPath && candCanonical === expectedParentPath) score += 100;
      if (candCanonical.endsWith('/:*')) score += 40; // Direct entity detail (not /:id/logs or /:id/invoice)
      else score -= 60; // Penalize sub-resource endpoints like /:id/logs
      if (/detail|get|info/i.test(c.id)) score += 10;
      if (/log|history|audit|invoice|comment|attachment|export/i.test(c.pathTemplate)) score -= 80;
      return { cap: c, score };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score);

  const detailCap = scored[0]?.cap || null;
  if (!detailCap) return null;

  const detailParamName = Object.keys(detailCap.pathParams)[0];
  return { detailCap, readArgs: { [detailParamName]: entityId } };
}

const SENSITIVE_BASENAME_RE =
  /^(session\.json|\.env(?:\..+)?|id_rsa|id_ed25519|id_ecdsa|authorized_keys|known_hosts|credentials|passwd|shadow|\.npmrc|\.netrc|\.pypirc|\.zshrc|\.bashrc|\.bash_profile|\.profile)$/i;
const SENSITIVE_DIR_SEGMENT_RE = /^(?:\.ssh|\.aws|\.gnupg|\.kube|\.git)$/i;
const SENSITIVE_SYSTEM_PREFIX_RE = /^(?:\/etc\/|\/private\/etc\/|\/proc\/|\/sys\/|[a-z]:\\windows\\system32\\)/i;

function fsSandboxError(message) {
  /** @type {Error & { code?: string }} */
  const err = new Error(message);
  err.code = 'FS_SANDBOX_VIOLATION';
  return err;
}

async function resolveRealOrNearestParent(absPath) {
  try {
    return await fs.realpath(absPath);
  } catch {
    const parent = path.dirname(absPath);
    if (parent === absPath) return absPath;
    const realParent = await resolveRealOrNearestParent(parent);
    return path.join(realParent, path.basename(absPath));
  }
}

function isPathInsideDir(targetPath, rootDir) {
  const normTarget = path.resolve(targetPath);
  const normRoot = path.resolve(rootDir);
  return normTarget === normRoot || normTarget.startsWith(normRoot + path.sep);
}

/**
 * Enforce local filesystem safety boundaries for multipart uploads (`filePath`) and
 * binary/CSV exports (`saveToPath` / `__saveToPath`).
 * Always blocks sensitive credential/system paths; when `allowedDirs` is provided
 * (mandatory in MCP mode), strictly confines access inside those realpath-resolved roots.
 */
async function validateLocalFsPath(rawPath, { mode = 'read', allowedDirs = null } = {}) {
  const raw = String(rawPath || '').trim();
  if (!raw || raw.includes('\0')) {
    throw fsSandboxError(`Invalid local ${mode} path`);
  }
  const abs = path.resolve(raw);
  const realTarget = await resolveRealOrNearestParent(abs);
  const normUnix = realTarget.split(path.sep).join('/');
  const base = path.basename(realTarget);
  const segments = realTarget.split(path.sep).filter(Boolean);

  if (SENSITIVE_BASENAME_RE.test(base) || SENSITIVE_SYSTEM_PREFIX_RE.test(normUnix)) {
    throw fsSandboxError(`Security block: local ${mode} access to sensitive file "${base}" is forbidden`);
  }
  if (segments.some((s) => SENSITIVE_DIR_SEGMENT_RE.test(s))) {
    throw fsSandboxError(`Security block: local ${mode} access inside protected directory is forbidden`);
  }

  let matchedAllowedRoot = false;
  if (Array.isArray(allowedDirs)) {
    if (allowedDirs.length === 0) {
      throw fsSandboxError(`Security block: local filesystem ${mode} is disabled in sandbox mode`);
    }
    for (const dir of allowedDirs) {
      const realRoot = await resolveRealOrNearestParent(path.resolve(dir));
      if (isPathInsideDir(realTarget, realRoot)) {
        matchedAllowedRoot = true;
        break;
      }
    }
    if (!matchedAllowedRoot) {
      throw fsSandboxError(`Security block: local ${mode} path "${raw}" escapes allowed sandbox directories`);
    }
  }

  // Block touching internal ~/.webgraft state (apps/*/session.json, approvals/, audit.jsonl) unless inside an explicitly allowed sandbox root (e.g. downloads/)
  if (!matchedAllowedRoot && segments.some((s) => s.toLowerCase() === '.webgraft')) {
    throw fsSandboxError(`Security block: direct ${mode} access to .webgraft internal state is forbidden`);
  }
  return realTarget;
}

async function buildRequestSpec(ir, cap, rawArgs = {}, fsPolicy = {}) {
  const baseUrl = resolveApiOrigin(ir, cap);
  if (!baseUrl) throw new Error('Capability IR missing target.baseUrl');

  const aliases = cap.paramAliases || {};
  const args = {};
  let saveToPath = '';
  for (const [k, v] of Object.entries(rawArgs || {})) {
    if (k === '__saveToPath' || k === 'saveToPath') {
      saveToPath = String(v || '').trim();
      continue;
    }
    args[aliases[k] || k] = v;
  }
  if (saveToPath) {
    saveToPath = await validateLocalFsPath(saveToPath, {
      mode: 'write',
      allowedDirs: fsPolicy.allowedWriteDirs ?? null
    });
  }

  let resolvedPath = cap.pathTemplate;
  const usedKeys = new Set();
  for (const match of cap.pathTemplate.matchAll(/:([a-zA-Z_][a-zA-Z0-9_]*)/g)) {
    const pName = match[1];
    let val = args[pName];
    if (val === undefined && Object.keys(cap.pathParams || {}).length === 1 && args.id !== undefined) {
      val = args.id;
      usedKeys.add('id');
    } else {
      usedKeys.add(pName);
    }
    if (val === undefined || val === null || val === '') {
      throw new Error(`Missing required path parameter: "${pName}" for ${cap.id}`);
    }
    resolvedPath = resolvedPath.replace(`:${pName}`, encodeURIComponent(String(val)));
  }

  const url = new URL(resolvedPath, baseUrl);
  let body = undefined;
  let contentType = '';
  let previewBody = undefined;

  // Enforce & auto-inject pinned RPC action discriminator case-insensitively (blocks case-variant smuggling)
  const pinnedRpc = cap.actionParam && cap.actionParam.name && cap.actionParam.value ? cap.actionParam : null;
  if (pinnedRpc) {
    const pinnedLower = pinnedRpc.name.toLowerCase();
    for (const [argKey, argVal] of Object.entries(args)) {
      if (argKey.toLowerCase() === pinnedLower) {
        if (argVal !== undefined && String(argVal) !== String(pinnedRpc.value)) {
          throw new Error(
            `RPC_ACTION_MISMATCH: Cannot override pinned RPC action "${pinnedRpc.name}=${pinnedRpc.value}" with "${argKey}=${argVal}"`
          );
        }
        usedKeys.add(argKey); // strip case-variant duplicates from query & body
      }
    }
    if (pinnedRpc.in === 'query') {
      url.searchParams.set(pinnedRpc.name, String(pinnedRpc.value));
    }
  }

  if (cap.protocol === 'graphql') {
    const variables = {};
    for (const [k, v] of Object.entries(args)) {
      if (!usedKeys.has(k) && v !== undefined) variables[k] = v;
    }
    const gqlPayload = {
      operationName: cap.operationName,
      query: cap.graphqlQuery || '',
      variables
    };
    body = JSON.stringify(gqlPayload);
    contentType = 'application/json';
    previewBody = gqlPayload;
  } else if (cap.method === 'GET' || cap.method === 'HEAD' || cap.method === 'DELETE') {
    for (const [k, v] of Object.entries(args)) {
      if (!usedKeys.has(k) && v !== undefined && v !== null) {
        url.searchParams.set(k, String(v));
      }
    }
  } else {
    // Route declared queryParams onto URL query string even on POST/PUT/PATCH requests
    const declaredQueryKeys = new Set(Object.keys(cap.queryParams || {}));
    const payload = {};
    for (const [k, v] of Object.entries(args)) {
      if (usedKeys.has(k) || v === undefined) continue;
      if (declaredQueryKeys.has(k) && !(k in (cap.bodyParams || {}))) {
        if (v !== null) url.searchParams.set(k, String(v));
      } else {
        payload[k] = v;
      }
    }
    if (pinnedRpc && pinnedRpc.in === 'body') {
      payload[pinnedRpc.name] = pinnedRpc.value;
    }

    const declaredCt = String(cap.contentType || '').toLowerCase();
    const hasFileArg = Object.values(payload).some(
      (v) => v && typeof v === 'object' && !Array.isArray(v) && (typeof v.filePath === 'string' || typeof v.filename === 'string')
    );

    if (declaredCt === 'multipart/form-data' || hasFileArg) {
      const form = new FormData();
      const previewSummary = {};
      for (const [k, v] of Object.entries(payload)) {
        if (v && typeof v === 'object' && !Array.isArray(v) && (v.filePath || v.filename)) {
          let bytesBuf;
          let fname = v.filename || 'upload.bin';
          if (v.filePath) {
            const resolvedFile = await validateLocalFsPath(String(v.filePath), {
              mode: 'read',
              allowedDirs: fsPolicy.allowedReadDirs ?? null
            });
            bytesBuf = await fs.readFile(resolvedFile);
            fname = v.filename || path.basename(resolvedFile);
          } else {
            bytesBuf = Buffer.isBuffer(v.content)
              ? v.content
              : v.encoding === 'base64'
                ? Buffer.from(String(v.content || ''), 'base64')
                : Buffer.from(String(v.content ?? ''), 'utf8');
          }
          const mime = v.mimeType || 'application/octet-stream';
          form.append(k, new Blob([bytesBuf], { type: mime }), fname);
          previewSummary[k] = `[File: ${fname} (${bytesBuf.length} bytes, ${mime})]`;
        } else if (v !== null) {
          form.append(k, typeof v === 'object' ? JSON.stringify(v) : String(v));
          previewSummary[k] = v;
        }
      }
      body = form;
      contentType = 'multipart/form-data'; // Note: do NOT set raw header manually; fetch attaches boundary
      previewBody = previewSummary;
    } else if (declaredCt === 'application/x-www-form-urlencoded') {
      const sp = new URLSearchParams();
      for (const [k, v] of Object.entries(payload)) {
        if (v === null) continue;
        if (Array.isArray(v)) {
          for (const item of v) sp.append(k, String(item));
        } else {
          sp.append(k, typeof v === 'object' ? JSON.stringify(v) : String(v));
        }
      }
      body = sp.toString();
      contentType = 'application/x-www-form-urlencoded';
      previewBody = payload;
    } else {
      body = JSON.stringify(payload);
      contentType = 'application/json';
      previewBody = payload;
    }
  }

  return {
    method: cap.method,
    url: url.toString(),
    body,
    contentType,
    previewBody,
    saveToPath: saveToPath || undefined
  };
}

async function appendAuditLog(auditPath, entry) {
  if (!auditPath) return;
  try {
    await fs.mkdir(path.dirname(auditPath), { recursive: true });
    await fs.appendFile(auditPath, JSON.stringify(entry) + '\n', 'utf8');
  } catch {
    // non-fatal
  }
}

/**
 * Pure-HTTP Capability Executor with:
 * - Strict two-phase human approval tickets (MCP mode forbids AI self-confirm!)
 * - Direct human CLI dry-run/confirm gate
 * - Dual HTTP + Enterprise JSON envelope anomaly detection
 * - Automatic CSRF refresh & Bundle-Diff Self-Healing
 * - Local audit trail
 */
function diffShallowObjects(beforeObj, afterObj) {
  if (!beforeObj || !afterObj || typeof beforeObj !== 'object' || typeof afterObj !== 'object') return [];
  const changes = [];
  const keys = new Set([...Object.keys(beforeObj), ...Object.keys(afterObj)]);
  for (const k of keys) {
    const b = beforeObj[k];
    const a = afterObj[k];
    if (JSON.stringify(b) !== JSON.stringify(a)) {
      changes.push({ field: k, before: b, after: a });
    }
  }
  return changes;
}

function formatApprovalChannelLabel(approvedBy, lang = 'zh') {
  const raw = approvedBy?.decidedBy || approvedBy?.channel || '';
  if (lang === 'en') {
    if (raw === 'human-os-dialog') return 'Native OS approval dialog';
    if (raw === 'human-web-ui') return 'Local approval console';
    if (raw === 'human-cli' || raw === 'human-ask-tty') return 'Terminal confirmation';
    if (raw === 'agent-harness-native') return 'Host prompt confirmation';
    return raw || 'Confirmed';
  }
  if (raw === 'human-os-dialog') return '桌面原生弹窗本人确认';
  if (raw === 'human-web-ui') return '本地审批控制台本人确认';
  if (raw === 'human-cli' || raw === 'human-ask-tty') return '终端本人确认';
  if (raw === 'agent-harness-native') return '宿主对话权限确认';
  return raw || '已确认';
}

const RECEIPT_FIELD_LABELS = {
  status: '状态',
  note: '备注',
  tier: '客户等级',
  amount: '金额',
  customer: '客户',
  reason: '原因'
};

const RECEIPT_VALUE_LABELS = {
  pending: '待审批 (pending)',
  approved: '已通过 (approved)',
  refunded: '已退款 (refunded)',
  rejected: '已驳回 (rejected)',
  enterprise: '企业版 (enterprise)',
  growth: '成长版 (growth)'
};

function formatReceiptVal(val, lang = 'zh') {
  if (val === null || val === undefined || val === '') return '—';
  const s = String(val);
  if (lang === 'en') return s;
  return RECEIPT_VALUE_LABELS[s.toLowerCase()] || s;
}

function buildOutcomeReceipt({ ir, appName, cap, args, impactSummary, approvedBy, data, beforeSnapshot, postWriteVerification, healed, latencyMs, locale = '' }) {
  const lang = resolveLocale({ locale, text: impactSummary || '' });
  const portalUrl = ir.target?.baseUrl || '';
  const displayApp = appName || portalUrl || 'portal';
  const businessTitle = lang === 'zh' ? (cap.businessTitle || humanizeCapability(cap).title) : (cap.description || cap.id);
  const changes = postWriteVerification?.changes || [];
  const changeDesc =
    changes.length > 0
      ? changes
          .map((ch) =>
            lang === 'zh'
              ? `${RECEIPT_FIELD_LABELS[ch.field] || ch.field}：${formatReceiptVal(ch.before, 'zh')} → ${formatReceiptVal(ch.after, 'zh')}`
              : `${ch.field}: ${formatReceiptVal(ch.before, 'en')} → ${formatReceiptVal(ch.after, 'en')}`
          )
          .join(lang === 'zh' ? '；' : '; ')
      : null;

  if (isMutatingSafety(cap.safety)) {
    const whatWasDone = impactSummary || businessTitle;
    const approvalLabel = formatApprovalChannelLabel(approvedBy, lang);

    if (lang === 'en') {
      const verifiedLine = postWriteVerification?.verified
        ? `Verified persisted${changeDesc ? ` (${changeDesc})` : ''}`
        : 'Submitted to target system';
      const mdLines = [
        `### ✅ Completed (${displayApp})`,
        `- **Action**: ${whatWasDone}`,
        `- **Verified Effect**: ${verifiedLine}`,
        `- **Approved Via**: ${approvalLabel}`
      ];
      if (changes.length > 0) {
        mdLines.push('', '| Field | Before | After |', '| --- | --- | --- |');
        for (const ch of changes) {
          mdLines.push(`| ${ch.field} | ${formatReceiptVal(ch.before, 'en')} | **${formatReceiptVal(ch.after, 'en')}** |`);
        }
      }
      if (portalUrl) {
        mdLines.push('', `- **Verify In Portal**: ${portalUrl}`);
      }
      return {
        kind: 'WRITE_COMPLETED',
        locale: 'en',
        appName: displayApp,
        portalUrl,
        whatWasDone,
        verifiedEffect: verifiedLine,
        changes,
        before: beforeSnapshot || undefined,
        after: postWriteVerification?.snapshot || data?.item || undefined,
        humanApproval: approvedBy?.decidedBy || approvedBy?.channel || 'confirmed',
        humanApprovalLabel: approvalLabel,
        healed: healed?.diff ? `${healed.diff.oldPath} → ${healed.diff.newPath}` : undefined,
        latencyMs,
        whereToSee: portalUrl ? `Open ${portalUrl} to verify the updated record` : undefined,
        summaryMarkdown: mdLines.join('\n')
      };
    }

    const verifiedLine = postWriteVerification?.verified
      ? `已核验生效${changeDesc ? `（${changeDesc}）` : ''}`
      : '已提交至目标系统';
    const mdLines = [
      `### ✅ 已办成（${displayApp}）`,
      `- **完成事项**：${whatWasDone}`,
      `- **最终结果**：${verifiedLine}`,
      `- **确认方式**：${approvalLabel}`
    ];
    if (changes.length > 0) {
      mdLines.push('', '| 项目 | 变更前 | 变更后 |', '| --- | --- | --- |');
      for (const ch of changes) {
        const label = RECEIPT_FIELD_LABELS[ch.field] || ch.field;
        mdLines.push(`| ${label} | ${formatReceiptVal(ch.before, 'zh')} | **${formatReceiptVal(ch.after, 'zh')}** |`);
      }
    }
    if (portalUrl) {
      mdLines.push('', `- **查看核对**：${portalUrl}`);
    }
    return {
      kind: 'WRITE_COMPLETED',
      locale: 'zh',
      appName: displayApp,
      portalUrl,
      whatWasDone,
      verifiedEffect: verifiedLine,
      changes,
      before: beforeSnapshot || undefined,
      after: postWriteVerification?.snapshot || data?.item || undefined,
      humanApproval: approvedBy?.decidedBy || approvedBy?.channel || 'confirmed',
      humanApprovalLabel: approvalLabel,
      healed: healed?.diff ? `${healed.diff.oldPath} → ${healed.diff.newPath}` : undefined,
      latencyMs,
      whereToSee: portalUrl ? `打开 ${portalUrl} 刷新即可直观查看最新状态` : undefined,
      summaryMarkdown: mdLines.join('\n')
    };
  }

  const itemCount = Array.isArray(data?.items)
    ? data.items.length
    : Array.isArray(data?.data?.customers)
      ? data.data.customers.length
      : Array.isArray(data)
        ? data.length
        : null;
  const whatWasDone = businessTitle;

  if (lang === 'en') {
    const verifiedEffect = itemCount !== null ? `Fetched ${itemCount} live record(s)` : 'Fetched live data';
    const mdLines = [
      `### 📊 Query Result (${displayApp})`,
      `- **Query**: ${whatWasDone}`,
      `- **Summary**: ${verifiedEffect}`
    ];
    if (portalUrl) mdLines.push(`- **Source**: ${portalUrl}`);
    return {
      kind: 'READ_COMPLETED',
      locale: 'en',
      appName: displayApp,
      portalUrl,
      whatWasDone,
      verifiedEffect,
      healed: healed?.diff ? `Auto-healed portal upgrade: ${healed.diff.oldPath} → ${healed.diff.newPath}` : undefined,
      latencyMs,
      whereToSee: portalUrl ? `Live data fetched from ${portalUrl}` : undefined,
      summaryMarkdown: mdLines.join('\n')
    };
  }

  const verifiedEffect =
    itemCount !== null
      ? `已查回 ${itemCount} 条最新记录`
      : '已查回最新业务数据';
  const mdLines = [
    `### 📊 查询结果（${displayApp}）`,
    `- **查询事项**：${whatWasDone}`,
    `- **结果概览**：${verifiedEffect}`
  ];
  if (portalUrl) {
    mdLines.push(`- **数据来源**：${portalUrl}`);
  }
  return {
    kind: 'READ_COMPLETED',
    locale: 'zh',
    appName: displayApp,
    portalUrl,
    whatWasDone,
    verifiedEffect,
    healed: healed?.diff ? `系统发版已自动适配：${healed.diff.oldPath} → ${healed.diff.newPath}` : undefined,
    latencyMs,
    whereToSee: portalUrl ? `数据实时来源于 ${portalUrl}` : undefined,
    summaryMarkdown: mdLines.join('\n')
  };
}

export async function executeCapability({
  ir,
  appName = '',
  capabilityId,
  args = {},
  session = null,
  confirm = false,
  allowedSafety = 'any', // 'read' (hard lock for run_read) | 'write' (for run_write) | 'any'
  approvalMode = 'confirm', // 'confirm' (CLI) | 'os-dialog' (fail-closed desktop modal) | 'ticket' (strict out-of-band ticket) | 'host-native' (opt-in)
  approvalTicketId = '',
  approvalStoreDir = path.resolve('.webgraft/approvals'),
  nativeApprovalHandler = null, // optional test hook for os-dialog mode
  reason = '',
  impactSummary = '',
  locale = '',
  verifyAfterWrite = true,
  autoHeal = true,
  autoFallbackToPageFetch = true,
  pageFetchPool = null,
  allowedReadDirs = null,
  allowedWriteDirs = null,
  onPersistIr = null,
  onRefreshAuth = null,
  auditLogPath = null
}) {
  const cap = findCapabilityById(ir, capabilityId);
  if (!cap) {
    return { ok: false, error: 'CAPABILITY_NOT_FOUND', message: `Unknown capability "${capabilityId}"` };
  }

  const startedAt = performance.now();
  const capIsMutating = isMutatingSafety(cap.safety);

  // Hard code-level isolation between run_read and run_write
  if (allowedSafety === 'read' && capIsMutating) {
    const errRes = {
      ok: false,
      blockedBySafetyGate: true,
      error: 'READ_ONLY_TOOL_VIOLATION',
      capabilityId: cap.id,
      safety: cap.safety,
      message: `Security block: "${cap.id}" is ${cap.safety} and cannot be invoked via run_read. Use run_write so the user can authorize it.`,
      latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
    };
    await appendAuditLog(auditLogPath, {
      ts: new Date().toISOString(),
      event: 'READ_ONLY_TOOL_VIOLATION',
      capabilityId: cap.id,
      safety: cap.safety,
      ok: false
    });
    return errRes;
  }

  // Gate 1 — Pre-Flight Schema & Type Validation (fails fast in <0.1ms before touching network!)
  const preFlight = validatePreFlight(cap, args);
  if (!preFlight.passed) {
    const gateFail = {
      ok: false,
      error: 'PRE_FLIGHT_VALIDATION_FAILED',
      capabilityId: cap.id,
      safety: cap.safety,
      qualityGate: {
        preFlight
      },
      message: `Pre-flight quality gate rejected invalid arguments: ${preFlight.violations.map((v) => v.message).join('; ')}`,
      latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
    };
    await appendAuditLog(auditLogPath, {
      ts: new Date().toISOString(),
      event: 'PRE_FLIGHT_FAILED',
      capabilityId: cap.id,
      violations: preFlight.violations.map((v) => v.code),
      ok: false,
      latencyMs: gateFail.latencyMs
    });
    return gateFail;
  }

  let reqSpec;
  try {
    reqSpec = await buildRequestSpec(ir, cap, args, { allowedReadDirs, allowedWriteDirs });
  } catch (err) {
    if (err?.code === 'FS_SANDBOX_VIOLATION') {
      const fsBlock = {
        ok: false,
        blockedBySafetyGate: true,
        error: 'FS_SANDBOX_VIOLATION',
        capabilityId: cap.id,
        safety: cap.safety,
        message: err.message,
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
      await appendAuditLog(auditLogPath, {
        ts: new Date().toISOString(),
        event: 'FS_SANDBOX_VIOLATION',
        capabilityId: cap.id,
        safety: cap.safety,
        ok: false,
        latencyMs: fsBlock.latencyMs
      });
      return fsBlock;
    }
    throw err;
  }
  const preview = {
    method: reqSpec.method,
    url: reqSpec.url,
    contentType: reqSpec.contentType || undefined,
    body: reqSpec.previewBody !== undefined ? reqSpec.previewBody : undefined
  };

  function extractDispositionFilename(disposition = '') {
    const m =
      String(disposition || '').match(/filename\*=UTF-8''([^;\s]+)/i) ||
      String(disposition || '').match(/filename=["']?([^"';]+)["']?/i);
    if (!m) return '';
    try {
      return decodeURIComponent(m[1].trim());
    } catch {
      return m[1].trim();
    }
  }

  async function sendOnce(spec, activeSession, { forcePageFetch = false } = {}) {
    const extraHeaders = {
      accept: 'application/json, text/plain, */*',
      ...(spec.body && spec.contentType && spec.contentType !== 'multipart/form-data'
        ? { 'content-type': spec.contentType }
        : {}),
      ...(cap.headers || {})
    };
    const headers = buildAuthHeaders(activeSession, extraHeaders, { url: spec.url });
    const usePageFetch = forcePageFetch || cap.mode === 'page-fetch';

    if (usePageFetch) {
      const pageBody = typeof spec.body === 'string' ? spec.body : undefined;
      return executePageFetchViaCdp({
        origin: ir.target.baseUrl,
        session: activeSession,
        method: spec.method,
        url: spec.url,
        headers,
        body: pageBody,
        pool: pageFetchPool || null,
        pageClientHook: cap.pageClientHook || ''
      });
    }

    let res;
    try {
      res = await fetch(spec.url, {
        method: spec.method,
        headers,
        body: spec.body
      });
    } catch (err) {
      const code = err?.cause?.code || err?.code || '';
      const msg = err?.cause?.message || err?.message || String(err || 'fetch failed');
      return {
        status: 0,
        contentType: '',
        data: { error: code ? `${code}: ${msg}` : msg }
      };
    }
    const respCt = (res.headers.get('content-type') || '').toLowerCase();
    const disp = res.headers.get('content-disposition') || '';
    const isAttachment = /\battachment\b/i.test(disp);
    const isCsv = respCt.includes('text/csv');
    const isBinary = BINARY_CONTENT_TYPE_RE.test(respCt) || (isAttachment && !respCt.includes('application/json'));

    if (isBinary || isCsv) {
      const ab = await res.arrayBuffer();
      const buf = Buffer.from(ab);
      const filename = extractDispositionFilename(disp) || path.basename(new URL(spec.url).pathname) || 'download.bin';
      const digest = crypto.createHash('sha256').update(buf).digest('hex');
      let savedPath;
      if (spec.saveToPath) {
        const resolvedSave = path.resolve(spec.saveToPath);
        await fs.mkdir(path.dirname(resolvedSave), { recursive: true });
        await fs.writeFile(resolvedSave, buf);
        savedPath = resolvedSave;
      }
      const binaryPayload = {
        binary: true,
        contentType: respCt.split(';')[0].trim() || 'application/octet-stream',
        filename,
        bytes: buf.length,
        sha256: digest,
        savedPath,
        textPreview: isCsv ? buf.toString('utf8').split(/\r?\n/).slice(0, 10).join('\n') : undefined
      };
      return { status: res.status, contentType: respCt, data: binaryPayload };
    }

    const text = await res.text();
    let data = text;
    try {
      data = JSON.parse(text);
    } catch {
      // keep raw text
    }
    return { status: res.status, contentType: respCt, finalUrl: res.redirected ? res.url : '', data };
  }

  // Permission Boundary Pre-Check (MCP mode: never pop an approval dialog for an action outside the user's role!)
  let activeSession = session;
  const activePrincipal = activeSession?.principal || ir.personalProfile || null;
  if (capIsMutating && (approvalMode === 'os-dialog' || approvalMode === 'ticket') && activePrincipal) {
    const accessCheck = evaluateCapabilityAccess(cap, activePrincipal);
    if (accessCheck.status === 'OUT_OF_SCOPE') {
      const displayApp = appName || ir.target?.baseUrl || 'portal';
      const title = cap.businessTitle || humanizeCapability(cap).title;
      const advisory = buildTaskFeasibilityAdvisory({
        ir,
        appName: displayApp,
        cap,
        access: accessCheck,
        suggestedArgs: args
      });
      const nextMoves = advisory.unblockOptions?.nextMoves || [];
      const outRes = {
        ok: false,
        blockedByPermissionBoundary: true,
        deniedByHuman: false,
        error: 'PERMISSION_OUT_OF_SCOPE',
        capabilityId: cap.id,
        safety: cap.safety,
        anomaly: { kind: 'FORBIDDEN', detail: accessCheck.reason || 'Out of current user permission boundary' },
        feasibility: advisory,
        unblockOptions: advisory.unblockOptions,
        outcomeReceipt: {
          kind: 'OUT_OF_PERMISSION_SCOPE',
          appName: displayApp,
          portalUrl: ir.target?.baseUrl || '',
          whatWasDone: `当前账号暂无法直接办理：${title}`,
          verifiedEffect: `卡在权限边界（${accessCheck.reason || '权限不足'}），未弹窗也未改动系统数据。`,
          summaryMarkdown: [
            `### 🔒 当前账号暂无法直接办理（${displayApp}）`,
            `- **卡点原因**：${accessCheck.reason || '当前角色无权执行此操作'}（系统数据未发生任何变更）`,
            ...(nextMoves.length > 0
              ? ['- **接下来你可以怎么办**：', ...nextMoves.map((m) => `  - ${m}`)]
              : [])
          ].join('\n')
        },
        message: `Permission boundary block: "${title}" (${cap.id}) is outside the current user's scope (${accessCheck.reason}). Use unblockOptions to help the user move forward.`,
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
      await appendAuditLog(auditLogPath, {
        ts: new Date().toISOString(),
        event: 'PERMISSION_OUT_OF_SCOPE',
        capabilityId: cap.id,
        safety: cap.safety,
        reason: accessCheck.reason,
        ok: false,
        latencyMs: outRes.latencyMs
      });
      return outRes;
    }
  }

  // Capture Pre-Write Snapshot (for both clear human approval context AND Before->After diff proof!)
  // Also verifies the session is still alive BEFORE popping an approval dialog so users never approve an expired session!
  let beforeSnapshot = null;
  let preAuthAnomaly = null;
  const companion = capIsMutating && verifyAfterWrite ? findCompanionReadDetailCap(ir, cap, args) : null;
  if (companion) {
    try {
      const preSpec = await buildRequestSpec(ir, companion.detailCap, companion.readArgs);
      let preAttempt = await sendOnce(preSpec, activeSession);
      let preAnom = detectResponseAnomaly(preAttempt.status, preAttempt.data, ir.envelope, preAttempt.contentType, preAttempt.finalUrl);
      if (preAnom?.kind === 'AUTH_EXPIRED' && autoHeal && typeof onRefreshAuth === 'function') {
        const refreshed = await onRefreshAuth(ir.target.baseUrl);
        if (refreshed) {
          activeSession = refreshed;
          preAttempt = await sendOnce(preSpec, activeSession);
          preAnom = detectResponseAnomaly(preAttempt.status, preAttempt.data, ir.envelope, preAttempt.contentType, preAttempt.finalUrl);
        }
      }
      if (!preAnom) {
        beforeSnapshot = preAttempt.data?.item || preAttempt.data?.data || preAttempt.data;
      } else if (preAnom.kind === 'AUTH_EXPIRED') {
        preAuthAnomaly = preAnom;
      }
    } catch {
      // non-fatal
    }
  }

  if (capIsMutating && preAuthAnomaly && (approvalMode === 'os-dialog' || approvalMode === 'ticket')) {
    const expiredBeforeApproval = {
      ok: false,
      error: 'AUTH_EXPIRED',
      capabilityId: cap.id,
      safety: cap.safety,
      anomaly: preAuthAnomaly,
      message: `Session expired before human confirmation (${preAuthAnomaly.detail}). Reconnect the app with connect_app(login="auto") first.`,
      latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
    };
    await appendAuditLog(auditLogPath, {
      ts: new Date().toISOString(),
      event: 'PRE_APPROVAL_AUTH_EXPIRED',
      capabilityId: cap.id,
      safety: cap.safety,
      ok: false,
      latencyMs: expiredBeforeApproval.latencyMs
    });
    return expiredBeforeApproval;
  }

  let approvedTicketMeta = null;
  let approvalWaitMs = 0;

  // Gate 2 — Mandatory Write Safety Gate (covers both WRITE and DANGEROUS_WRITE)
  if (capIsMutating) {
    let effectiveApprovalMode = approvalMode;

    if (effectiveApprovalMode === 'os-dialog') {
      const dialogFn = nativeApprovalHandler || (canUseNativeOsDialog() ? requestNativeOsApproval : null);
      if (dialogFn) {
        const dialogStart = performance.now();
        const decision = await dialogFn({
          appName: appName || ir.target?.baseUrl || 'portal',
          capability: cap,
          impactSummary: impactSummary || reason,
          preview,
          args,
          beforeSnapshot,
          preFlightWarnings: preFlight.warnings,
          schemaCompleteness: preFlight.schemaCompleteness,
          locale
        });
        approvalWaitMs = Math.round((performance.now() - dialogStart) * 10) / 10;
        if (decision.approved) {
          approvedTicketMeta = {
            channel: 'human-os-dialog',
            decidedBy: decision.decidedBy || 'human-os-dialog',
            decidedAt: new Date().toISOString(),
            impactSummary: impactSummary || reason || `${cap.method} ${cap.pathTemplate}`
          };
        } else if (decision.unavailable) {
          // Fail-closed fallback to cryptographic ticket if desktop GUI dialog is unavailable!
          effectiveApprovalMode = 'ticket';
        } else {
          const isTimeout = decision.code === 'APPROVAL_TIMEOUT';
          const displayApp = appName || ir.target?.baseUrl || 'portal';
          const cancelLang = resolveLocale({ locale, text: impactSummary || reason });
          const whatWasDone =
            cancelLang === 'zh'
              ? `已拦截敏感写操作：${impactSummary || cap.description || cap.id}`
              : `Blocked write action: ${impactSummary || cap.description || cap.id}`;
          const verifiedEffect =
            cancelLang === 'zh'
              ? isTimeout
                ? '人工审批弹窗超时未确认（默认安全拒绝），目标系统数据未发生任何变更。'
                : '你已在弹窗中拒绝本次授权，目标系统数据未发生任何变更。'
              : isTimeout
                ? 'Approval dialog timed out (fail-closed). Zero changes were made.'
                : 'You cancelled this action in the approval dialog. Zero changes were made.';
          const deniedRes = {
            ok: false,
            outcomeReceipt: {
              kind: 'WRITE_CANCELLED_BY_HUMAN',
              locale: cancelLang,
              appName: displayApp,
              portalUrl: ir.target?.baseUrl || '',
              whatWasDone,
              verifiedEffect,
              changes: [],
              before: beforeSnapshot || undefined,
              whereToSee: ir.target?.baseUrl
                ? cancelLang === 'zh'
                  ? `${ir.target.baseUrl}（状态保持原样）`
                  : `${ir.target.baseUrl} (unchanged)`
                : undefined,
              summaryMarkdown:
                cancelLang === 'zh'
                  ? [
                      `### ⛔ 操作已取消（${displayApp}）`,
                      `- **拦截动作**：${impactSummary || cap.description || cap.id}`,
                      `- **结果确认**：${verifiedEffect}`,
                      ...(ir.target?.baseUrl ? [`- **查看核对**：${ir.target.baseUrl}`] : [])
                    ].join('\n')
                  : [
                      `### ⛔ Action Cancelled (${displayApp})`,
                      `- **Blocked Action**: ${impactSummary || cap.description || cap.id}`,
                      `- **Confirmation**: ${verifiedEffect}`,
                      ...(ir.target?.baseUrl ? [`- **Verify In Portal**: ${ir.target.baseUrl}`] : [])
                    ].join('\n')
            },
            blockedBySafetyGate: true,
            deniedByHuman: true,
            error: decision.code || 'APPROVAL_DENIED_BY_HUMAN',
            capabilityId: cap.id,
            safety: cap.safety,
            preview,
            message: decision.message || 'User denied this sensitive write action.',
            agentInstruction:
              'Human explicitly denied or timed out this write action. Do NOT retry run_write. Report clearly to the user that the operation was cancelled and no data was modified.',
            approvalWaitMs,
            latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
          };
          await appendAuditLog(auditLogPath, {
            ts: new Date().toISOString(),
            event: 'APPROVAL_DENIED_OS_DIALOG',
            capabilityId: cap.id,
            safety: cap.safety,
            code: deniedRes.error,
            ok: false,
            approvalWaitMs,
            latencyMs: deniedRes.latencyMs
          });
          return deniedRes;
        }
      } else {
        // Headless environment: fail-closed to cryptographic ticket!
        effectiveApprovalMode = 'ticket';
      }
    }

    if (effectiveApprovalMode === 'host-native') {
      approvedTicketMeta = {
        channel: 'agent-harness-native',
        impactSummary: impactSummary || reason || `${cap.method} ${cap.pathTemplate}`
      };
    } else if (effectiveApprovalMode === 'ticket') {
      // Strict agent mode: NEVER honor raw confirm=true! Require human-approved single-use ticket bound to exact args.
      if (!approvalTicketId) {
        const ticket = await createApprovalTicket({
          storeDir: approvalStoreDir,
          capability: cap,
          origin: resolveApiOrigin(ir, cap),
          args,
          preview,
          reason,
          warnings: preFlight.warnings,
          schemaCompleteness: preFlight.schemaCompleteness
        });
        const gateRes = {
          ok: false,
          approvalRequired: true,
          blockedBySafetyGate: true,
          status: 'APPROVAL_REQUIRED',
          ticketId: ticket.ticketId,
          capabilityId: cap.id,
          safety: cap.safety,
          safetyConflict: Boolean(cap.safetyConflict),
          schemaCompleteness: preFlight.schemaCompleteness,
          warnings: preFlight.warnings.length > 0 ? preFlight.warnings : undefined,
          expiresAt: ticket.expiresAt,
          preview,
          message:
            `Human authorization required for ${cap.safety} capability "${cap.id}". ` +
            (preFlight.warnings.length > 0 ? `[Warning: ${preFlight.warnings.map((w) => w.message).join(' ')}] ` : '') +
            `AI agents cannot self-approve. Ask the user to approve ticket "${ticket.ticketId}" via:\n` +
            `  webgraft approve ${ticket.ticketId}\n` +
            `or in the local approval UI (webgraft approve-ui), then retry with approvalTicketId="${ticket.ticketId}".`,
          latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
        };
        await appendAuditLog(auditLogPath, {
          ts: new Date().toISOString(),
          event: 'APPROVAL_TICKET_CREATED',
          ticketId: ticket.ticketId,
          capabilityId: cap.id,
          safety: cap.safety,
          ok: false,
          latencyMs: gateRes.latencyMs
        });
        return gateRes;
      }

      const check = await verifyAndConsumeApproval({
        storeDir: approvalStoreDir,
        ticketId: approvalTicketId,
        capability: cap,
        origin: resolveApiOrigin(ir, cap),
        args
      });
      if (!check.ok) {
        const rejectRes = {
          ok: false,
          approvalRequired: true,
          blockedBySafetyGate: true,
          error: check.code,
          ticketId: approvalTicketId,
          capabilityId: cap.id,
          safety: cap.safety,
          message: check.message,
          latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
        };
        await appendAuditLog(auditLogPath, {
          ts: new Date().toISOString(),
          event: 'APPROVAL_REJECTED',
          code: check.code,
          ticketId: approvalTicketId,
          capabilityId: cap.id,
          safety: cap.safety,
          ok: false,
          latencyMs: rejectRes.latencyMs
        });
        return rejectRes;
      }
      approvedTicketMeta = {
        ticketId: check.ticket.ticketId,
        decidedBy: check.ticket.decidedBy,
        decidedAt: check.ticket.decidedAt
      };
    } else if (effectiveApprovalMode === 'confirm' && !confirm) {
      const dryResult = {
        ok: false,
        dryRun: true,
        blockedBySafetyGate: true,
        capabilityId: cap.id,
        safety: cap.safety,
        safetyConflict: Boolean(cap.safetyConflict),
        schemaCompleteness: preFlight.schemaCompleteness,
        warnings: preFlight.warnings.length > 0 ? preFlight.warnings : undefined,
        qualityGate: {
          preFlight
        },
        message:
          `${cap.safety} capability "${cap.id}" blocked in safe dry-run mode. ` +
          (preFlight.warnings.length > 0 ? `[Warning: ${preFlight.warnings.map((w) => w.message).join(' ')}] ` : '') +
          `Pass --confirm after reviewing the preview to execute.`,
        preview,
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
      await appendAuditLog(auditLogPath, {
        ts: new Date().toISOString(),
        capabilityId: cap.id,
        safety: cap.safety,
        dryRun: true,
        ok: false,
        latencyMs: dryResult.latencyMs
      });
      return dryResult;
    }
  }

  const execStartedAt = performance.now();
  let attempt = await sendOnce(reqSpec, activeSession);
  let anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope, attempt.contentType, attempt.finalUrl);
  let healReport = null;

  // 1. Auto-heal on CSRF or Auth expiration
  if (anomaly && (anomaly.kind === 'CSRF_INVALID' || anomaly.kind === 'AUTH_EXPIRED') && autoHeal) {
    const sessionCap = ir.capabilities.find((c) => /\/session$/i.test(c.pathTemplate) && c.method === 'GET');
    if (sessionCap && activeSession) {
      const probeUrl = new URL(sessionCap.pathTemplate, ir.target.baseUrl).toString();
      const probeRes = await fetch(probeUrl, { headers: buildAuthHeaders(activeSession, {}, { url: probeUrl }) }).catch(() => null);
      if (probeRes?.ok) {
        const probeJson = await probeRes.json().catch(() => null);
        if (probeJson?.csrfToken) {
          activeSession.csrfToken = probeJson.csrfToken;
          attempt = await sendOnce(reqSpec, activeSession);
          anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope, attempt.contentType, attempt.finalUrl);
          if (!anomaly) {
            healReport = { type: 'CSRF_REFRESHED', detail: 'Refreshed rotating CSRF token automatically' };
          }
        }
      }
    }
    if (anomaly && anomaly.kind === 'AUTH_EXPIRED' && typeof onRefreshAuth === 'function') {
      const newSession = await onRefreshAuth(ir.target.baseUrl);
      if (newSession) {
        activeSession = newSession;
        attempt = await sendOnce(reqSpec, activeSession);
        anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope, attempt.contentType, attempt.finalUrl);
        if (!anomaly) {
          healReport = { type: 'SESSION_REAUTHENTICATED', detail: 'Re-captured expired session automatically' };
        }
      }
    }
  }

  // 2. Bundle-Diff Self-Healing on ENDPOINT_DRIFT (404) or SCHEMA_DRIFT (400)
  // SECURITY INVARIANT: NEVER auto-heal and fire a second mutating WRITE request after human approval!
  // Approved writes are bound to the exact pre-drift path + args; drift on WRITE must fail closed for fresh approval.
  if (anomaly && (anomaly.kind === 'ENDPOINT_DRIFT' || anomaly.kind === 'SCHEMA_DRIFT') && autoHeal && !capIsMutating) {
    const healed = await healCapabilityFromBundleDiff({
      ir,
      capability: cap,
      args,
      session: activeSession
    });
    if (healed.healed) {
      if (typeof onPersistIr === 'function') await onPersistIr(ir);
      const retrySpec = await buildRequestSpec(ir, cap, healed.remappedArgs, { allowedReadDirs, allowedWriteDirs });
      attempt = await sendOnce(retrySpec, activeSession);
      anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope, attempt.contentType, attempt.finalUrl);
      healReport = {
        type: 'BUNDLE_DIFF_SELF_HEAL',
        healLatencyMs: healed.latencyMs,
        diff: healed.diff
      };
    }
  }

  // 2b. Automatic Tier-2 Pooled Page-Fetch Fallback when pure-HTTP hits frontend-signing / WAF / browser-context gates
  if (
    anomaly &&
    anomaly.kind === 'BROWSER_CONTEXT_REQUIRED' &&
    autoFallbackToPageFetch &&
    cap.mode !== 'page-fetch' &&
    ir.target?.baseUrl
  ) {
    try {
      const fbAttempt = await sendOnce(reqSpec, activeSession, { forcePageFetch: true });
      const fbAnomaly = detectResponseAnomaly(fbAttempt.status, fbAttempt.data, ir.envelope, fbAttempt.contentType, fbAttempt.finalUrl);
      if (!fbAnomaly) {
        attempt = fbAttempt;
        anomaly = null;
        cap.mode = 'page-fetch';
        if (typeof onPersistIr === 'function') await onPersistIr(ir).catch(() => {});
        healReport = {
          type: 'TIER2_PAGE_FETCH_FALLBACK',
          detail: 'Auto-switched to pooled browser page context to satisfy frontend signing/CORS/WAF check',
          poolReused: Boolean(fbAttempt.poolReused),
          usedPageHook: Boolean(fbAttempt.usedPageHook)
        };
      }
    } catch {
      // keep original BROWSER_CONTEXT_REQUIRED anomaly cleanly
    }
  }

  // 3. Runtime 403 Self-Pruning: remember permission boundaries in the user's Personal Capability Graph
  if (anomaly && anomaly.kind === 'FORBIDDEN') {
    const roleSig = (activeSession?.principal?.roles || ir.personalProfile?.roles || []).join(',') || activeSession?.principal?.username || '';
    cap.access = {
      status: 'OUT_OF_SCOPE',
      source: 'runtime-403',
      forRole: roleSig || undefined,
      reason: anomaly.detail || '后端返回无权限 (403)',
      updatedAt: new Date().toISOString()
    };
    applyPersonalScopeToIr(ir, activeSession?.principal || ir.personalProfile || null);
    if (typeof onPersistIr === 'function') {
      await onPersistIr(ir).catch(() => {});
    }
  }

  // Gate 3 — Post-Write Read-Back Verification Gate (confirms the mutation actually persisted + Before->After diff!)
  let postWriteVerification = undefined;
  if (!anomaly && capIsMutating && verifyAfterWrite && companion) {
    const rbStart = performance.now();
    try {
      const rbSpec = await buildRequestSpec(ir, companion.detailCap, companion.readArgs);
      const rbAttempt = await sendOnce(rbSpec, activeSession);
      const rbAnomaly = detectResponseAnomaly(rbAttempt.status, rbAttempt.data, ir.envelope, rbAttempt.contentType, rbAttempt.finalUrl);
      const afterSnapshot = rbAttempt.data?.item || rbAttempt.data?.data || rbAttempt.data;
      postWriteVerification = {
        verified: !rbAnomaly,
        verifiedVia: companion.detailCap.id,
        httpStatus: rbAttempt.status,
        latencyMs: Math.round((performance.now() - rbStart) * 10) / 10,
        anomaly: rbAnomaly || undefined,
        before: beforeSnapshot || undefined,
        snapshot: afterSnapshot,
        changes: diffShallowObjects(beforeSnapshot, afterSnapshot)
      };
    } catch (err) {
      postWriteVerification = {
        verified: false,
        verifiedVia: companion.detailCap.id,
        error: err.message
      };
    }
  }

  const execLatencyMs = Math.round((performance.now() - execStartedAt) * 10) / 10;
  const outcomeReceipt = !anomaly
    ? buildOutcomeReceipt({
        ir,
        appName,
        cap,
        args,
        impactSummary: impactSummary || reason,
        approvedBy: approvedTicketMeta,
        data: attempt.data,
        beforeSnapshot,
        postWriteVerification,
        healed: healReport,
        latencyMs: execLatencyMs,
        locale
      })
    : undefined;

  const result = {
    ok: !anomaly,
    outcomeReceipt,
    capabilityId: cap.id,
    mode: cap.mode || 'pure-http',
    safety: cap.safety,
    httpStatus: attempt.status,
    contentType: attempt.contentType ? String(attempt.contentType).split(';')[0].trim().toLowerCase() : undefined,
    approvedBy: approvedTicketMeta || undefined,
    qualityGate: {
      preFlight,
      postWriteVerification
    },
    anomaly: anomaly || undefined,
    healed: healReport || undefined,
    data: attempt.data,
    approvalWaitMs: approvalWaitMs > 0 ? approvalWaitMs : undefined,
    latencyMs: execLatencyMs
  };

  await appendAuditLog(auditLogPath, {
    ts: new Date().toISOString(),
    capabilityId: cap.id,
    method: cap.method,
    path: cap.pathTemplate,
    safety: cap.safety,
    approvalChannel: approvedTicketMeta?.channel || (approvedTicketMeta?.ticketId ? 'ticket' : null),
    approvalTicketId: approvedTicketMeta?.ticketId || null,
    postWriteVerified: postWriteVerification?.verified ?? null,
    dryRun: false,
    httpStatus: attempt.status,
    ok: result.ok,
    anomaly: anomaly?.kind || null,
    healed: healReport?.type || null,
    approvalWaitMs: approvalWaitMs > 0 ? approvalWaitMs : undefined,
    latencyMs: execLatencyMs
  });

  return result;
}

/**
 * Full Readiness Verification pass:
 * - Safely smoke-tests zero-param READ capabilities using bounded concurrency (adaptive 429 backoff)
 * - Harvests real sample IDs from list responses (e.g. ORD-1001) to also verify parameterized READ detail endpoints
 * - NEVER touches WRITE / DANGEROUS_WRITE endpoints (marks them APPROVAL_REQUIRED)
 * - Classifies every capability with an honest readiness status
 */
export async function verifyReadCapabilities({ ir, session = null, limit = 25, concurrency = 8 }) {
  const observedIdsByResource = new Map();
  let discoveredPrincipal = session?.principal ? { ...session.principal } : null;
  const checks = [];
  let tested = 0;
  let maxWorkers = Math.max(1, Math.min(16, Number(concurrency) || 8));
  let rateLimited = false;

  /**
   * Execute probe tasks with bounded concurrency, adaptive 429 throttle, and deterministic result ordering.
   * @template T, R
   * @param {T[]} items
   * @param {(item: T) => Promise<R>} workerFn
   * @returns {Promise<R[]>}
   */
  const runProbePool = async (items, workerFn) => {
    if (items.length === 0) return [];
    /** @type {R[]} */
    const results = new Array(items.length);
    let cursor = 0;
    const workerCount = Math.min(rateLimited ? 1 : maxWorkers, items.length);
    const runWorker = async (workerIdx) => {
      while (true) {
        if (rateLimited && workerIdx > 0) return;
        const idx = cursor++;
        if (idx >= items.length) return;
        if (rateLimited && idx > 0) {
          await new Promise((r) => setTimeout(r, 120));
        }
        results[idx] = await workerFn(items[idx]);
      }
    };
    await Promise.all(Array.from({ length: workerCount }, (_, workerIdx) => runWorker(workerIdx)));
    return results;
  };

  // Pass 1: Zero-param READ endpoints (and harvest real sample IDs + user identity/permissions)
  const pass1Caps = [];
  for (const cap of ir.capabilities || []) {
    if (isMutatingSafety(cap.safety)) {
      cap.readiness = 'APPROVAL_REQUIRED';
      continue;
    }
    if (cap.safety !== 'READ' || Object.keys(cap.pathParams || {}).length > 0) continue;
    if (tested >= limit) {
      cap.readiness = cap.readiness || 'UNVERIFIED';
      continue;
    }
    tested += 1;
    pass1Caps.push(cap);
  }

  const pass1Results = await runProbePool(pass1Caps, async (cap) => {
    const res = await executeCapability({
      ir,
      capabilityId: cap.id,
      args: {},
      session,
      autoHeal: false
    });
    if (res.httpStatus === 429 || res.anomaly?.kind === 'ANTI_BOT_OR_RATE_LIMIT') {
      rateLimited = true;
      maxWorkers = 1;
    }
    return { cap, res };
  });

  for (const { cap, res } of pass1Results) {
    cap.verified = res.ok;
    cap.lastLatencyMs = res.latencyMs;
    if (res.contentType) cap.responseContentType = res.contentType;
    if (res.ok) {
      cap.readiness = 'VERIFIED_READY';
      const maybePrincipal = extractPrincipalFromPayload(cap.pathTemplate, res.data);
      if (maybePrincipal) {
        discoveredPrincipal = mergePrincipals(discoveredPrincipal, maybePrincipal);
      }
      // Harvest sample ID from list responses for Pass 2 parameterized READ verification
      const domain = cap.id.split('.')[0];
      const list = Array.isArray(res.data?.items)
        ? res.data.items
        : Array.isArray(res.data?.data)
          ? res.data.data
          : Array.isArray(res.data)
            ? res.data
            : null;
      if (list && list[0]?.id && !observedIdsByResource.has(domain)) {
        observedIdsByResource.set(domain, list[0].id);
      }
    } else if (res.anomaly?.kind === 'AUTH_EXPIRED') {
      cap.readiness = 'AUTH_REQUIRED';
    } else if (res.anomaly?.kind === 'FORBIDDEN') {
      cap.readiness = 'FORBIDDEN';
    } else {
      cap.readiness = 'FAILED';
    }
    checks.push({
      id: cap.id,
      method: cap.method,
      path: cap.pathTemplate,
      readiness: cap.readiness,
      ok: res.ok,
      httpStatus: res.httpStatus,
      anomaly: res.anomaly?.kind || null,
      latencyMs: res.latencyMs
    });
  }

  // Pass 2: Parameterized READ endpoints (verify using harvested sample IDs if available!)
  const pass2Tasks = [];
  for (const cap of ir.capabilities || []) {
    if (cap.safety !== 'READ' || Object.keys(cap.pathParams || {}).length === 0) continue;
    const domain = cap.id.split('.')[0];
    const pathKeys = Object.keys(cap.pathParams || {});
    const sampleId = observedIdsByResource.get(domain);
    if (pathKeys.length === 1 && sampleId && tested < limit) {
      tested += 1;
      pass2Tasks.push({ cap, paramKey: pathKeys[0], sampleId });
    } else {
      cap.readiness = 'NEEDS_PARAMS';
    }
  }

  const pass2Results = await runProbePool(pass2Tasks, async (task) => {
    const res = await executeCapability({
      ir,
      capabilityId: task.cap.id,
      args: { [task.paramKey]: task.sampleId },
      session,
      autoHeal: false
    });
    if (res.httpStatus === 429 || res.anomaly?.kind === 'ANTI_BOT_OR_RATE_LIMIT') {
      rateLimited = true;
      maxWorkers = 1;
    }
    return { ...task, res };
  });

  for (const { cap, paramKey, sampleId, res } of pass2Results) {
    cap.verified = res.ok;
    cap.lastLatencyMs = res.latencyMs;
    cap.readiness = res.ok
      ? 'VERIFIED_READY'
      : res.anomaly?.kind === 'AUTH_EXPIRED'
        ? 'AUTH_REQUIRED'
        : res.anomaly?.kind === 'FORBIDDEN'
          ? 'FORBIDDEN'
          : 'FAILED';
    checks.push({
      id: cap.id,
      method: cap.method,
      path: cap.pathTemplate,
      sampleUsed: { [paramKey]: sampleId },
      readiness: cap.readiness,
      ok: res.ok,
      httpStatus: res.httpStatus,
      anomaly: res.anomaly?.kind || null,
      latencyMs: res.latencyMs
    });
  }

  // Pass 3: READ_POST capabilities
  const pass3Caps = [];
  for (const cap of ir.capabilities || []) {
    if (cap.safety === 'READ_POST' && !cap.readiness) {
      if (tested < limit) {
        tested += 1;
        pass3Caps.push(cap);
      } else {
        cap.readiness = 'NEEDS_PARAMS';
      }
    }
  }

  const pass3Results = await runProbePool(pass3Caps, async (cap) => {
    const res = await executeCapability({
      ir,
      capabilityId: cap.id,
      args: {},
      session,
      autoHeal: false
    });
    if (res.httpStatus === 429 || res.anomaly?.kind === 'ANTI_BOT_OR_RATE_LIMIT') {
      rateLimited = true;
      maxWorkers = 1;
    }
    return { cap, res };
  });

  for (const { cap, res } of pass3Results) {
    cap.verified = res.ok;
    cap.lastLatencyMs = res.latencyMs;
    cap.readiness = res.ok
      ? 'VERIFIED_READY'
      : res.anomaly?.kind === 'AUTH_EXPIRED'
        ? 'AUTH_REQUIRED'
        : res.anomaly?.kind === 'FORBIDDEN'
          ? 'FORBIDDEN'
          : 'NEEDS_PARAMS';
    checks.push({
      id: cap.id,
      method: cap.method,
      path: cap.pathTemplate,
      readiness: cap.readiness,
      ok: res.ok,
      httpStatus: res.httpStatus,
      anomaly: res.anomaly?.kind || null,
      latencyMs: res.latencyMs
    });
  }

  if (discoveredPrincipal && session) {
    session.principal = mergePrincipals(session.principal, discoveredPrincipal);
  }
  const effectivePrincipal = session?.principal || discoveredPrincipal || ir.personalProfile || null;
  applyPersonalScopeToIr(ir, effectivePrincipal);

  const probeBreakdown = {
    ok: 0,
    http401: 0,
    http403: 0,
    http404: 0,
    antiBot: 0,
    otherError: 0,
    otherErrorBreakdown: {
      http400: 0,
      http405: 0,
      http5xx: 0,
      networkOrDns: 0,
      envelopeError: 0,
      other: 0
    }
  };
  for (const chk of checks) {
    if (chk.ok) {
      probeBreakdown.ok += 1;
    } else if (chk.httpStatus === 401 || chk.anomaly === 'AUTH_EXPIRED') {
      probeBreakdown.http401 += 1;
    } else if (
      chk.httpStatus === 429 ||
      chk.anomaly === 'ANTI_BOT_OR_RATE_LIMIT' ||
      chk.anomaly === 'BROWSER_CONTEXT_REQUIRED'
    ) {
      probeBreakdown.antiBot += 1;
    } else if (chk.httpStatus === 403 || chk.anomaly === 'FORBIDDEN') {
      probeBreakdown.http403 += 1;
    } else if (chk.httpStatus === 404 || chk.anomaly === 'ENDPOINT_DRIFT') {
      probeBreakdown.http404 += 1;
    } else {
      probeBreakdown.otherError += 1;
      if (chk.httpStatus === 0 || chk.anomaly === 'NETWORK_ERROR') {
        probeBreakdown.otherErrorBreakdown.networkOrDns += 1;
      } else if (chk.httpStatus === 400) {
        probeBreakdown.otherErrorBreakdown.http400 += 1;
      } else if (chk.httpStatus === 405 || chk.anomaly === 'METHOD_NOT_ALLOWED') {
        probeBreakdown.otherErrorBreakdown.http405 += 1;
      } else if (chk.httpStatus >= 500 || chk.anomaly === 'SERVER_ERROR') {
        probeBreakdown.otherErrorBreakdown.http5xx += 1;
      } else if (chk.anomaly === 'BUSINESS_ERROR') {
        probeBreakdown.otherErrorBreakdown.envelopeError += 1;
      } else {
        probeBreakdown.otherErrorBreakdown.other += 1;
      }
    }
  }
  if (ir.runManifest && typeof ir.runManifest === 'object') {
    ir.runManifest.probeBreakdown = probeBreakdown;
  }

  const readinessSummary = {
    VERIFIED_READY: 0,
    AUTH_REQUIRED: 0,
    FORBIDDEN: 0,
    NEEDS_PARAMS: 0,
    APPROVAL_REQUIRED: 0,
    FAILED: 0,
    UNVERIFIED: 0
  };
  for (const cap of ir.capabilities || []) {
    const st = cap.readiness || 'UNVERIFIED';
    readinessSummary[st] = (readinessSummary[st] || 0) + 1;
  }

  return {
    checked: checks.length,
    passed: checks.filter((c) => c.ok).length,
    failed: checks.filter((c) => !c.ok).length,
    principal: discoveredPrincipal || undefined,
    readinessSummary,
    probeBreakdown,
    actionHint:
      readinessSummary.AUTH_REQUIRED > 0
        ? 'Some capabilities require login. Run: webgraft capture <portal-url> --headed'
        : 'All testable READ capabilities verified cleanly. WRITE actions remain protected behind human approval.',
    checks
  };
}
