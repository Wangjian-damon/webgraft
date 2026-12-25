/**
 * Deep Secret Leak Scanner & Reverse Credential Tainting for WebGraft IR, Playbooks, and Runtime Paths.
 *
 * Detects:
 *  - Raw JWTs, Bearer / Basic auth headers, PEM private keys
 *  - High-confidence cloud/provider keys (AWS, GitHub, Slack, Google, OpenAI/Anthropic)
 *  - Known anti-bot & session cookie literals (`cf_clearance`, `datadome`, `JSESSIONID`, `PHPSESSID`, etc.)
 *  - Reverse credential tainting: any real secret observed in `session.json` appearing anywhere
 *    inside a compiled IR, Playbook, URL path segment, or object key.
 *
 * All regexes use bounded quantifiers for guaranteed linear-time scanning (ReDoS-safe).
 * Findings mask secret previews so audit reports themselves never echo raw credentials.
 */

import { isSafeTemplatePlaceholder, isSensitiveParamKey } from '../cdp/lowcode.mjs';

const MAX_SCAN_STRING_LEN = 256 * 1024;
const MIN_TAINT_SECRET_LEN = 8;

const PLACEHOLDER_VALUE_RE =
  /^(?:<[^<>]{1,128}>|\$\{[^{}]{1,128}\}|[xX]{4,}|\*{3,}|(?:\.{3}|\u2026))$/;
const PLACEHOLDER_WORD_RE =
  /(?:^|[^A-Za-z0-9])(your|placeholder|changeme|replaceme|redacted|dummy|fake|sample|example)(?:$|[^A-Za-z0-9])/i;
// Pure uppercase alphabetic env-var identifier (no digits), e.g. ACME_SESSION_COOKIE, AUTH_TOKEN
const ENV_VAR_NAME_RE = /^[A-Z]{2,24}(?:_[A-Z]{2,24}){1,8}$/;
const TRIVIAL_VALUES = new Set(['true', 'false', 'null', 'none', 'undefined', 'anonymous', 'guest']);

const SCAN_JWT_RE =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{4,4096}(?![A-Za-z0-9_-])/;
const SCAN_BEARER_RE = /\bBearer\s{1,8}([A-Za-z0-9._~+/=%-]{16,4096})/gi;
const SCAN_BASIC_RE = /\bBasic\s{1,8}([A-Za-z0-9+/]{16,4096}={0,2})/g;
const SCAN_PEM_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/;

/** @type {Array<{ rule: string, re: RegExp }>} */
const PROVIDER_KEY_PATTERNS = [
  { rule: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { rule: 'github_token', re: /\bgh[pousr]_[A-Za-z0-9]{20,256}\b/g },
  { rule: 'github_pat', re: /\bgithub_pat_[A-Za-z0-9_]{22,256}\b/g },
  { rule: 'slack_token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,256}\b/g },
  { rule: 'google_api_key', re: /\bAIza[0-9A-Za-z_-]{30,256}\b/g },
  { rule: 'api_secret_key', re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,256}\b/g }
];

const SESSION_COOKIE_LITERAL_RE =
  /\b(cf_clearance|__cf_bm|datadome|_abck|bm_sz|ak_bmsc|JSESSIONID|PHPSESSID|ASP\.NET_SessionId|connect\.sid|satoken|XSRF-TOKEN)=([A-Za-z0-9._~+/=%:-]{8,2048})/gi;

/**
 * Determine whether a string value is a safe placeholder rather than a live credential.
 * @param {string} raw
 * @returns {boolean}
 */
export function isPlaceholderSecretValue(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return true;
  if (s === '<redacted>' || s === '<redacted-jwt>') return true;
  if (isSafeTemplatePlaceholder(s)) return true;
  if (TRIVIAL_VALUES.has(s.toLowerCase())) return true;
  if (PLACEHOLDER_VALUE_RE.test(s)) return true;
  if (ENV_VAR_NAME_RE.test(s)) return true;
  if (PLACEHOLDER_WORD_RE.test(s)) return true;
  return false;
}

/**
 * Mask a sensitive string for safe diagnostic logging (never prints full secret).
 * @param {string} secret
 * @returns {string}
 */
export function maskSecretPreview(secret) {
  const s = String(secret || '');
  if (s.length <= 12) return `*** (len=${s.length})`;
  return `${s.slice(0, 3)}...${s.slice(-2)} (len=${s.length})`;
}

/**
 * Extract all concrete credential values (length >= 8, non-placeholder) from a WebGraft session
 * so callers can run reverse-taint checks or scrub URL paths.
 * @param {any} session
 * @returns {string[]}
 */
export function extractSessionSecretValues(session) {
  if (!session || typeof session !== 'object') return [];
  const out = new Set();
  const add = (val) => {
    const s = String(val ?? '').trim();
    if (s.length < MIN_TAINT_SECRET_LEN) return;
    if (
      s === '<redacted>' ||
      s === '<redacted-jwt>' ||
      isSafeTemplatePlaceholder(s) ||
      PLACEHOLDER_VALUE_RE.test(s) ||
      TRIVIAL_VALUES.has(s.toLowerCase())
    ) {
      return;
    }
    // Skip obvious plain English words / URLs / origin strings / ISO dates
    if (/^https?:\/\//i.test(s)) return;
    if (/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2})/.test(s)) return;
    if (/^[a-z]{3,16}$/.test(s)) return;
    out.add(s);
  };

  if (session.bearerToken) add(session.bearerToken);
  if (session.csrfToken) add(session.csrfToken);
  if (Array.isArray(session.cookies)) {
    for (const c of session.cookies) {
      if (c && typeof c.value === 'string') add(c.value);
    }
  }
  if (session.extraHeaders && typeof session.extraHeaders === 'object') {
    for (const [k, v] of Object.entries(session.extraHeaders)) {
      if (typeof v !== 'string') continue;
      const trimmed = v.replace(/^Bearer\s+/i, '').replace(/^Basic\s+/i, '').trim();
      if (isSensitiveParamKey(k) || trimmed.length >= 12) {
        add(trimmed);
      }
    }
  }
  if (session.queryTokens && typeof session.queryTokens === 'object') {
    for (const v of Object.values(session.queryTokens)) {
      if (typeof v === 'string') add(v);
    }
  }

  return [...out];
}

/**
 * Scrub any URL path segment that holds a raw JWT or equals a known captured session credential.
 * Preserves path structure by substituting `:jwtToken` or `:secretToken`.
 * @param {string} pathname
 * @param {string[]} [knownSecrets]
 * @returns {string}
 */
export function scrubKnownSecretsFromPath(pathname, knownSecrets = []) {
  if (typeof pathname !== 'string' || !pathname) return pathname;
  const secretSet = new Set((knownSecrets || []).filter((s) => typeof s === 'string' && s.length >= MIN_TAINT_SECRET_LEN));
  const qsIdx = pathname.indexOf('?');
  const pathPart = qsIdx === -1 ? pathname : pathname.slice(0, qsIdx);
  const qsPart = qsIdx === -1 ? '' : pathname.slice(qsIdx);

  const matchesKnownSecret = (rawVal) => {
    if (!rawVal || secretSet.size === 0) return false;
    if (secretSet.has(rawVal)) return true;
    try {
      const decoded = decodeURIComponent(rawVal);
      if (decoded !== rawVal && secretSet.has(decoded)) return true;
    } catch {
      // malformed percent encoding
    }
    return false;
  };

  let changed = false;
  const scrubbed = pathPart
    .split('/')
    .map((seg) => {
      if (!seg || seg.startsWith(':')) return seg;
      // Handle Java/Tomcat matrix params such as `/oa/report.do;jsessionid=<secret>`
      if (seg.includes(';')) {
        const parts = seg.split(';');
        const nextParts = parts.map((part, idx) => {
          if (idx === 0) {
            if (SCAN_JWT_RE.test(part)) {
              changed = true;
              return ':jwtToken';
            }
            if (matchesKnownSecret(part)) {
              changed = true;
              return ':secretToken';
            }
            return part;
          }
          const eq = part.indexOf('=');
          if (eq <= 0) return part;
          const mKey = part.slice(0, eq);
          const mVal = part.slice(eq + 1);
          if (SCAN_JWT_RE.test(mVal)) {
            changed = true;
            return `${mKey}=:jwtToken`;
          }
          if (matchesKnownSecret(mVal) || isSensitiveParamKey(mKey)) {
            changed = true;
            return `${mKey}=:secretToken`;
          }
          return part;
        });
        return nextParts.join(';');
      }
      if (SCAN_JWT_RE.test(seg)) {
        changed = true;
        return ':jwtToken';
      }
      if (matchesKnownSecret(seg)) {
        changed = true;
        return ':secretToken';
      }
      return seg;
    })
    .join('/');

  return changed ? `${scrubbed}${qsPart}` : pathname;
}

/**
 * Scan a single string for hardcoded secret patterns and optional reverse-tainted session secrets.
 * Never short-circuits on prose/URL words or ellipses — placeholder filtering is applied strictly
 * to individual matched credential captures, and reverse-tainted session secrets are ALWAYS checked.
 * @param {string} text
 * @param {{ knownSecrets?: string[], pathLabel?: string }} [opts]
 * @returns {Array<{ rule: string, path: string, preview: string }>}
 */
export function scanStringForSecrets(text, { knownSecrets = [], pathLabel = 'text' } = {}) {
  if (typeof text !== 'string' || text.length < 8) return [];
  const sample = text.length > MAX_SCAN_STRING_LEN ? text.slice(0, MAX_SCAN_STRING_LEN) : text;
  const trimmed = sample.trim();

  /** @type {Array<{ rule: string, path: string, preview: string }>} */
  const findings = [];

  // Reverse-taint check ALWAYS runs first (never bypassed by any placeholder heuristic)
  if (Array.isArray(knownSecrets) && knownSecrets.length > 0) {
    for (const secret of knownSecrets) {
      if (typeof secret !== 'string' || secret.length < MIN_TAINT_SECRET_LEN) continue;
      if (sample.includes(secret)) {
        findings.push({
          rule: 'session_secret_taint',
          path: pathLabel,
          preview: maskSecretPreview(secret)
        });
        break; // One taint match per field is enough to fail closed
      }
    }
  }

  // Only skip pattern detectors when the ENTIRE string is an exact safe redaction/template sentinel
  if (trimmed === '<redacted>' || trimmed === '<redacted-jwt>' || isSafeTemplatePlaceholder(trimmed)) {
    return findings;
  }

  const jwtMatch = sample.match(SCAN_JWT_RE);
  if (jwtMatch) {
    findings.push({ rule: 'raw_jwt', path: pathLabel, preview: maskSecretPreview(jwtMatch[0]) });
  }

  for (const bearerMatch of sample.matchAll(SCAN_BEARER_RE)) {
    if (!isPlaceholderSecretValue(bearerMatch[1])) {
      findings.push({ rule: 'bearer_token', path: pathLabel, preview: maskSecretPreview(bearerMatch[1]) });
      break;
    }
  }

  for (const basicMatch of sample.matchAll(SCAN_BASIC_RE)) {
    if (!isPlaceholderSecretValue(basicMatch[1])) {
      findings.push({ rule: 'basic_auth', path: pathLabel, preview: maskSecretPreview(basicMatch[1]) });
      break;
    }
  }

  if (SCAN_PEM_RE.test(sample)) {
    findings.push({ rule: 'private_key_pem', path: pathLabel, preview: '-----BEGIN PRIVATE KEY-----' });
  }

  for (const { rule, re } of PROVIDER_KEY_PATTERNS) {
    for (const m of sample.matchAll(re)) {
      if (!isPlaceholderSecretValue(m[0])) {
        findings.push({ rule, path: pathLabel, preview: maskSecretPreview(m[0]) });
        break;
      }
    }
  }

  for (const cookieMatch of sample.matchAll(SESSION_COOKIE_LITERAL_RE)) {
    if (!isPlaceholderSecretValue(cookieMatch[2])) {
      findings.push({
        rule: `session_cookie_literal:${cookieMatch[1]}`,
        path: pathLabel,
        preview: `${cookieMatch[1]}=${maskSecretPreview(cookieMatch[2])}`
      });
      break;
    }
  }

  return findings;
}

/**
 * Recursively scan a JSON-compatible object (such as a compiled IR) for unredacted secrets
 * and reverse-tainted session credentials across all string values and keys.
 * @param {any} value
 * @param {{ knownSecrets?: string[], rootLabel?: string, maxDepth?: number, maxFindings?: number }} [opts]
 * @returns {{ ok: boolean, findings: Array<{ rule: string, path: string, preview: string }> }}
 */
export function scanObjectForSecrets(
  value,
  { knownSecrets = [], rootLabel = 'ir', maxDepth = 10, maxFindings = 50 } = {}
) {
  /** @type {Array<{ rule: string, path: string, preview: string }>} */
  const findings = [];
  const cleanKnown = (knownSecrets || []).filter(
    (s) => typeof s === 'string' && s.length >= MIN_TAINT_SECRET_LEN && !isPlaceholderSecretValue(s)
  );

  const visit = (node, label, depth) => {
    if (findings.length >= maxFindings || node === null || node === undefined || depth > maxDepth) return;
    if (typeof node === 'string') {
      const hits = scanStringForSecrets(node, { knownSecrets: cleanKnown, pathLabel: label });
      for (const h of hits) {
        if (findings.length < maxFindings) findings.push(h);
      }
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length && findings.length < maxFindings; i++) {
        visit(node[i], `${label}[${i}]`, depth + 1);
      }
      return;
    }
    if (typeof node === 'object') {
      for (const key of Object.keys(node)) {
        if (findings.length >= maxFindings) break;
        // Reverse taint check on object keys as well (prevents credential appearing as a dynamic JSON key
        // and masks the key in reported paths so audit output itself never echoes the raw secret!)
        let safeKeyLabel = `${label}.${key}`;
        if (cleanKnown.length > 0 && key.length >= MIN_TAINT_SECRET_LEN) {
          for (const secret of cleanKnown) {
            if (key.includes(secret)) {
              safeKeyLabel = `${label}.<tainted-key:${maskSecretPreview(secret)}>`;
              findings.push({
                rule: 'session_secret_taint_key',
                path: safeKeyLabel,
                preview: maskSecretPreview(secret)
              });
              break;
            }
          }
        }
        visit(node[key], safeKeyLabel, depth + 1);
      }
    }
  };

  visit(value, rootLabel, 0);
  return { ok: findings.length === 0, findings };
}
