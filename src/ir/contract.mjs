/**
 * Executable IR Contract Validator for WebGraft `schemaVersion: "0.8.1"` (accepts `0.8.x` patch line).
 * Verifies structural completeness, cold-scan honesty, stats consistency,
 * and secret-isolation invariants across CLI, MCP, tests, and release gates.
 */

import { isSafeTemplatePlaceholder, isSensitiveParamKey, RAW_JWT_RE } from '../cdp/lowcode.mjs';
import { scanObjectForSecrets } from './secret-scan.mjs';

const VALID_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const VALID_SAFETY = new Set(['READ', 'READ_POST', 'WRITE', 'DANGEROUS_WRITE']);
const VALID_HTTP_SEMANTICS = new Set([
  'read',
  'read_post',
  'write',
  'delete',
  'graphql_query',
  'graphql_mutation',
  'get_mutating_conflict'
]);
const VALID_DATA_SENSITIVITY = new Set(['none', 'token', 'identity', 'financial', 'privilege', 'credential']);
const VALID_BLAST_RADIUS = new Set(['none', 'medium', 'high']);
const VALID_EVIDENCE_TIERS = new Set(['discovered', 'authenticated_reachable', 'pruned_403', 'runtime_verified']);
const VALID_COMPLETENESS = new Set(['full', 'partial', 'none']);
const VALID_RUN_MODES = new Set(['cold-static', 'authenticated', 'har-import', 'runtime-unauthenticated']);

function findUnredactedSecretInExample(keyName, val, pathLabel, fail, depth = 0) {
  if (val === undefined || val === null || depth > 5) return;
  if (typeof val === 'string') {
    if (!val || val === '<redacted>' || val === '<redacted-jwt>' || isSafeTemplatePlaceholder(val)) return;
    if (isSensitiveParamKey(keyName) || RAW_JWT_RE.test(val)) {
      fail(`${pathLabel}: unredacted sensitive example detected`);
    }
    return;
  }
  if (typeof val === 'number' || typeof val === 'boolean') {
    if (isSensitiveParamKey(keyName)) {
      fail(`${pathLabel}: unredacted sensitive example detected`);
    }
    return;
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      findUnredactedSecretInExample('', val[i], `${pathLabel}[${i}]`, fail, depth + 1);
    }
    return;
  }
  if (typeof val === 'object') {
    for (const [k, v] of Object.entries(val)) {
      findUnredactedSecretInExample(k, v, `${pathLabel}.${k}`, fail, depth + 1);
    }
  }
}

const VALID_SCHEMA_VERSIONS = new Set(['0.8.0', '0.8.1']);

/**
 * Validate a compiled WebGraft Capability Graph IR against the v0.8.x contract.
 * @param {any} ir
 * @param {{ requireElapsedMs?: boolean, knownSecrets?: string[] }} [options]
 * @returns {{ ok: boolean, errors: string[], warnings: string[] }}
 */
export function validateIrContract(ir, options = {}) {
  const errors = [];
  const warnings = [];
  const fail = (msg) => errors.push(msg);
  const warn = (msg) => warnings.push(msg);

  if (!ir || typeof ir !== 'object') {
    return { ok: false, errors: ['IR must be a non-null object'], warnings };
  }

  // 1. Top-level schemaVersion & timestamps
  if (!VALID_SCHEMA_VERSIONS.has(ir.schemaVersion)) {
    fail(`schemaVersion must be "0.8.1" (or compatible "0.8.0"), got ${JSON.stringify(ir.schemaVersion)}`);
  }
  if (typeof ir.generatedAt !== 'string' || !ir.generatedAt) {
    fail('generatedAt must be a non-empty ISO timestamp string');
  }

  // 2. runManifest
  const rm = ir.runManifest;
  if (!rm || typeof rm !== 'object') {
    fail('runManifest is required');
  } else {
    if (!VALID_SCHEMA_VERSIONS.has(rm.schemaVersion)) {
      fail(`runManifest.schemaVersion must be "0.8.1" (or compatible "0.8.0"), got ${JSON.stringify(rm.schemaVersion)}`);
    }
    if (!VALID_RUN_MODES.has(rm.mode)) fail(`runManifest.mode invalid: ${JSON.stringify(rm.mode)}`);
    if (typeof rm.authCaptured !== 'boolean') fail('runManifest.authCaptured must be boolean');
    if (options.requireElapsedMs && (typeof rm.elapsedMs !== 'number' || !Number.isFinite(rm.elapsedMs) || rm.elapsedMs < 0)) {
      fail(`runManifest.elapsedMs must be a non-negative number, got ${JSON.stringify(rm.elapsedMs)}`);
    } else if (rm.elapsedMs !== undefined && (typeof rm.elapsedMs !== 'number' || !Number.isFinite(rm.elapsedMs) || rm.elapsedMs < 0)) {
      fail(`runManifest.elapsedMs must be a non-negative number when present, got ${JSON.stringify(rm.elapsedMs)}`);
    }
    if (!Array.isArray(rm.hosts)) {
      fail('runManifest.hosts must be an array');
    } else {
      for (let i = 0; i < rm.hosts.length; i++) {
        const h = rm.hosts[i];
        if (!h || typeof h !== 'object' || (!h.host && !h.url)) {
          fail(`runManifest.hosts[${i}] must have host or url`);
        }
        if (h?.status && h.status !== 'ok' && h.status !== 'unreachable') {
          fail(`runManifest.hosts[${i}].status invalid: ${JSON.stringify(h.status)}`);
        }
        if (h?.elapsedMs !== undefined && (typeof h.elapsedMs !== 'number' || h.elapsedMs < 0)) {
          fail(`runManifest.hosts[${i}].elapsedMs must be >= 0`);
        }
      }
    }
  }

  // 3. target & authHints secret-isolation invariant
  const authHints = ir.target?.authHints;
  if (!ir.target || typeof ir.target !== 'object') {
    fail('target is required');
  } else if (!authHints || typeof authHints !== 'object') {
    fail('target.authHints is required');
  } else {
    if (typeof authHints.authCaptured !== 'boolean') {
      fail('target.authHints.authCaptured must be boolean');
    }
    if (rm && typeof rm.authCaptured === 'boolean' && authHints.authCaptured !== rm.authCaptured) {
      fail(`authCaptured mismatch: target.authHints=${authHints.authCaptured} vs runManifest=${rm.authCaptured}`);
    }
    const serializedAuthHints = JSON.stringify(authHints);
    if (RAW_JWT_RE.test(serializedAuthHints)) {
      fail('Secret leak detected: raw JWT token found inside target.authHints');
    }
    if ('cookies' in authHints || 'bearerToken' in authHints || 'csrfToken' in authHints || 'queryTokens' in authHints) {
      fail('Secret leak detected: raw session secret fields present in target.authHints');
    }
  }

  // 4. capabilities array & per-capability invariants
  const caps = Array.isArray(ir.capabilities) ? ir.capabilities : null;
  if (!caps) {
    fail('capabilities must be an array');
  } else {
    const seenCanonical = new Set();
    const isColdUnauth = rm?.mode === 'cold-static' && authHints?.authCaptured === false;
    for (let i = 0; i < caps.length; i++) {
      const c = caps[i];
      const prefix = `capabilities[${i}] (${c?.id || c?.pathTemplate || 'unknown'})`;
      if (!c || typeof c !== 'object') {
        fail(`${prefix}: must be an object`);
        continue;
      }
      if (typeof c.id !== 'string' || !c.id) fail(`${prefix}: missing id`);
      if (typeof c.canonicalKey !== 'string' || !c.canonicalKey) {
        fail(`${prefix}: missing canonicalKey`);
      } else if (seenCanonical.has(c.canonicalKey)) {
        fail(`${prefix}: duplicate canonicalKey "${c.canonicalKey}"`);
      } else {
        seenCanonical.add(c.canonicalKey);
      }
      if (!VALID_METHODS.has(c.method)) fail(`${prefix}: invalid method ${JSON.stringify(c.method)}`);
      if (typeof c.pathTemplate !== 'string' || !c.pathTemplate.startsWith('/')) {
        fail(`${prefix}: pathTemplate must start with "/"`);
      }
      if (typeof c.resolvedPathTemplate !== 'string' || !c.resolvedPathTemplate.startsWith('/')) {
        fail(`${prefix}: missing resolvedPathTemplate`);
      }
      if (!VALID_SAFETY.has(c.safety)) fail(`${prefix}: invalid safety ${JSON.stringify(c.safety)}`);
      if (!VALID_EVIDENCE_TIERS.has(c.evidenceTier)) {
        fail(`${prefix}: invalid evidenceTier ${JSON.stringify(c.evidenceTier)}`);
      }
      if (isColdUnauth && c.evidenceTier !== 'discovered') {
        const allowProbe403 = c.evidenceTier === 'pruned_403' && c.readiness === 'FORBIDDEN' && Boolean(rm?.probeBreakdown);
        if (!allowProbe403) {
          fail(`${prefix}: cold-static unauthenticated IR must have evidenceTier="discovered", got "${c.evidenceTier}"`);
        }
      }
      if (typeof c.confidence !== 'number' || !Number.isFinite(c.confidence) || c.confidence < 0 || c.confidence > 1) {
        fail(`${prefix}: confidence must be in [0, 1], got ${JSON.stringify(c.confidence)}`);
      }
      if (!VALID_COMPLETENESS.has(c.schemaCompleteness)) {
        fail(`${prefix}: invalid schemaCompleteness ${JSON.stringify(c.schemaCompleteness)}`);
      }
      // Three-axis safetyAxes auditability
      const axes = c.safetyAxes;
      if (!axes || typeof axes !== 'object') {
        fail(`${prefix}: missing safetyAxes`);
      } else {
        if (!VALID_HTTP_SEMANTICS.has(axes.httpSemantics)) fail(`${prefix}: invalid safetyAxes.httpSemantics=${axes.httpSemantics}`);
        if (!VALID_DATA_SENSITIVITY.has(axes.dataSensitivity)) fail(`${prefix}: invalid safetyAxes.dataSensitivity=${axes.dataSensitivity}`);
        if (!VALID_BLAST_RADIUS.has(axes.blastRadius)) fail(`${prefix}: invalid safetyAxes.blastRadius=${axes.blastRadius}`);
        if (typeof axes.requiresHuman !== 'boolean') fail(`${prefix}: safetyAxes.requiresHuman must be boolean`);
        if (!Array.isArray(axes.rules) || axes.rules.length === 0) {
          fail(`${prefix}: safetyAxes.rules must be a non-empty array`);
        }
      }
      // Secret redaction check on param examples (including nested objects/arrays)
      for (const mapName of ['queryParams', 'bodyParams']) {
        const pMap = c[mapName];
        if (!pMap || typeof pMap !== 'object') continue;
        for (const [k, def] of Object.entries(pMap)) {
          if (def && 'example' in def) {
            findUnredactedSecretInExample(k, def.example, `${prefix}.${mapName}.${k}`, fail);
          }
        }
      }
    }
  }

  // 4b. Optional composite workflows validation & secret-isolation check
  if (ir.workflows !== undefined) {
    if (!Array.isArray(ir.workflows)) {
      fail('workflows must be an array when present');
    } else {
      const seenWfIds = new Set();
      for (let i = 0; i < ir.workflows.length; i++) {
        const wf = ir.workflows[i];
        const wPrefix = `workflows[${i}] (${wf?.id || 'unknown'})`;
        if (!wf || typeof wf !== 'object' || typeof wf.id !== 'string' || !wf.id) {
          fail(`${wPrefix}: missing workflow id`);
          continue;
        }
        if (seenWfIds.has(wf.id)) fail(`${wPrefix}: duplicate workflow id "${wf.id}"`);
        seenWfIds.add(wf.id);
        if (!Array.isArray(wf.steps) || wf.steps.length === 0) {
          fail(`${wPrefix}: steps must be a non-empty array`);
        } else {
          let hasMutating = false;
          for (let sIdx = 0; sIdx < wf.steps.length; sIdx++) {
            const st = wf.steps[sIdx];
            const sPrefix = `${wPrefix}.steps[${sIdx}]`;
            if (!st || typeof st !== 'object') {
              fail(`${sPrefix}: must be an object`);
              continue;
            }
            if (!VALID_METHODS.has(st.method)) fail(`${sPrefix}: invalid method ${JSON.stringify(st.method)}`);
            if (
              typeof st.path !== 'string' ||
              !st.path.startsWith('/') ||
              st.path.startsWith('//') ||
              st.path.includes('\\') ||
              /[\x00-\x1f\x7f\s]/.test(st.path) ||
              /(?:^|\/)\.\.(?:\/|$)/.test(st.path)
            ) {
              fail(`${sPrefix}: path must start with single "/" without control chars, backslashes, or ".." segments`);
            }
            if (!VALID_SAFETY.has(st.safety)) fail(`${sPrefix}: invalid safety ${JSON.stringify(st.safety)}`);
            if (st.safety === 'WRITE' || st.safety === 'DANGEROUS_WRITE') hasMutating = true;
            if (st.sessionBindings !== undefined) {
              if (!Array.isArray(st.sessionBindings)) {
                fail(`${sPrefix}.sessionBindings must be an array when present`);
              } else {
                for (let sbIdx = 0; sbIdx < st.sessionBindings.length; sbIdx++) {
                  const sb = st.sessionBindings[sbIdx];
                  if (!sb || typeof sb !== 'object' || typeof sb.target !== 'string' || !sb.target) {
                    fail(`${sPrefix}.sessionBindings[${sbIdx}] must have a non-empty target`);
                  } else if ('value' in sb) {
                    fail(`${sPrefix}.sessionBindings[${sbIdx}]: secret leak detected (must not embed raw value)`);
                  }
                }
              }
            }
            if (st.staticDefaults && typeof st.staticDefaults === 'object') {
              for (const [dk, dv] of Object.entries(st.staticDefaults)) {
                const leafKey = dk.split('.').pop() || dk;
                findUnredactedSecretInExample(leafKey, dv, `${sPrefix}.staticDefaults.${dk}`, fail);
              }
            }
          }
          if (hasMutating && wf.approvalCollapse?.requiresApproval !== true) {
            fail(`${wPrefix}: workflow with mutating steps must set approvalCollapse.requiresApproval=true`);
          }
        }
        if (RAW_JWT_RE.test(JSON.stringify(wf))) {
          fail(`${wPrefix}: secret leak detected (raw JWT inside workflow IR)`);
        }
      }
    }
  }

  // 5. unresolved array
  const unres = Array.isArray(ir.unresolved) ? ir.unresolved : null;
  if (!unres) {
    fail('unresolved must be an array');
  } else {
    for (let i = 0; i < unres.length; i++) {
      const u = unres[i];
      if (!u || typeof u !== 'object') {
        fail(`unresolved[${i}] must be an object`);
        continue;
      }
      if (!VALID_METHODS.has(u.method)) fail(`unresolved[${i}].method invalid: ${JSON.stringify(u.method)}`);
      if (typeof u.rawPath !== 'string' || !u.rawPath) fail(`unresolved[${i}].rawPath missing`);
      if (typeof u.reason !== 'string' || !u.reason) fail(`unresolved[${i}].reason missing`);
      if (!Array.isArray(u.prefixCandidates)) fail(`unresolved[${i}].prefixCandidates must be an array`);
      if (u.evidenceTier && u.evidenceTier !== 'discovered') {
        fail(`unresolved[${i}].evidenceTier must be "discovered", got ${JSON.stringify(u.evidenceTier)}`);
      }
    }
  }

  // 6. permissionGates array
  const gates = Array.isArray(ir.permissionGates) ? ir.permissionGates : null;
  if (!gates) {
    fail('permissionGates must be an array');
  } else {
    for (let i = 0; i < gates.length; i++) {
      const g = gates[i];
      if (!g || typeof g.code !== 'string' || !g.code.trim()) {
        fail(`permissionGates[${i}].code must be a non-empty string`);
      }
      if (!g?.evidence || typeof g.evidence !== 'object') {
        fail(`permissionGates[${i}].evidence must be an object`);
      }
    }
  }

  // 7. stats cross-check invariants
  const stats = ir.stats;
  if (!stats || typeof stats !== 'object') {
    fail('stats is required');
  } else if (caps && unres) {
    if (stats.total !== caps.length) fail(`stats.total (${stats.total}) !== capabilities.length (${caps.length})`);
    if (stats.unresolved !== unres.length) fail(`stats.unresolved (${stats.unresolved}) !== unresolved.length (${unres.length})`);
    const et = stats.evidenceTiers;
    if (!et || typeof et !== 'object') {
      fail('stats.evidenceTiers is required');
    } else {
      const sumEt = (et.discovered || 0) + (et.authenticated_reachable || 0) + (et.pruned_403 || 0) + (et.runtime_verified || 0);
      if (sumEt !== caps.length) fail(`stats.evidenceTiers sum (${sumEt}) !== capabilities.length (${caps.length})`);
    }
    const sc = stats.schemaCompleteness;
    if (!sc || typeof sc !== 'object') {
      fail('stats.schemaCompleteness is required');
    } else {
      const sumSc = (sc.full || 0) + (sc.partial || 0) + (sc.none || 0);
      if (sumSc !== caps.length) fail(`stats.schemaCompleteness sum (${sumSc}) !== capabilities.length (${caps.length})`);
    }
  }

  // 8. Optional permissionAudit consistency
  if (ir.permissionAudit) {
    const a = ir.permissionAudit;
    if (a.expectedCount !== a.matchedCount + a.missedCount) {
      fail(`permissionAudit expectedCount (${a.expectedCount}) !== matchedCount (${a.matchedCount}) + missedCount (${a.missedCount})`);
    }
    if (!Array.isArray(a.matched) || a.matched.length !== a.matchedCount) {
      fail('permissionAudit.matched length does not match matchedCount');
    }
    if (!Array.isArray(a.missed) || a.missed.length !== a.missedCount) {
      fail('permissionAudit.missed length does not match missedCount');
    }
    if (
      typeof a.exactMatchedCount === 'number' &&
      typeof a.normalizedMatchedCount === 'number' &&
      a.exactMatchedCount + a.normalizedMatchedCount !== a.matchedCount
    ) {
      fail('permissionAudit exactMatchedCount + normalizedMatchedCount !== matchedCount');
    }
    if (typeof a.recall !== 'number' || a.recall < 0 || a.recall > 1) {
      fail(`permissionAudit.recall must be in [0, 1], got ${JSON.stringify(a.recall)}`);
    }
    if (a.exactRecall !== undefined && (typeof a.exactRecall !== 'number' || a.exactRecall < 0 || a.exactRecall > 1)) {
      fail(`permissionAudit.exactRecall must be in [0, 1], got ${JSON.stringify(a.exactRecall)}`);
    }
    if (Array.isArray(a.matched)) {
      for (let i = 0; i < a.matched.length; i++) {
        const m = a.matched[i];
        if (!m || typeof m.code !== 'string') fail(`permissionAudit.matched[${i}].code missing`);
        if (m?.matchType && m.matchType !== 'exact' && m.matchType !== 'normalized') {
          fail(`permissionAudit.matched[${i}].matchType invalid: ${JSON.stringify(m.matchType)}`);
        }
        if (m?.sources !== undefined && !Array.isArray(m.sources)) {
          fail(`permissionAudit.matched[${i}].sources must be an array`);
        }
      }
    }
  }

  // 9. Deep secret leak & reverse credential taint scan across the entire IR
  const secretScan = scanObjectForSecrets(ir, {
    knownSecrets: Array.isArray(options.knownSecrets) ? options.knownSecrets : [],
    rootLabel: 'ir'
  });
  for (const finding of secretScan.findings) {
    // Avoid duplicating raw JWT errors already flagged directly in authHints/workflows
    if (
      finding.rule === 'raw_jwt' &&
      (finding.path.startsWith('ir.target.authHints') || finding.path.startsWith('ir.workflows'))
    ) {
      continue;
    }
    fail(`Secret leak detected (${finding.rule}) at ${finding.path}: ${finding.preview}`);
  }

  if (caps && caps.length === 0 && unres && unres.length === 0) {
    warn('IR has 0 capabilities and 0 unresolved endpoints');
  }

  return { ok: errors.length === 0, errors, warnings };
}

/**
 * Throw a descriptive error if an IR violates the v0.8.x contract.
 * @param {any} ir
 * @param {string} [label]
 * @param {{ requireElapsedMs?: boolean, knownSecrets?: string[] }} [options]
 */
export function assertIrContract(ir, label = 'IR', options = {}) {
  const res = validateIrContract(ir, options);
  if (!res.ok) {
    throw new Error(`${label} failed v0.8.x contract validation (${res.errors.length} error(s)):\n  - ${res.errors.join('\n  - ')}`);
  }
  return res;
}
