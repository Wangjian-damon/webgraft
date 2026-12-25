import { isMutatingSafety } from '../ir/schema.mjs';
import { executeCapability, findCapabilityById } from './executor.mjs';
import { slugifyAppId } from './registry.mjs';

const FORBIDDEN_PATH_SEGMENTS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  '__defineGetter__',
  '__defineSetter__',
  '__lookupGetter__',
  '__lookupSetter__'
]);

export const PIPELINE_HARD_LIMITS = {
  MAX_FANOUT_ITEMS: 200,
  DEFAULT_FANOUT_ITEMS: 100,
  MAX_CONCURRENCY: 8,
  MAX_FANOUT_STAGES: 3,
  MAX_JOIN_STAGES: 3,
  MAX_TOTAL_STAGES: 5,
  MAX_PATH_DEPTH: 8,
  DEFAULT_TIMEOUT_MS: 30000,
  MAX_TIMEOUT_MS: 60000
};

const VALID_FILTER_OPS = new Set(['eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'in', 'nin', 'contains', 'startsWith', 'exists']);

/**
 * Parse and validate a safe dot-separated field path (blocks prototype pollution & deep traversal).
 * @param {string} rawPath
 * @returns {{ ok: boolean, segments?: string[], error?: string, message?: string }}
 */
export function parseSafeFieldPath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    return { ok: false, error: 'PIPELINE_UNSAFE_PATH', message: 'Field path must be a non-empty string' };
  }
  const trimmed = rawPath.trim();
  const segments = trimmed.split('.');
  if (segments.length > PIPELINE_HARD_LIMITS.MAX_PATH_DEPTH) {
    return {
      ok: false,
      error: 'PIPELINE_UNSAFE_PATH',
      message: `Field path "${trimmed}" exceeds max depth (${PIPELINE_HARD_LIMITS.MAX_PATH_DEPTH})`
    };
  }
  for (const seg of segments) {
    if (!seg || FORBIDDEN_PATH_SEGMENTS.has(seg)) {
      return {
        ok: false,
        error: 'PIPELINE_UNSAFE_PATH',
        message: `Blocked unsafe path segment "${seg || '(empty)'}" in "${trimmed}"`
      };
    }
  }
  return { ok: true, segments };
}

function getAtSegments(obj, segments) {
  let cur = obj;
  for (let i = 0; i < segments.length; i++) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    const seg = segments[i];
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined;
      cur = cur[idx];
    } else {
      if (!Object.prototype.hasOwnProperty.call(cur, seg)) return undefined;
      cur = cur[seg];
    }
  }
  return cur;
}

function setAtSegments(target, segments, value) {
  let cur = target;
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i];
    if (!Object.prototype.hasOwnProperty.call(cur, seg) || !cur[seg] || typeof cur[seg] !== 'object' || Array.isArray(cur[seg])) {
      cur[seg] = {};
    }
    cur = cur[seg];
  }
  cur[segments[segments.length - 1]] = value;
}

function extractItemsArray(data, itemsPathSegments) {
  if (itemsPathSegments) {
    const found = getAtSegments(data, itemsPathSegments);
    return Array.isArray(found) ? found : null;
  }
  if (Array.isArray(data)) return data;
  if (!data || typeof data !== 'object') return null;
  const commonKeys = ['items', 'list', 'records', 'rows', 'results', 'users', 'merchants', 'orders', 'data'];
  for (const k of commonKeys) {
    if (Object.prototype.hasOwnProperty.call(data, k) && Array.isArray(data[k])) {
      return data[k];
    }
  }
  if (Object.prototype.hasOwnProperty.call(data, 'data') && data.data && typeof data.data === 'object') {
    for (const k of commonKeys) {
      if (Object.prototype.hasOwnProperty.call(data.data, k) && Array.isArray(data.data[k])) {
        return data.data[k];
      }
    }
  }
  return null;
}

/**
 * @param {any} rawFilter
 * @returns {{ ok: boolean, predicates?: Array<{ segments: string[], op: string, value: any, caseInsensitive: boolean }>, error?: string, message?: string }}
 */
function compilePredicates(rawFilter) {
  if (rawFilter === undefined || rawFilter === null) return { ok: true, predicates: [] };
  const list = Array.isArray(rawFilter) ? rawFilter : [rawFilter];
  const compiled = [];
  for (const pred of list) {
    if (!pred || typeof pred !== 'object') {
      return { ok: false, error: 'PIPELINE_INVALID', message: 'Each filter predicate must be an object { field, op, value }' };
    }
    const parsedPath = parseSafeFieldPath(pred.field);
    if (!parsedPath.ok) return { ok: false, error: parsedPath.error, message: parsedPath.message };
    const op = String(pred.op || 'eq');
    if (!VALID_FILTER_OPS.has(op)) {
      return {
        ok: false,
        error: 'PIPELINE_INVALID',
        message: `Unsupported filter op "${op}". Allowed: ${[...VALID_FILTER_OPS].join(', ')}`
      };
    }
    compiled.push({
      segments: parsedPath.segments,
      op,
      value: pred.value,
      caseInsensitive: Boolean(pred.caseInsensitive)
    });
  }
  return { ok: true, predicates: compiled };
}

function evaluatePredicate(item, pred) {
  const actual = getAtSegments(item, pred.segments);
  const expected = pred.value;
  switch (pred.op) {
    case 'exists':
      return Boolean(actual !== undefined && actual !== null) === Boolean(expected !== false);
    case 'eq':
      if (pred.caseInsensitive && typeof actual === 'string' && typeof expected === 'string') {
        return actual.toLowerCase() === expected.toLowerCase();
      }
      return actual === expected;
    case 'ne':
      if (pred.caseInsensitive && typeof actual === 'string' && typeof expected === 'string') {
        return actual.toLowerCase() !== expected.toLowerCase();
      }
      return actual !== expected;
    case 'gt': {
      const a = typeof actual === 'number' ? actual : typeof actual === 'string' && actual.trim() !== '' ? Number(actual) : NaN;
      const b = typeof expected === 'number' ? expected : typeof expected === 'string' && expected.trim() !== '' ? Number(expected) : NaN;
      return Number.isFinite(a) && Number.isFinite(b) ? a > b : false;
    }
    case 'gte': {
      const a = typeof actual === 'number' ? actual : typeof actual === 'string' && actual.trim() !== '' ? Number(actual) : NaN;
      const b = typeof expected === 'number' ? expected : typeof expected === 'string' && expected.trim() !== '' ? Number(expected) : NaN;
      return Number.isFinite(a) && Number.isFinite(b) ? a >= b : false;
    }
    case 'lt': {
      const a = typeof actual === 'number' ? actual : typeof actual === 'string' && actual.trim() !== '' ? Number(actual) : NaN;
      const b = typeof expected === 'number' ? expected : typeof expected === 'string' && expected.trim() !== '' ? Number(expected) : NaN;
      return Number.isFinite(a) && Number.isFinite(b) ? a < b : false;
    }
    case 'lte': {
      const a = typeof actual === 'number' ? actual : typeof actual === 'string' && actual.trim() !== '' ? Number(actual) : NaN;
      const b = typeof expected === 'number' ? expected : typeof expected === 'string' && expected.trim() !== '' ? Number(expected) : NaN;
      return Number.isFinite(a) && Number.isFinite(b) ? a <= b : false;
    }
    case 'in':
      return Array.isArray(expected) && expected.includes(actual);
    case 'nin':
      return Array.isArray(expected) && !expected.includes(actual);
    case 'contains':
      if (Array.isArray(actual)) return actual.includes(expected);
      if (typeof actual === 'string' && typeof expected === 'string') {
        return pred.caseInsensitive
          ? actual.toLowerCase().includes(expected.toLowerCase())
          : actual.includes(expected);
      }
      return false;
    case 'startsWith':
      if (typeof actual === 'string' && typeof expected === 'string') {
        return pred.caseInsensitive
          ? actual.toLowerCase().startsWith(expected.toLowerCase())
          : actual.startsWith(expected);
      }
      return false;
    default:
      return false;
  }
}

function applyPredicates(items, predicates) {
  if (!predicates.length) return items;
  return items.filter((item) => {
    for (let i = 0; i < predicates.length; i++) {
      if (!evaluatePredicate(item, predicates[i])) return false;
    }
    return true;
  });
}

function cloneItemForAttachment(item) {
  if (item && typeof item === 'object' && !Array.isArray(item)) {
    return { ...item };
  }
  return { value: item };
}

function computeAggregate(items, aggSpec) {
  if (!aggSpec || typeof aggSpec !== 'object') return null;

  const computeStats = (subset) => {
    const out = {};
    if (aggSpec.count !== false) out.count = subset.length;

    const numericFields = [
      { kind: 'sum', list: aggSpec.sum },
      { kind: 'avg', list: aggSpec.avg },
      { kind: 'min', list: aggSpec.min },
      { kind: 'max', list: aggSpec.max }
    ];

    for (const { kind, list } of numericFields) {
      if (!Array.isArray(list) || list.length === 0) continue;
      const bucket = {};
      for (const spec of list) {
        let sum = 0;
        let count = 0;
        let min = Infinity;
        let max = -Infinity;
        for (let i = 0; i < subset.length; i++) {
          const raw = getAtSegments(subset[i], spec.segments);
          const num = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN;
          if (!Number.isFinite(num)) continue;
          sum += num;
          count += 1;
          if (num < min) min = num;
          if (num > max) max = num;
        }
        if (kind === 'sum') bucket[spec.raw] = Math.round(sum * 1e6) / 1e6;
        else if (kind === 'avg') bucket[spec.raw] = count > 0 ? Math.round((sum / count) * 1e6) / 1e6 : null;
        else if (kind === 'min') bucket[spec.raw] = count > 0 ? min : null;
        else if (kind === 'max') bucket[spec.raw] = count > 0 ? max : null;
      }
      out[kind] = bucket;
    }
    return out;
  };

  const overall = computeStats(items);
  if (aggSpec.groupBy) {
    /** @type {Map<string, any[]>} */
    const grouped = new Map();
    for (let i = 0; i < items.length; i++) {
      const val = getAtSegments(items[i], aggSpec.groupBy.segments);
      const key = val === undefined || val === null ? '__null__' : String(val);
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key).push(items[i]);
    }
    const groups = Object.create(null);
    for (const [k, subset] of grouped.entries()) {
      if (FORBIDDEN_PATH_SEGMENTS.has(k)) continue;
      groups[k] = computeStats(subset);
    }
    overall.groups = { ...groups };
  }

  return overall;
}

/**
 * Execute a strictly READ-ONLY declarative dataflow pipeline inside `run_read`.
 * Zero `eval`/`Function`, hard read-only lock across primary + fanOut + join capabilities,
 * strict fan-out & concurrency quotas, prototype-pollution path guards, and adaptive 429 throttle.
 */
export async function executeReadPipeline({
  primaryApp,
  resolveApp,
  capabilityId,
  args = {},
  pipeline,
  allowedReadDirs = [],
  allowedWriteDirs = [],
  pageFetchPool = null,
  auditLogPath = null,
  onRefreshAuth = null,
  onPersistIr = null
}) {
  const totalT0 = performance.now();

  if (!pipeline || typeof pipeline !== 'object' || Array.isArray(pipeline)) {
    return { ok: false, error: 'PIPELINE_INVALID', message: 'pipeline must be an object' };
  }

  // 1. Validate primary capability is strictly READ / READ_POST BEFORE any network call
  const primaryCap = findCapabilityById(primaryApp?.ir, capabilityId);
  if (!primaryCap) {
    return { ok: false, error: 'CAPABILITY_NOT_FOUND', message: `Capability "${capabilityId}" not found` };
  }
  if (isMutatingSafety(primaryCap.safety)) {
    return {
      ok: false,
      error: 'READ_ONLY_TOOL_VIOLATION',
      message: `run_read pipeline refuses mutating primary capability "${capabilityId}" (${primaryCap.safety}).`
    };
  }

  // 2. Validate & pre-compile declarative pipeline schema upfront (fail-closed BEFORE any HTTP I/O!)
  let itemsPathSegments = null;
  if (pipeline.itemsPath !== undefined && pipeline.itemsPath !== null && pipeline.itemsPath !== '') {
    const p = parseSafeFieldPath(pipeline.itemsPath);
    if (!p.ok) return p;
    itemsPathSegments = p.segments;
  }

  const preFilterCompiled = compilePredicates(pipeline.filter);
  if (!preFilterCompiled.ok) return preFilterCompiled;

  const postFilterCompiled = compilePredicates(pipeline.postFilter);
  if (!postFilterCompiled.ok) return postFilterCompiled;

  const rawFanOuts = pipeline.fanOut
    ? Array.isArray(pipeline.fanOut)
      ? pipeline.fanOut
      : [pipeline.fanOut]
    : [];
  const rawJoins = pipeline.join ? (Array.isArray(pipeline.join) ? pipeline.join : [pipeline.join]) : [];

  if (rawFanOuts.length > PIPELINE_HARD_LIMITS.MAX_FANOUT_STAGES) {
    return {
      ok: false,
      error: 'PIPELINE_QUOTA_EXCEEDED',
      message: `Pipeline fanOut stages (${rawFanOuts.length}) exceed hard cap (${PIPELINE_HARD_LIMITS.MAX_FANOUT_STAGES})`
    };
  }
  if (rawJoins.length > PIPELINE_HARD_LIMITS.MAX_JOIN_STAGES) {
    return {
      ok: false,
      error: 'PIPELINE_QUOTA_EXCEEDED',
      message: `Pipeline join stages (${rawJoins.length}) exceed hard cap (${PIPELINE_HARD_LIMITS.MAX_JOIN_STAGES})`
    };
  }
  if (rawFanOuts.length + rawJoins.length > PIPELINE_HARD_LIMITS.MAX_TOTAL_STAGES) {
    return {
      ok: false,
      error: 'PIPELINE_QUOTA_EXCEEDED',
      message: `Total fanOut+join stages (${rawFanOuts.length + rawJoins.length}) exceed hard cap (${PIPELINE_HARD_LIMITS.MAX_TOTAL_STAGES})`
    };
  }

  const timeoutMs = Math.min(
    PIPELINE_HARD_LIMITS.MAX_TIMEOUT_MS,
    Math.max(50, Number(pipeline.timeoutMs ?? PIPELINE_HARD_LIMITS.DEFAULT_TIMEOUT_MS) || PIPELINE_HARD_LIMITS.DEFAULT_TIMEOUT_MS)
  );
  const deadlineMs = totalT0 + timeoutMs;

  // Validate every fanOut stage & verify target capability is strictly READ-ONLY
  const compiledFanOuts = [];
  for (const fo of rawFanOuts) {
    if (!fo || typeof fo !== 'object' || typeof fo.capabilityId !== 'string' || !fo.capabilityId.trim()) {
      return { ok: false, error: 'PIPELINE_INVALID', message: 'Each fanOut stage requires a string capabilityId' };
    }
    const maxItems = fo.maxItems !== undefined ? Number(fo.maxItems) : PIPELINE_HARD_LIMITS.DEFAULT_FANOUT_ITEMS;
    if (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > PIPELINE_HARD_LIMITS.MAX_FANOUT_ITEMS) {
      return {
        ok: false,
        error: 'PIPELINE_QUOTA_EXCEEDED',
        message: `fanOut.maxItems (${fo.maxItems}) must be an integer between 1 and ${PIPELINE_HARD_LIMITS.MAX_FANOUT_ITEMS}`
      };
    }
    const concurrency = Math.max(
      1,
      Math.min(PIPELINE_HARD_LIMITS.MAX_CONCURRENCY, Math.floor(Number(fo.concurrency ?? PIPELINE_HARD_LIMITS.MAX_CONCURRENCY) || PIPELINE_HARD_LIMITS.MAX_CONCURRENCY))
    );
    const asPath = parseSafeFieldPath(fo.as || fo.capabilityId);
    if (!asPath.ok) return asPath;

    const targetApp = fo.appId
      ? await resolveApp(fo.appId, fo.capabilityId)
      : findCapabilityById(primaryApp?.ir, fo.capabilityId)
        ? primaryApp
        : await resolveApp('', fo.capabilityId);
    const foAppMatches =
      !fo.appId ||
      (targetApp &&
        (targetApp.meta?.appId === fo.appId || targetApp.meta?.appId === slugifyAppId(fo.appId)));
    if (!targetApp || !foAppMatches) {
      return {
        ok: false,
        error: 'APP_NOT_FOUND',
        message: fo.appId
          ? `fanOut target app "${fo.appId}" not found`
          : `fanOut target app not found for capability "${fo.capabilityId}"`
      };
    }
    const targetCap = findCapabilityById(targetApp.ir, fo.capabilityId);
    if (!targetCap) {
      return { ok: false, error: 'CAPABILITY_NOT_FOUND', message: `fanOut capability "${fo.capabilityId}" not found` };
    }
    if (isMutatingSafety(targetCap.safety)) {
      return {
        ok: false,
        error: 'READ_ONLY_TOOL_VIOLATION',
        message: `run_read pipeline refuses mutating fanOut capability "${fo.capabilityId}" (${targetCap.safety}).`
      };
    }

    const argMapEntries = [];
    if (fo.argMap && typeof fo.argMap === 'object') {
      for (const [paramKey, rawExpr] of Object.entries(fo.argMap)) {
        if (FORBIDDEN_PATH_SEGMENTS.has(paramKey)) {
          return { ok: false, error: 'PIPELINE_UNSAFE_PATH', message: `Blocked unsafe argMap key "${paramKey}"` };
        }
        if (typeof rawExpr === 'string' && rawExpr === '$item') {
          argMapEntries.push({ paramKey, kind: 'whole_item', segments: null, literal: null });
        } else if (typeof rawExpr === 'string' && rawExpr.startsWith('$item.')) {
          const parsed = parseSafeFieldPath(rawExpr.slice('$item.'.length));
          if (!parsed.ok) return parsed;
          argMapEntries.push({ paramKey, kind: 'item_path', segments: parsed.segments, literal: null });
        } else {
          argMapEntries.push({ paramKey, kind: 'literal', segments: null, literal: rawExpr });
        }
      }
    }

    compiledFanOuts.push({
      targetApp,
      capabilityId: fo.capabilityId,
      argMapEntries,
      asSegments: asPath.segments,
      concurrency,
      maxItems,
      onOverflow: fo.onOverflow === 'slice' ? 'slice' : 'error',
      skipIfMissingArg: fo.skipIfMissingArg !== false
    });
  }

  // Validate every join stage & verify target capability is strictly READ-ONLY
  const compiledJoins = [];
  for (const jn of rawJoins) {
    if (!jn || typeof jn !== 'object' || typeof jn.capabilityId !== 'string' || !jn.capabilityId.trim()) {
      return { ok: false, error: 'PIPELINE_INVALID', message: 'Each join stage requires a string capabilityId' };
    }
    const leftKey = parseSafeFieldPath(jn.leftKey);
    if (!leftKey.ok) return leftKey;
    const rightKey = parseSafeFieldPath(jn.rightKey);
    if (!rightKey.ok) return rightKey;
    const asPath = parseSafeFieldPath(jn.as || jn.capabilityId);
    if (!asPath.ok) return asPath;
    let joinItemsPath = null;
    if (jn.itemsPath) {
      const p = parseSafeFieldPath(jn.itemsPath);
      if (!p.ok) return p;
      joinItemsPath = p.segments;
    }

    const targetApp = jn.appId
      ? await resolveApp(jn.appId, jn.capabilityId)
      : findCapabilityById(primaryApp?.ir, jn.capabilityId)
        ? primaryApp
        : await resolveApp('', jn.capabilityId);
    const jnAppMatches =
      !jn.appId ||
      (targetApp &&
        (targetApp.meta?.appId === jn.appId || targetApp.meta?.appId === slugifyAppId(jn.appId)));
    if (!targetApp || !jnAppMatches) {
      return {
        ok: false,
        error: 'APP_NOT_FOUND',
        message: jn.appId
          ? `join target app "${jn.appId}" not found`
          : `join target app not found for capability "${jn.capabilityId}"`
      };
    }
    const targetCap = findCapabilityById(targetApp.ir, jn.capabilityId);
    if (!targetCap) {
      return { ok: false, error: 'CAPABILITY_NOT_FOUND', message: `join capability "${jn.capabilityId}" not found` };
    }
    if (isMutatingSafety(targetCap.safety)) {
      return {
        ok: false,
        error: 'READ_ONLY_TOOL_VIOLATION',
        message: `run_read pipeline refuses mutating join capability "${jn.capabilityId}" (${targetCap.safety}).`
      };
    }

    compiledJoins.push({
      targetApp,
      capabilityId: jn.capabilityId,
      args: jn.args && typeof jn.args === 'object' ? jn.args : {},
      itemsPathSegments: joinItemsPath,
      leftKeySegments: leftKey.segments,
      rightKeySegments: rightKey.segments,
      asSegments: asPath.segments,
      mode: jn.mode === 'many' ? 'many' : 'one'
    });
  }

  // Validate sort, project, and aggregate field paths upfront
  let compiledSort = null;
  if (pipeline.sort && typeof pipeline.sort === 'object') {
    const sp = parseSafeFieldPath(pipeline.sort.field);
    if (!sp.ok) return sp;
    compiledSort = { segments: sp.segments, desc: String(pipeline.sort.order || 'asc').toLowerCase() === 'desc' };
  }

  let compiledProject = null;
  if (pipeline.project !== undefined && pipeline.project !== null) {
    compiledProject = [];
    if (Array.isArray(pipeline.project)) {
      for (const rawField of pipeline.project) {
        const p = parseSafeFieldPath(rawField);
        if (!p.ok) return p;
        compiledProject.push({ outSegments: p.segments, srcSegments: p.segments });
      }
    } else if (typeof pipeline.project === 'object') {
      for (const [alias, src] of Object.entries(pipeline.project)) {
        const outP = parseSafeFieldPath(alias);
        if (!outP.ok) return outP;
        const srcP = parseSafeFieldPath(String(src));
        if (!srcP.ok) return srcP;
        compiledProject.push({ outSegments: outP.segments, srcSegments: srcP.segments });
      }
    } else {
      return { ok: false, error: 'PIPELINE_INVALID', message: 'pipeline.project must be an array of field paths or an alias map' };
    }
  }

  /** @type {any} */
  let compiledAggregate = null;
  if (pipeline.aggregate && typeof pipeline.aggregate === 'object') {
    compiledAggregate = { count: pipeline.aggregate.count !== false };
    for (const metric of ['sum', 'avg', 'min', 'max']) {
      if (pipeline.aggregate[metric] !== undefined) {
        const list = Array.isArray(pipeline.aggregate[metric]) ? pipeline.aggregate[metric] : [pipeline.aggregate[metric]];
        const parsedList = [];
        for (const f of list) {
          const p = parseSafeFieldPath(f);
          if (!p.ok) return p;
          parsedList.push({ raw: String(f).trim(), segments: p.segments });
        }
        compiledAggregate[metric] = parsedList;
      }
    }
    if (pipeline.aggregate.groupBy) {
      const gp = parseSafeFieldPath(pipeline.aggregate.groupBy);
      if (!gp.ok) return gp;
      compiledAggregate.groupBy = { raw: String(pipeline.aggregate.groupBy).trim(), segments: gp.segments };
    }
  }

  // 3. Execute Primary Read Call
  const primaryT0 = performance.now();
  const primaryRes = await executeCapability({
    ir: primaryApp.ir,
    appName: primaryApp.meta?.name || primaryApp.meta?.appId,
    capabilityId,
    args,
    session: primaryApp.session,
    allowedSafety: 'read',
    allowedReadDirs,
    allowedWriteDirs,
    pageFetchPool,
    auditLogPath,
    onRefreshAuth,
    onPersistIr
  });
  const primaryLatencyMs = Math.round(performance.now() - primaryT0);

  if (!primaryRes?.ok) {
    return primaryRes;
  }

  let totalHttpCalls = 1;
  const rawItems = extractItemsArray(primaryRes.data, itemsPathSegments);
  if (!rawItems) {
    return {
      ok: false,
      error: 'PIPELINE_ITEMS_NOT_FOUND',
      message: itemsPathSegments
        ? `Could not locate an array at itemsPath "${pipeline.itemsPath}" in primary response`
        : 'Primary read response did not contain a recognizable items array; specify pipeline.itemsPath'
    };
  }

  const initialItemCount = rawItems.length;
  let items = applyPredicates(rawItems, preFilterCompiled.predicates);
  const afterFilterCount = items.length;

  let fanOutSucceeded = 0;
  let fanOutFailed = 0;
  let joinMatches = 0;
  let truncatedItems = 0;

  // 4. Execute Fan-Out Stages with bounded concurrency & adaptive 429 throttle
  for (const fo of compiledFanOuts) {
    if (items.length > fo.maxItems) {
      if (fo.onOverflow === 'slice') {
        truncatedItems += items.length - fo.maxItems;
        items = items.slice(0, fo.maxItems);
      } else {
        return {
          ok: false,
          error: 'PIPELINE_QUOTA_EXCEEDED',
          message: `Filtered item count (${items.length}) exceeds fanOut.maxItems (${fo.maxItems}). Narrow with pipeline.filter, raise maxItems (<= ${PIPELINE_HARD_LIMITS.MAX_FANOUT_ITEMS}), or set onOverflow: "slice".`
        };
      }
    }

    const cloned = items.map(cloneItemForAttachment);
    let cursor = 0;
    let activeCap = fo.concurrency;
    let inFlight = 0;
    let backoffUntil = 0;
    let timedOut = false;

    const runOne = async (idx) => {
      if (performance.now() > deadlineMs) {
        timedOut = true;
        fanOutFailed += 1;
        setAtSegments(cloned[idx], fo.asSegments, { ok: false, error: 'PIPELINE_TIMEOUT' });
        return;
      }

      const callArgs = {};
      let missingRequired = false;
      for (const entry of fo.argMapEntries) {
        if (entry.kind === 'whole_item') {
          callArgs[entry.paramKey] = items[idx];
        } else if (entry.kind === 'item_path') {
          const val = getAtSegments(items[idx], entry.segments);
          if (val === undefined || val === null) {
            missingRequired = true;
          } else {
            callArgs[entry.paramKey] = val;
          }
        } else {
          callArgs[entry.paramKey] = entry.literal;
        }
      }

      if (missingRequired && fo.skipIfMissingArg) {
        setAtSegments(cloned[idx], fo.asSegments, null);
        return;
      }

      totalHttpCalls += 1;
      let res;
      try {
        res = await executeCapability({
          ir: fo.targetApp.ir,
          appName: fo.targetApp.meta?.name || fo.targetApp.meta?.appId,
          capabilityId: fo.capabilityId,
          args: callArgs,
          session: fo.targetApp.session,
          allowedSafety: 'read',
          autoHeal: false,
          allowedReadDirs,
          allowedWriteDirs,
          pageFetchPool,
          auditLogPath
        });
      } catch (err) {
        fanOutFailed += 1;
        setAtSegments(cloned[idx], fo.asSegments, {
          ok: false,
          error: 'FANOUT_ITEM_EXCEPTION',
          message: err?.message || String(err)
        });
        return;
      }

      const itemStatus = res?.httpStatus ?? res?.status;
      if (itemStatus === 429 || res?.anomaly?.kind === 'ANTI_BOT_OR_RATE_LIMIT') {
        activeCap = 1;
        backoffUntil = Math.max(backoffUntil, performance.now() + 120);
      }

      if (res?.ok) {
        fanOutSucceeded += 1;
        setAtSegments(cloned[idx], fo.asSegments, res.data);
      } else {
        fanOutFailed += 1;
        setAtSegments(cloned[idx], fo.asSegments, {
          ok: false,
          error: res?.error || res?.anomaly?.kind || 'FANOUT_ITEM_FAILED',
          httpStatus: itemStatus,
          status: itemStatus
        });
      }
    };

    const workerCount = Math.min(fo.concurrency, Math.max(1, cloned.length));
    await Promise.all(
      Array.from({ length: workerCount }, async () => {
        while (true) {
          if (timedOut || cursor >= cloned.length) return;
          if (performance.now() > deadlineMs) {
            timedOut = true;
            return;
          }
          if (inFlight >= activeCap) {
            await new Promise((r) => setTimeout(r, 15));
            continue;
          }
          const now = performance.now();
          if (backoffUntil > now) {
            await new Promise((r) => setTimeout(r, Math.min(150, backoffUntil - now)));
            continue;
          }
          const idx = cursor++;
          if (idx >= cloned.length) return;
          inFlight += 1;
          try {
            await runOne(idx);
          } finally {
            inFlight -= 1;
          }
        }
      })
    );

    if (timedOut) {
      return {
        ok: false,
        error: 'PIPELINE_TIMEOUT',
        message: `Pipeline exceeded ${timeoutMs}ms timeout during fanOut "${fo.capabilityId}"`,
        pipelineStats: {
          primaryLatencyMs,
          totalLatencyMs: Math.round(performance.now() - totalT0),
          totalHttpCalls,
          initialItemCount,
          afterFilterCount,
          fanOutSucceeded,
          fanOutFailed,
          joinMatches,
          returnedItemCount: 0,
          truncatedItems
        }
      };
    }

    items = cloned;
  }

  // 5. Execute Bulk Join Stages (1 secondary read + O(N+M) hash join)
  for (const jn of compiledJoins) {
    if (performance.now() > deadlineMs) {
      return { ok: false, error: 'PIPELINE_TIMEOUT', message: `Pipeline exceeded ${timeoutMs}ms timeout before join "${jn.capabilityId}"` };
    }
    totalHttpCalls += 1;
    const rightRes = await executeCapability({
      ir: jn.targetApp.ir,
      appName: jn.targetApp.meta?.name || jn.targetApp.meta?.appId,
      capabilityId: jn.capabilityId,
      args: jn.args,
      session: jn.targetApp.session,
      allowedSafety: 'read',
      allowedReadDirs,
      allowedWriteDirs,
      pageFetchPool,
      auditLogPath
    });
    if (!rightRes?.ok) {
      return {
        ok: false,
        error: 'PIPELINE_JOIN_FAILED',
        joinCapabilityId: jn.capabilityId,
        cause: rightRes
      };
    }
    const rightRows = extractItemsArray(rightRes.data, jn.itemsPathSegments);
    if (!rightRows) {
      return {
        ok: false,
        error: 'PIPELINE_JOIN_ITEMS_NOT_FOUND',
        message: `Join capability "${jn.capabilityId}" did not return an array`
      };
    }
    /** @type {Map<string, any>} */
    const lookup = new Map();
    for (let i = 0; i < rightRows.length; i++) {
      const rk = getAtSegments(rightRows[i], jn.rightKeySegments);
      if (rk === undefined || rk === null) continue;
      const keyStr = String(rk);
      if (jn.mode === 'many') {
        if (!lookup.has(keyStr)) lookup.set(keyStr, []);
        lookup.get(keyStr).push(rightRows[i]);
      } else if (!lookup.has(keyStr)) {
        lookup.set(keyStr, rightRows[i]);
      }
    }

    items = items.map((item) => {
      const copy = cloneItemForAttachment(item);
      const lk = getAtSegments(item, jn.leftKeySegments);
      const matched = lk !== undefined && lk !== null ? lookup.get(String(lk)) : undefined;
      if (matched !== undefined) joinMatches += 1;
      setAtSegments(copy, jn.asSegments, matched !== undefined ? matched : jn.mode === 'many' ? [] : null);
      return copy;
    });
  }

  // 6. Post-Filter, Sort, Limit
  items = applyPredicates(items, postFilterCompiled.predicates);

  if (compiledSort) {
    items = [...items].sort((a, b) => {
      const av = getAtSegments(a, compiledSort.segments);
      const bv = getAtSegments(b, compiledSort.segments);
      if (av === bv) return 0;
      if (av === undefined || av === null) return 1;
      if (bv === undefined || bv === null) return -1;
      const cmp = typeof av === 'number' && typeof bv === 'number' ? av - bv : String(av).localeCompare(String(bv));
      return compiledSort.desc ? -cmp : cmp;
    });
  }

  if (pipeline.limit !== undefined && pipeline.limit !== null) {
    const lim = Math.max(0, Math.floor(Number(pipeline.limit)));
    if (Number.isFinite(lim)) items = items.slice(0, lim);
  }

  // 7. Deterministic Aggregate (computed BEFORE projection so unprojected numeric/groupBy fields work!)
  const aggregateResult = compiledAggregate ? computeAggregate(items, compiledAggregate) : null;

  // 8. Field Projection (whitelist)
  let projectedItems = items;
  if (compiledProject) {
    projectedItems = items.map((item) => {
      const out = {};
      for (let i = 0; i < compiledProject.length; i++) {
        const { outSegments, srcSegments } = compiledProject[i];
        const val = getAtSegments(item, srcSegments);
        if (val !== undefined) setAtSegments(out, outSegments, val);
      }
      return out;
    });
  }

  const totalLatencyMs = Math.round(performance.now() - totalT0);
  const responseData = {
    ...(pipeline.omitItems ? {} : { items: projectedItems }),
    ...(aggregateResult ? { aggregate: aggregateResult } : {})
  };

  return {
    ok: true,
    capabilityId,
    httpStatus: primaryRes.httpStatus,
    status: primaryRes.httpStatus,
    pipelineExecuted: true,
    data: responseData,
    pipelineStats: {
      primaryLatencyMs,
      totalLatencyMs,
      totalHttpCalls,
      initialItemCount,
      afterFilterCount,
      fanOutSucceeded,
      fanOutFailed,
      joinMatches,
      returnedItemCount: pipeline.omitItems ? 0 : projectedItems.length,
      truncatedItems
    },
    outcomeReceipt: primaryRes.outcomeReceipt
  };
}
