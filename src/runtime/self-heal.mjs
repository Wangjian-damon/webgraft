import { analyzeLiveUrl } from '../extract/bundle-loader.mjs';
import { mergeCapabilities } from '../ir/schema.mjs';
import { buildAuthHeaders } from './session-store.mjs';

function stripVersionSegment(pathTemplate) {
  return String(pathTemplate || '')
    .replace(/\/v\d+(?=\/|$)/gi, '')
    .replace(/:[a-zA-Z_][a-zA-Z0-9_]*/g, ':*');
}

function pathTokens(pathTemplate) {
  return new Set(
    stripVersionSegment(pathTemplate)
      .split('/')
      .filter((s) => s && s !== 'api' && s !== ':*')
  );
}

function jaccard(setA, setB) {
  if (setA.size === 0 && setB.size === 0) return 1;
  let inter = 0;
  for (const x of setA) if (setB.has(x)) inter += 1;
  const union = setA.size + setB.size - inter;
  return union === 0 ? 0 : inter / union;
}

function scoreCandidateMatch(oldCap, newCap) {
  if (oldCap.method !== newCap.method) return 0;
  if ((oldCap.operationName || '') !== (newCap.operationName || '')) return 0;

  let score = 0;
  if (oldCap.symbolName && newCap.symbolName && oldCap.symbolName === newCap.symbolName) {
    score += 100;
  }
  if (stripVersionSegment(oldCap.pathTemplate) === stripVersionSegment(newCap.pathTemplate)) {
    score += 80;
  }
  score += Math.round(jaccard(pathTokens(oldCap.pathTemplate), pathTokens(newCap.pathTemplate)) * 40);
  return score;
}

const PARAM_SYNONYM_GROUPS = [
  ['from', 'start', 'begin', 'since', 'min'],
  ['to', 'end', 'finish', 'until', 'max'],
  ['keyword', 'query', 'search', 'searchterm', 'q', 'term'],
  ['page', 'pageno', 'pagenum', 'current'],
  ['size', 'pagesize', 'limit', 'perpage']
];

function paramWordTokens(name) {
  return String(name || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function semanticParamScore(oldKey, oldMeta, newKey, newMeta) {
  if (oldMeta?.type && newMeta?.type && oldMeta.type !== 'unknown' && newMeta.type !== 'unknown' && oldMeta.type !== newMeta.type) {
    return -1;
  }
  const aTokens = paramWordTokens(oldKey);
  const bTokens = paramWordTokens(newKey);
  const aSet = new Set(aTokens);
  const bSet = new Set(bTokens);
  let score = 0;
  for (const t of aSet) {
    if (bSet.has(t)) score += 2;
  }
  for (const group of PARAM_SYNONYM_GROUPS) {
    const aHas = aTokens.some((t) => group.includes(t)) || group.includes(oldKey.toLowerCase());
    const bHas = bTokens.some((t) => group.includes(t)) || group.includes(newKey.toLowerCase());
    if (aHas && bHas) score += 4;
  }
  return score;
}

function inferParamRenames(oldMap = {}, newMap = {}) {
  const oldKeys = Object.keys(oldMap);
  const newKeys = Object.keys(newMap);
  const removed = oldKeys.filter((k) => !newKeys.includes(k));
  const added = newKeys.filter((k) => !oldKeys.includes(k));

  const renames = {};
  if (removed.length === 0 || added.length === 0) {
    return { renames, ambiguous: false };
  }
  if (removed.length === 1 && added.length === 1) {
    const oldMeta = oldMap[removed[0]];
    const newMeta = newMap[added[0]];
    if (oldMeta?.type && newMeta?.type && oldMeta.type !== 'unknown' && newMeta.type !== 'unknown' && oldMeta.type !== newMeta.type) {
      return { renames: {}, ambiguous: true };
    }
    renames[removed[0]] = added[0];
    return { renames, ambiguous: false };
  }

  // Multi-key rename: NEVER blindly zip by array position! Require unambiguous semantic match.
  const usedAdded = new Set();
  for (const rk of removed) {
    const scored = added
      .filter((ak) => !usedAdded.has(ak))
      .map((ak) => ({ ak, score: semanticParamScore(rk, oldMap[rk], ak, newMap[ak]) }))
      .filter((x) => x.score >= 4)
      .sort((a, b) => b.score - a.score);
    if (scored.length === 0) {
      return { renames: {}, ambiguous: true };
    }
    if (scored.length > 1 && scored[0].score === scored[1].score) {
      return { renames: {}, ambiguous: true };
    }
    renames[rk] = scored[0].ak;
    usedAdded.add(scored[0].ak);
  }
  return { renames, ambiguous: false };
}

/**
 * Bundle-Diff Self-Healing:
 * Re-fetches the live frontend bundle, re-extracts the Capability Graph via oxc-parser,
 * diffs old vs new capability graphs, patches the moved endpoint/renamed params,
 * and returns remapped invocation arguments — ZERO UI clicking required!
 */
export async function healCapabilityFromBundleDiff({ ir, capability, args = {}, session = null }) {
  const targetOrigin = capability?.origin || ir.target?.baseUrl;
  if (!targetOrigin) {
    return { healed: false, reason: 'NO_TARGET_BASE_URL' };
  }

  const startedAt = performance.now();
  const freshBundle = await analyzeLiveUrl(targetOrigin, {
    headers: buildAuthHeaders(session, {}, { url: targetOrigin }),
    knownChunkHashes: ir.runManifest?.chunkHashes || undefined,
    useChunkCache: true
  });
  const freshIr = mergeCapabilities(freshBundle.capabilities, {
    baseUrl: targetOrigin,
    apiBaseUrls: freshBundle.baseUrls,
    unresolved: freshBundle.unresolved,
    prefixHints: freshBundle.prefixHints,
    staticAuthHints: freshBundle.staticAuthHints,
    session,
    bundleHash: freshBundle.bundleHash,
    chunkCount: freshBundle.chunkCount
  });

  let bestMatch = null;
  let bestScore = 0;
  for (const cand of freshIr.capabilities) {
    const score = scoreCandidateMatch(capability, cand);
    if (score > bestScore) {
      bestScore = score;
      bestMatch = cand;
    }
  }

  if (!bestMatch || bestScore < 60) {
    return {
      healed: false,
      reason: 'NO_MATCHING_CAPABILITY_IN_FRESH_BUNDLE',
      bundleHashChanged: freshBundle.bundleHash !== ir.target?.bundleHash,
      latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
    };
  }

  const queryRenameRes = inferParamRenames(capability.queryParams, bestMatch.queryParams);
  const bodyRenameRes = inferParamRenames(capability.bodyParams, bestMatch.bodyParams);
  if (queryRenameRes.ambiguous || bodyRenameRes.ambiguous) {
    return {
      healed: false,
      reason: 'AMBIGUOUS_MULTI_PARAM_DRIFT',
      latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
    };
  }
  const allRenames = { ...queryRenameRes.renames, ...bodyRenameRes.renames };

  const pathChanged = capability.pathTemplate !== bestMatch.pathTemplate;
  const paramsChanged = Object.keys(allRenames).length > 0;
  if (!pathChanged && !paramsChanged) {
    return {
      healed: false,
      reason: 'NO_DRIFT_DETECTED_IN_BUNDLE',
      latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
    };
  }

  // Remap caller args transparently using inferred renames
  const remappedArgs = {};
  for (const [k, v] of Object.entries(args || {})) {
    const targetKey = allRenames[k] || k;
    remappedArgs[targetKey] = v;
  }

  const diff = {
    capabilityId: capability.id,
    oldPath: capability.pathTemplate,
    newPath: bestMatch.pathTemplate,
    paramRenames: allRenames,
    oldBundleHash: ir.target?.bundleHash || '',
    newBundleHash: freshBundle.bundleHash,
    matchScore: bestScore,
    healedAt: new Date().toISOString()
  };

  // Patch IR in-place (keeping resolvedPathTemplate & runManifest.chunkHashes in sync)
  capability.pathTemplate = bestMatch.pathTemplate;
  capability.resolvedPathTemplate = bestMatch.resolvedPathTemplate || bestMatch.pathTemplate;
  capability.canonicalKey = bestMatch.canonicalKey;
  capability.queryParams = bestMatch.queryParams;
  capability.bodyParams = bestMatch.bodyParams;
  capability.pathParams = bestMatch.pathParams;
  capability.paramAliases = { ...(capability.paramAliases || {}), ...allRenames };
  if (!capability.origin || capability.origin === ir.target?.baseUrl) {
    ir.target.bundleHash = freshBundle.bundleHash;
    ir.target.chunkCount = freshBundle.chunkCount;
  }
  if (ir.runManifest && freshBundle.chunkHashes) {
    ir.runManifest.chunkHashes = { ...(ir.runManifest.chunkHashes || {}), ...freshBundle.chunkHashes };
  }
  ir.healHistory = [...(ir.healHistory || []), diff];

  return {
    healed: true,
    diff,
    patchedCapability: capability,
    remappedArgs,
    latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
  };
}
