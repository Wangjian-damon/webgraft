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

function inferParamRenames(oldMap = {}, newMap = {}) {
  const oldKeys = Object.keys(oldMap);
  const newKeys = Object.keys(newMap);
  const removed = oldKeys.filter((k) => !newKeys.includes(k));
  const added = newKeys.filter((k) => !oldKeys.includes(k));

  const renames = {};
  if (removed.length === 1 && added.length === 1) {
    renames[removed[0]] = added[0];
    return renames;
  }
  // Multi-key heuristic: match by shared type or positional alignment
  for (let i = 0; i < Math.min(removed.length, added.length); i++) {
    renames[removed[i]] = added[i];
  }
  return renames;
}

/**
 * Bundle-Diff Self-Healing:
 * Re-fetches the live frontend bundle, re-extracts the Capability Graph via oxc-parser,
 * diffs old vs new capability graphs, patches the moved endpoint/renamed params,
 * and returns remapped invocation arguments — ZERO UI clicking required!
 */
export async function healCapabilityFromBundleDiff({ ir, capability, args = {}, session = null }) {
  const baseUrl = ir.target?.baseUrl;
  if (!baseUrl) {
    return { healed: false, reason: 'NO_TARGET_BASE_URL' };
  }

  const startedAt = performance.now();
  const freshBundle = await analyzeLiveUrl(baseUrl, {
    headers: buildAuthHeaders(session)
  });
  const freshIr = mergeCapabilities(freshBundle.capabilities, {
    baseUrl,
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

  const queryRenames = inferParamRenames(capability.queryParams, bestMatch.queryParams);
  const bodyRenames = inferParamRenames(capability.bodyParams, bestMatch.bodyParams);
  const allRenames = { ...queryRenames, ...bodyRenames };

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

  // Patch IR in-place
  capability.pathTemplate = bestMatch.pathTemplate;
  capability.canonicalKey = bestMatch.canonicalKey;
  capability.queryParams = bestMatch.queryParams;
  capability.bodyParams = bestMatch.bodyParams;
  capability.pathParams = bestMatch.pathParams;
  capability.paramAliases = { ...(capability.paramAliases || {}), ...allRenames };
  ir.target.bundleHash = freshBundle.bundleHash;
  ir.target.chunkCount = freshBundle.chunkCount;
  ir.healHistory = [...(ir.healHistory || []), diff];

  return {
    healed: true,
    diff,
    patchedCapability: capability,
    remappedArgs,
    latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
  };
}
