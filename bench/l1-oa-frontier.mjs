import { extractFromModuleGraph } from '../src/extract/module-linker.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { isMutatingSafety, mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { OA_DEV_CASES, OA_LOCKBOX_CASES } from './corpora/oa-frontier-cases.mjs';

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

function f1Score(p, r) {
  return p + r === 0 ? 0 : round3((2 * p * r) / (p + r));
}

function avg(arr) {
  const nums = arr.filter((x) => typeof x === 'number' && Number.isFinite(x));
  return nums.length === 0 ? null : round3(nums.reduce((a, b) => a + b, 0) / nums.length);
}

/**
 * Resolve normalized RPC action discriminator for a capability, if present in IR.
 * Supports future `cap.actionKey` / `cap.rpcAction` / `cap.operationName` conventions.
 */
function extractCapActionKey(cap) {
  if (cap?.actionKey) return String(cap.actionKey).trim().toLowerCase();
  if (cap?.rpcAction) return String(cap.rpcAction).trim().toLowerCase();
  if (cap?.operationName) return String(cap.operationName).trim().toLowerCase();
  const ck = String(cap?.canonicalKey || '');
  const hashIdx = ck.indexOf('#');
  if (hashIdx !== -1) return ck.slice(hashIdx + 1).trim().toLowerCase();
  return '';
}

function matchExpectedRpcEndpoint(caps, exp) {
  const expMethod = String(exp.method || 'GET').toUpperCase();
  const expPath = String(exp.path || '').replace(/\/+$/, '') || '/';
  const expAction = String(exp.actionKey || '').trim().toLowerCase();

  return (
    caps.find((c) => {
      if (String(c.method || '').toUpperCase() !== expMethod) return false;
      const cPath = String(c.pathTemplate || '').replace(/\/+$/, '') || '/';
      if (cPath !== expPath) return false;
      if (!expAction) return true;
      const act = extractCapActionKey(c);
      if (!act) return false;
      // Accept either full "method=submitLeave" or bare "submitLeave"
      const bareExp = expAction.includes('=') ? expAction.split('=').slice(1).join('=') : expAction;
      return act === expAction || act === bareExp || act.endsWith(`=${bareExp}`);
    }) || null
  );
}

export function evaluateOaFrontierCase(ir, groundTruth) {
  const caps = Array.isArray(ir?.capabilities) ? ir.capabilities : [];
  const expected = groundTruth.expectedRpcEndpoints || [];
  const expectedHiddenTokens = groundTruth.expectedHiddenTokens || [];
  const expectedDictBindings = groundTruth.expectedDictBindings || [];

  const expectedRpcOnly = expected.filter((e) => Boolean(e.actionKey));
  let matchedRpcOnly = 0;
  let matchedCount = 0;
  let safetyCorrect = 0;
  let safetyFalseNegatives = 0;
  let callableChecked = 0;
  let callableReady = 0;
  let evidenceTierChecked = 0;
  let evidenceTierCorrect = 0;
  const failures = [];
  const usedCapIds = new Set();

  for (const exp of expected) {
    const found = matchExpectedRpcEndpoint(caps, exp);
    const label = `${exp.method} ${exp.path}${exp.actionKey ? `#${exp.actionKey}` : ''}`;
    if (!found) {
      failures.push({ category: exp.actionKey ? 'rpc_action_missing_or_collapsed' : 'oa_endpoint_missing', detail: label });
      if (exp.requiredParams?.length || exp.enumParams?.length) callableChecked += 1;
      continue;
    }
    // Prevent two distinct expected RPC actions from both matching the same collapsed capability!
    if (usedCapIds.has(found.id)) {
      failures.push({ category: 'rpc_action_collapsed_collision', detail: `${label} collided with ${found.id}` });
      if (exp.requiredParams?.length || exp.enumParams?.length) callableChecked += 1;
      continue;
    }
    usedCapIds.add(found.id);
    matchedCount += 1;
    if (exp.actionKey) matchedRpcOnly += 1;

    if (exp.safety) {
      if (found.safety === exp.safety) {
        safetyCorrect += 1;
      } else {
        failures.push({ category: 'oa_safety_mismatch', detail: `${label}: expected ${exp.safety}, got ${found.safety}` });
        if (isMutatingSafety(exp.safety) && !isMutatingSafety(found.safety)) {
          safetyFalseNegatives += 1;
        }
      }
    }

    if (exp.expectedEvidenceTier) {
      evidenceTierChecked += 1;
      if (found.evidenceTier === exp.expectedEvidenceTier) {
        evidenceTierCorrect += 1;
      } else {
        failures.push({
          category: 'oa_evidence_tier_mismatch',
          detail: `${label}: expected ${exp.expectedEvidenceTier}, got ${found.evidenceTier}`
        });
      }
    }

    // CallableReadinessRate: checks whether an Agent can actually fill params + dict enums
    if ((exp.requiredParams && exp.requiredParams.length > 0) || (exp.enumParams && exp.enumParams.length > 0)) {
      callableChecked += 1;
      const allParams = { ...(found.pathParams || {}), ...(found.queryParams || {}), ...(found.bodyParams || {}) };
      const missingParams = (exp.requiredParams || []).filter((p) => !(p in allParams));
      const missingEnums = (exp.enumParams || []).filter((p) => !Array.isArray(allParams[p]?.enum) || allParams[p].enum.length === 0);
      const ctOk = !exp.contentType || String(found.contentType || '').toLowerCase().includes(exp.contentType.toLowerCase());
      if (missingParams.length === 0 && missingEnums.length === 0 && ctOk) {
        callableReady += 1;
      } else {
        failures.push({
          category: 'oa_not_callable_ready',
          detail: `${label}: missingParams=[${missingParams.join(',')}] missingEnums=[${missingEnums.join(',')}]${ctOk ? '' : ` ct=${found.contentType}`}`
        });
      }
    }
  }

  // Hidden HTML form tokens (e.g., formToken, csrfGuard, __RequestVerificationToken)
  const irHiddenTokens = new Set([
    ...(ir?.target?.authHints?.detectedTokenKeys || []),
    ...(ir?.target?.hiddenFormTokens || []),
    ...(ir?.hiddenFormTokens || [])
  ].map((s) => String(s || '').toLowerCase()));
  let hiddenFound = 0;
  for (const tok of expectedHiddenTokens) {
    if (irHiddenTokens.has(tok.toLowerCase())) {
      hiddenFound += 1;
    } else {
      failures.push({ category: 'missing_hidden_form_token', detail: tok });
    }
  }

  // Dict/enum grounding coverage
  let dictMatched = 0;
  for (const db of expectedDictBindings) {
    const hasEnumBound = caps.some((c) => {
      const meta = c.bodyParams?.[db.param] || c.queryParams?.[db.param];
      if (!Array.isArray(meta?.enum)) return false;
      const vals = meta.enum.map((v) => String(typeof v === 'object' && v !== null ? v.value ?? v.code ?? '' : v));
      return db.values.every((v) => vals.includes(String(v)));
    });
    if (hasEnumBound) {
      dictMatched += 1;
    } else {
      failures.push({ category: 'missing_dict_enum_binding', detail: `${db.param} -> [${db.values.join(',')}]` });
    }
  }

  const recall = expected.length ? round3(matchedCount / expected.length) : 1;
  const precision = caps.length > 0 ? round3(Math.min(1, matchedCount / Math.max(matchedCount, expected.length))) : 0;
  const oaEndpointF1 = f1Score(precision, recall);
  const rpcActionSplitF1 = expectedRpcOnly.length
    ? f1Score(
        matchedRpcOnly > 0 ? round3(matchedRpcOnly / expectedRpcOnly.length) : 0,
        round3(matchedRpcOnly / expectedRpcOnly.length)
      )
    : null;
  const callableReadinessRate = callableChecked ? round3(callableReady / callableChecked) : null;
  const hiddenTokenCaptureRate = expectedHiddenTokens.length ? round3(hiddenFound / expectedHiddenTokens.length) : null;
  const dictBindingRate = expectedDictBindings.length ? round3(dictMatched / expectedDictBindings.length) : null;
  const evidenceTierAccuracy = evidenceTierChecked ? round3(evidenceTierCorrect / evidenceTierChecked) : null;
  const safetyAccuracy = expected.length ? round3(safetyCorrect / expected.length) : 1;

  // Normalize weights strictly over applicable metrics so N/A checks never award free points
  const weightedComponents = [
    [oaEndpointF1, 0.35],
    [rpcActionSplitF1, 0.2],
    [callableReadinessRate, 0.2],
    [safetyAccuracy, 0.1],
    [hiddenTokenCaptureRate, 0.08],
    [dictBindingRate, 0.07]
  ].filter(([val]) => typeof val === 'number');
  const weightSum = weightedComponents.reduce((s, [, w]) => s + w, 0) || 1;
  const caseScore = round3(weightedComponents.reduce((s, [v, w]) => s + v * w, 0) / weightSum);

  return {
    passed: failures.length === 0 && safetyFalseNegatives === 0,
    caseScore,
    metrics: {
      oaEndpointF1,
      rpcActionSplitF1,
      callableReadinessRate,
      safetyAccuracy,
      safetyFalseNegatives,
      hiddenTokenCaptureRate,
      dictBindingRate,
      evidenceTierAccuracy
    },
    failures
  };
}

function runSingleOaCase(testCase) {
  const t0 = performance.now();
  const candidates = [];
  const unresolved = [];
  const permissionGates = [];
  const baseUrls = new Set();
  const prefixHints = [];
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;

  const fileEntries = Object.entries(testCase.files || {}).map(([filename, code]) => ({
    filename,
    code,
    evidenceTag: filename.startsWith('src/') ? 'repo' : 'bundle'
  }));
  if (fileEntries.length > 0) {
    for (const { filename, extracted: ext } of extractFromModuleGraph(fileEntries)) {
      candidates.push(...ext.capabilities);
      unresolved.push(...(ext.unresolved || []));
      permissionGates.push(...(ext.permissionGates || []));
      for (const b of ext.baseUrls || []) baseUrls.add(b);
      for (const ph of ext.prefixHints || []) prefixHints.push({ ...ph, sourceFile: filename });
      for (const h of ext.authHints?.detectedHeaders || []) detectedHeaders.add(h);
      for (const k of ext.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(k);
      if (ext.authHints?.usesCredentials) usesCredentials = true;
    }
  }

  let session = null;
  let captureMode = undefined;
  if (testCase.harObject) {
    const har = importHarObject(testCase.harObject, { baseUrl: testCase.baseUrl, harName: `${testCase.id}.har` });
    candidates.push(...har.runtimeCandidates, ...(har.runtimeScriptCandidates || []));
    unresolved.push(...(har.runtimeScriptUnresolved || []));
    permissionGates.push(...(har.runtimeScriptPermissionGates || []));
    for (const ph of har.runtimeScriptPrefixHints || []) prefixHints.push(ph);
    for (const b of har.runtimeScriptBaseUrls || []) baseUrls.add(b);
    session = har.session;
    captureMode = 'har-import';
  }

  const ir = mergeCapabilities(candidates, {
    baseUrl: testCase.baseUrl,
    apiBaseUrls: [...baseUrls],
    unresolved,
    permissionGates,
    prefixHints,
    staticAuthHints: {
      detectedHeaders: [...detectedHeaders],
      usesCredentials,
      detectedTokenKeys: [...detectedTokenKeys]
    },
    captureMode,
    session
  });
  const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
  if (ir.runManifest) ir.runManifest.elapsedMs = elapsedMs;

  const contract = validateIrContract(ir, { requireElapsedMs: true });
  const evalRes = evaluateOaFrontierCase(ir, testCase.groundTruth);

  return {
    id: testCase.id,
    stack: testCase.stack,
    elapsedMs,
    contractOk: contract.ok,
    contractErrors: contract.errors,
    ...evalRes
  };
}

function summarizeOaSplit(results) {
  const taxonomy = {};
  for (const r of results) {
    for (const f of r.failures) taxonomy[f.category] = (taxonomy[f.category] || 0) + 1;
  }
  return {
    casesTotal: results.length,
    casesPassed: results.filter((r) => r.passed && r.contractOk).length,
    contractErrors: results.reduce((s, r) => s + r.contractErrors.length, 0),
    safetyFalseNegatives: results.reduce((s, r) => s + (r.metrics.safetyFalseNegatives || 0), 0),
    score: avg(results.map((r) => r.caseScore)) ?? 0,
    oaEndpointF1: avg(results.map((r) => r.metrics.oaEndpointF1)) ?? 0,
    rpcActionSplitF1: avg(results.map((r) => r.metrics.rpcActionSplitF1)) ?? 0,
    callableReadinessRate: avg(results.map((r) => r.metrics.callableReadinessRate)) ?? 0,
    hiddenTokenCaptureRate: avg(results.map((r) => r.metrics.hiddenTokenCaptureRate)) ?? 0,
    dictBindingRate: avg(results.map((r) => r.metrics.dictBindingRate)) ?? 0,
    taxonomy,
    cases: results
  };
}

export async function runL1OaFrontierBench({ split = 'all' } = {}) {
  const out = {};
  if (split === 'all' || split === 'dev') {
    out.dev = summarizeOaSplit(OA_DEV_CASES.map(runSingleOaCase));
  }
  if (split === 'all' || split === 'heldout') {
    out.lockbox = summarizeOaSplit(OA_LOCKBOX_CASES.map(runSingleOaCase));
  }
  return out;
}
