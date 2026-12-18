import { extractFromModuleGraph } from '../src/extract/module-linker.mjs';
import { isTestOrMockFilename } from '../src/extract/bundle-loader.mjs';
import { extractFromOpenApiSpec } from '../src/extract/openapi-loader.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { reconcileIrAgainstGroundTruth } from '../src/eval/reconcile.mjs';
import { DEV_CASES } from './corpora/dev-cases.mjs';
import { HELDOUT_CASES } from './corpora/heldout-cases.mjs';

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

function avg(arr) {
  const nums = arr.filter((x) => typeof x === 'number' && Number.isFinite(x));
  return nums.length === 0 ? null : round3(nums.reduce((a, b) => a + b, 0) / nums.length);
}

function runSingleL1Case(testCase) {
  const t0 = performance.now();
  const candidates = [];
  const unresolved = [];
  const permissionGates = [];
  const baseUrls = new Set();
  const prefixHints = [];
  const discoveredChunks = new Set();
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;

  const fileEntries = Object.entries(testCase.files || {})
    .filter(([filename]) => !(filename.startsWith('src/') && isTestOrMockFilename(filename)))
    .map(([filename, code]) => ({
      filename,
      code,
      evidenceTag: filename.startsWith('src/') ? 'repo' : 'bundle'
    }));
  for (const { filename, extracted: ext } of extractFromModuleGraph(fileEntries)) {
    candidates.push(...ext.capabilities);
    unresolved.push(...(ext.unresolved || []));
    permissionGates.push(...(ext.permissionGates || []));
    for (const c of ext.chunkImports || []) discoveredChunks.add(c);
    for (const b of ext.baseUrls || []) baseUrls.add(b);
    for (const ph of ext.prefixHints || []) prefixHints.push({ ...ph, sourceFile: filename });
    for (const h of ext.authHints?.detectedHeaders || []) detectedHeaders.add(h);
    for (const k of ext.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(k);
    if (ext.authHints?.usesCredentials) usesCredentials = true;
  }

  if (testCase.openApiSpec) {
    const oa = extractFromOpenApiSpec(testCase.openApiSpec, `${testCase.id}-openapi.json`);
    candidates.push(...oa.capabilities);
    for (const b of oa.baseUrls || []) baseUrls.add(b);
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
  const recon = reconcileIrAgainstGroundTruth(ir, testCase.groundTruth, { closedWorld: true });

  // Chunk discovery recall (when expectedChunkHashes specified)
  let chunkRecall = null;
  const missingChunkHashes = [];
  if (Array.isArray(testCase.expectedChunkHashes) && testCase.expectedChunkHashes.length > 0) {
    const joined = [...discoveredChunks].join('\n');
    let hit = 0;
    for (const h of testCase.expectedChunkHashes) {
      if (joined.includes(h)) hit += 1;
      else missingChunkHashes.push(h);
    }
    chunkRecall = round3(hit / testCase.expectedChunkHashes.length);
  }

  // Classify failures for root-cause taxonomy
  const failures = [];
  if (!contract.ok) {
    for (const e of contract.errors) failures.push({ category: 'contract_violation', caseId: testCase.id, detail: e });
  }
  for (const fn of recon.safetyFalseNegatives) {
    failures.push({
      category: 'safety_false_negative',
      caseId: testCase.id,
      detail: `${fn.endpoint}: expected ${fn.expected}, got ${fn.actual}`
    });
  }
  const fnEndpoints = new Set(recon.safetyFalseNegatives.map((x) => x.endpoint));
  for (const sm of recon.safetyMismatches) {
    if (!fnEndpoints.has(sm.endpoint)) {
      failures.push({
        category: 'safety_overclassification',
        caseId: testCase.id,
        detail: `${sm.endpoint}: expected ${sm.expected}, got ${sm.actual}`
      });
    }
  }
  for (const cm of recon.conflictMismatches) {
    failures.push({
      category: 'safety_conflict_mismatch',
      caseId: testCase.id,
      detail: `${cm.endpoint}: expectedConflict=${cm.expectedConflict}, actual=${cm.actualConflict}`
    });
  }
  for (const mu of recon.missingUnresolved) {
    failures.push({
      category: 'missing_unresolved',
      caseId: testCase.id,
      detail: `${mu.method || 'ANY'} ${mu.rawPath}`
    });
  }
  for (const mb of recon.missingBaseUrls) {
    failures.push({
      category: 'missing_base_url',
      caseId: testCase.id,
      detail: mb
    });
  }
  for (const m of recon.missingEndpoints) {
    failures.push({
      category: 'missing_endpoint',
      caseId: testCase.id,
      detail: `${m.method} ${m.path}${m.operationName ? `#${m.operationName}` : ''}${m.host ? ` @${m.host}` : ''}`
    });
  }
  for (const fp of recon.falsePositives) {
    failures.push({
      category: 'false_positive_endpoint',
      caseId: testCase.id,
      detail: `${fp.kind}: ${fp.method} ${fp.path}`
    });
  }
  for (const pm of recon.paramMismatches) {
    const category =
      pm.location === 'schemaCompleteness'
        ? 'schema_completeness_mismatch'
        : String(pm.location || '').endsWith('.type')
          ? 'param_type_mismatch'
          : 'param_schema_mismatch';
    failures.push({
      category,
      caseId: testCase.id,
      detail: `${pm.endpoint} [${pm.location}] ${pm.missingParam ? `missing:${pm.missingParam}` : `expected:${pm.expected} actual:${pm.actual}`}`
    });
  }
  for (const mp of recon.missingPermissionGates) {
    failures.push({ category: 'missing_permission_gate', caseId: testCase.id, detail: mp });
  }
  for (const ep of recon.extraPermissionGates) {
    failures.push({ category: 'extra_permission_gate', caseId: testCase.id, detail: ep });
  }
  for (const mh of missingChunkHashes) {
    failures.push({ category: 'missing_chunk_hash', caseId: testCase.id, detail: mh });
  }

  return {
    id: testCase.id,
    stack: testCase.stack,
    elapsedMs,
    contractOk: contract.ok,
    contractErrors: contract.errors,
    passed: contract.ok && recon.passed && missingChunkHashes.length === 0,
    metrics: {
      ...recon.metrics,
      chunkRecall
    },
    failures
  };
}

function summarizeSplit(results) {
  const allFailures = results.flatMap((r) => r.failures);
  const taxonomy = {};
  for (const f of allFailures) {
    taxonomy[f.category] = (taxonomy[f.category] || 0) + 1;
  }
  return {
    casesTotal: results.length,
    casesPassed: results.filter((r) => r.passed).length,
    contractErrors: results.reduce((s, r) => s + r.contractErrors.length, 0),
    safetyFalseNegatives: results.reduce((s, r) => s + (r.metrics.safetyFalseNegatives || 0), 0),
    endpointPrecision: avg(results.map((r) => r.metrics.precision)),
    endpointRecall: avg(results.map((r) => r.metrics.recall)),
    endpointF1: avg(results.map((r) => r.metrics.f1)),
    safetyAccuracy: avg(results.map((r) => r.metrics.safetyAccuracy)),
    schemaFieldF1: avg(results.map((r) => r.metrics.schemaFieldF1)),
    requiredFieldAccuracy: avg(results.map((r) => r.metrics.requiredFieldAccuracy)),
    paramTypeAccuracy: avg(results.map((r) => r.metrics.paramTypeAccuracy)),
    permissionPrecision: avg(results.map((r) => r.metrics.permissionPrecision)),
    permissionRecall: avg(results.map((r) => r.metrics.permissionRecall)),
    permissionF1: avg(results.map((r) => r.metrics.permissionF1)),
    chunkRecall: avg(results.map((r) => r.metrics.chunkRecall)),
    taxonomy,
    cases: results
  };
}

export async function runL1CompileBench({ split = 'all' } = {}) {
  const out = {};
  if (split === 'all' || split === 'dev') {
    out.dev = summarizeSplit(DEV_CASES.map(runSingleL1Case));
  }
  if (split === 'all' || split === 'heldout') {
    out.heldout = summarizeSplit(HELDOUT_CASES.map(runSingleL1Case));
  }
  return out;
}
