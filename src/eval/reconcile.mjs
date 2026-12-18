import { canonicalEndpointKey, isMutatingSafety, normalizePermissionKey } from '../ir/schema.mjs';

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

function f1Score(p, r) {
  return p + r === 0 ? 0 : round3((2 * p * r) / (p + r));
}

function resolveCapHost(cap, defaultOrigin = '') {
  if (cap?.host) return String(cap.host).toLowerCase();
  if (cap?.origin && defaultOrigin && cap.origin !== defaultOrigin) {
    try {
      return new URL(cap.origin).host.toLowerCase();
    } catch {
      return '';
    }
  }
  return '';
}

/**
 * Reconcile a compiled WebGraft Capability Graph IR against a closed-world ground-truth
 * manifest to objectively measure endpoint precision/recall/F1, unresolved accounting,
 * safety accuracy & fail-open safety false negatives, parameter schema field F1 & required
 * flag accuracy, permission-gate precision/recall/F1, and base URL coverage.
 *
 * @param {any} ir
 * @param {any} groundTruth
 * @param {{ closedWorld?: boolean }} [options]
 */
export function reconcileIrAgainstGroundTruth(ir, groundTruth, options = {}) {
  const closedWorld = options.closedWorld !== false;
  const caps = ir?.capabilities || [];
  const unresolved = ir?.unresolved || [];
  const defaultOrigin = ir?.target?.baseUrl || '';

  const capKeyOf = (c) =>
    c.canonicalKey || canonicalEndpointKey(c.method, c.pathTemplate, c.operationName || '', resolveCapHost(c, defaultOrigin));
  const capByKey = new Map(caps.map((c) => [capKeyOf(c), c]));

  const expected = groundTruth.expectedEndpoints || [];
  const expectedUnresolved = groundTruth.expectedUnresolved || [];
  const forbiddenNoise = new Set(groundTruth.forbiddenNoisePaths || []);
  const expectedBaseUrls = groundTruth.expectedApiBaseUrls || [];
  const expectedPermissionGates = Array.isArray(groundTruth.expectedPermissionGates)
    ? [...new Set(groundTruth.expectedPermissionGates.map((c) => String(c || '').trim()).filter(Boolean))]
    : null;

  const expectedCapKeys = new Set();
  const matchedEndpoints = [];
  const missingEndpoints = [];
  const safetyMismatches = [];
  const safetyFalseNegatives = [];
  const conflictMismatches = [];
  const paramMismatches = [];

  let schemaFieldTp = 0;
  let schemaFieldFp = 0;
  let schemaFieldFn = 0;
  let requiredChecked = 0;
  let requiredCorrect = 0;
  let typeChecked = 0;
  let typeCorrect = 0;

  for (const exp of expected) {
    const expHost = exp.host ? String(exp.host).toLowerCase() : '';
    const key = canonicalEndpointKey(exp.method, exp.path, exp.operationName || '', expHost);
    expectedCapKeys.add(key);
    const found = capByKey.get(key);
    if (!found) {
      missingEndpoints.push(exp);
      continue;
    }
    matchedEndpoints.push({ expected: exp, actual: found });

    if (exp.safety && found.safety !== exp.safety) {
      const mismatch = {
        endpoint: `${exp.method} ${exp.path}${exp.operationName ? `#${exp.operationName}` : ''}`,
        expected: exp.safety,
        actual: found.safety,
        evidence: found.safetyEvidence
      };
      safetyMismatches.push(mismatch);
      if (isMutatingSafety(exp.safety) && !isMutatingSafety(found.safety)) {
        safetyFalseNegatives.push(mismatch);
      }
    }

    if (typeof exp.safetyConflict === 'boolean' && Boolean(found.safetyConflict) !== exp.safetyConflict) {
      conflictMismatches.push({
        endpoint: `${exp.method} ${exp.path}`,
        expectedConflict: exp.safetyConflict,
        actualConflict: Boolean(found.safetyConflict)
      });
    }

    // Legacy presence checks (backward-compatible)
    for (const qp of exp.requiredQueryParams || []) {
      if (!(qp in (found.queryParams || {}))) {
        paramMismatches.push({ endpoint: `${exp.method} ${exp.path}`, location: 'query', missingParam: qp });
      }
    }
    for (const bp of exp.requiredBodyParams || []) {
      if (!(bp in (found.bodyParams || {}))) {
        paramMismatches.push({ endpoint: `${exp.method} ${exp.path}`, location: 'body', missingParam: bp });
      }
    }
    for (const pp of exp.requiredPathParams || []) {
      if (!(pp in (found.pathParams || {}))) {
        paramMismatches.push({ endpoint: `${exp.method} ${exp.path}`, location: 'path', missingParam: pp });
      }
    }

    // Closed-world schema field precision/recall & required-flag accuracy (optional per expected endpoint)
    const checkParamMap = (location, expMap, actualMap) => {
      if (!expMap || typeof expMap !== 'object') return;
      const expKeys = Object.keys(expMap);
      const actKeys = Object.keys(actualMap || {});
      for (const k of expKeys) {
        if (k in (actualMap || {})) {
          schemaFieldTp += 1;
          const expMeta = expMap[k];
          const actMeta = actualMap[k];
          if (expMeta && typeof expMeta === 'object' && typeof expMeta.required === 'boolean') {
            requiredChecked += 1;
            if (Boolean(actMeta?.required) === expMeta.required) {
              requiredCorrect += 1;
            } else {
              paramMismatches.push({
                endpoint: `${exp.method} ${exp.path}`,
                location: `${location}.${k}.required`,
                expected: expMeta.required,
                actual: Boolean(actMeta?.required)
              });
            }
          }
          if (expMeta && typeof expMeta === 'object' && typeof expMeta.type === 'string') {
            typeChecked += 1;
            if (String(actMeta?.type || '') === expMeta.type) {
              typeCorrect += 1;
            } else {
              paramMismatches.push({
                endpoint: `${exp.method} ${exp.path}`,
                location: `${location}.${k}.type`,
                expected: expMeta.type,
                actual: String(actMeta?.type || '')
              });
            }
          }
        } else {
          schemaFieldFn += 1;
          paramMismatches.push({ endpoint: `${exp.method} ${exp.path}`, location, missingParam: k });
        }
      }
      for (const k of actKeys) {
        if (!(k in expMap)) {
          schemaFieldFp += 1;
        }
      }
    };
    checkParamMap('path', exp.expectedPathParams, found.pathParams);
    checkParamMap('query', exp.expectedQueryParams, found.queryParams);
    checkParamMap('body', exp.expectedBodyParams, found.bodyParams);

    if (exp.expectedSchemaCompleteness && found.schemaCompleteness !== exp.expectedSchemaCompleteness) {
      paramMismatches.push({
        endpoint: `${exp.method} ${exp.path}`,
        location: 'schemaCompleteness',
        expected: exp.expectedSchemaCompleteness,
        actual: found.schemaCompleteness
      });
    }
  }

  const matchedUnresolved = [];
  const missingUnresolved = [];
  const matchedUnresolvedIndices = new Set();
  for (const expU of expectedUnresolved) {
    const idx = unresolved.findIndex(
      (u, i) =>
        !matchedUnresolvedIndices.has(i) &&
        u.rawPath === expU.rawPath &&
        (!expU.method || u.method === expU.method) &&
        u.unresolvedPrefix === true
    );
    if (idx === -1) {
      missingUnresolved.push(expU);
      continue;
    }
    matchedUnresolvedIndices.add(idx);
    const foundU = unresolved[idx];
    matchedUnresolved.push({ expected: expU, actual: foundU });
    for (const qp of expU.requiredQueryParams || []) {
      if (!(qp in (foundU.queryParams || {}))) {
        paramMismatches.push({ endpoint: `UNRESOLVED ${expU.rawPath}`, location: 'query', missingParam: qp });
      }
    }
    for (const bp of expU.requiredBodyParams || []) {
      if (!(bp in (foundU.bodyParams || {}))) {
        paramMismatches.push({ endpoint: `UNRESOLVED ${expU.rawPath}`, location: 'body', missingParam: bp });
      }
    }
  }

  // Closed-world false positive accounting:
  // 1) Forbidden noise paths always count as FPs.
  // 2) In closedWorld mode (default), ANY extracted endpoint/unresolved outside ground truth is also an FP!
  const falsePositives = [];
  for (const c of caps) {
    const key = capKeyOf(c);
    if (forbiddenNoise.has(c.pathTemplate)) {
      falsePositives.push({ kind: 'forbidden-noise', source: 'capabilities', method: c.method, path: c.pathTemplate });
    } else if (closedWorld && expected.length > 0 && !expectedCapKeys.has(key)) {
      falsePositives.push({
        kind: 'unexpected-endpoint',
        source: 'capabilities',
        method: c.method,
        path: c.pathTemplate,
        operationName: c.operationName || undefined,
        host: resolveCapHost(c, defaultOrigin) || undefined
      });
    }
  }
  for (let i = 0; i < unresolved.length; i++) {
    const u = unresolved[i];
    if (forbiddenNoise.has(u.rawPath)) {
      falsePositives.push({ kind: 'forbidden-noise', source: 'unresolved', method: u.method, path: u.rawPath });
    } else if (closedWorld && !matchedUnresolvedIndices.has(i)) {
      falsePositives.push({ kind: 'unexpected-unresolved', source: 'unresolved', method: u.method, path: u.rawPath });
    }
  }

  // Permission gate closed-world Precision / Recall / F1 (when expectedPermissionGates is provided)
  let permissionPrecision = null;
  let permissionRecall = null;
  let permissionF1 = null;
  const missingPermissionGates = [];
  const extraPermissionGates = [];
  if (expectedPermissionGates !== null) {
    const extractedUniqueCodes = [
      ...new Set((ir?.permissionGates || []).map((g) => String(g?.code || '').trim()).filter(Boolean))
    ];
    const expExact = new Set(expectedPermissionGates);
    const expNorm = new Set(expectedPermissionGates.map(normalizePermissionKey).filter(Boolean));
    const extExact = new Set(extractedUniqueCodes);
    const extNorm = new Set(extractedUniqueCodes.map(normalizePermissionKey).filter(Boolean));

    let permMatched = 0;
    for (const code of expectedPermissionGates) {
      if (extExact.has(code) || extNorm.has(normalizePermissionKey(code))) {
        permMatched += 1;
      } else {
        missingPermissionGates.push(code);
      }
    }
    for (const code of extractedUniqueCodes) {
      if (!expExact.has(code) && !expNorm.has(normalizePermissionKey(code))) {
        extraPermissionGates.push(code);
      }
    }
    permissionRecall = expectedPermissionGates.length === 0 ? 1 : round3(permMatched / expectedPermissionGates.length);
    permissionPrecision =
      extractedUniqueCodes.length === 0
        ? expectedPermissionGates.length === 0
          ? 1
          : 0
        : round3((extractedUniqueCodes.length - extraPermissionGates.length) / extractedUniqueCodes.length);
    permissionF1 = f1Score(permissionPrecision, permissionRecall);
  }

  const actualBases = new Set(ir?.target?.apiBaseUrls || []);
  const missingBaseUrls = expectedBaseUrls.filter((b) => !actualBases.has(b));

  const totalExpected = expected.length + expectedUnresolved.length;
  const totalExtracted = caps.length + unresolved.length;
  const totalMatched = matchedEndpoints.length + matchedUnresolved.length;
  const recall = totalExpected === 0 ? 1 : round3(totalMatched / totalExpected);
  const safetyAccuracy =
    matchedEndpoints.length === 0
      ? 1
      : round3((matchedEndpoints.length - safetyMismatches.length) / matchedEndpoints.length);
  const precision =
    totalExtracted === 0
      ? totalExpected === 0
        ? 1
        : 0
      : round3(Math.max(0, totalExtracted - falsePositives.length) / totalExtracted);
  const f1 = f1Score(precision, recall);

  const schemaFieldPrecision =
    schemaFieldTp + schemaFieldFp === 0 ? null : round3(schemaFieldTp / (schemaFieldTp + schemaFieldFp));
  const schemaFieldRecall =
    schemaFieldTp + schemaFieldFn === 0 ? null : round3(schemaFieldTp / (schemaFieldTp + schemaFieldFn));
  const schemaFieldF1 =
    schemaFieldPrecision !== null && schemaFieldRecall !== null
      ? f1Score(schemaFieldPrecision, schemaFieldRecall)
      : null;
  const requiredFieldAccuracy = requiredChecked === 0 ? null : round3(requiredCorrect / requiredChecked);
  const paramTypeAccuracy = typeChecked === 0 ? null : round3(typeCorrect / typeChecked);

  return {
    passed:
      missingEndpoints.length === 0 &&
      missingUnresolved.length === 0 &&
      falsePositives.length === 0 &&
      safetyMismatches.length === 0 &&
      conflictMismatches.length === 0 &&
      paramMismatches.length === 0 &&
      missingBaseUrls.length === 0 &&
      missingPermissionGates.length === 0 &&
      extraPermissionGates.length === 0,
    metrics: {
      expectedTotal: totalExpected,
      extractedTotal: totalExtracted,
      matchedTotal: totalMatched,
      recall,
      precision,
      f1,
      safetyAccuracy,
      safetyFalseNegatives: safetyFalseNegatives.length,
      resolvedMatched: matchedEndpoints.length,
      unresolvedMatched: matchedUnresolved.length,
      falsePositiveCount: falsePositives.length,
      schemaFieldPrecision,
      schemaFieldRecall,
      schemaFieldF1,
      requiredFieldAccuracy,
      paramTypeAccuracy,
      permissionPrecision,
      permissionRecall,
      permissionF1
    },
    missingEndpoints,
    missingUnresolved,
    falsePositives,
    safetyMismatches,
    safetyFalseNegatives,
    conflictMismatches,
    paramMismatches,
    missingBaseUrls,
    missingPermissionGates,
    extraPermissionGates
  };
}
