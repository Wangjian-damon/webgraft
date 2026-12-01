import { canonicalEndpointKey } from '../ir/schema.mjs';

/**
 * Reconcile a compiled WebGraft Capability Graph IR against a manually maintained
 * ground-truth adapter manifest to objectively measure endpoint recall, precision,
 * unresolved accounting, safety accuracy, conflict recall, and base URL coverage.
 */
export function reconcileIrAgainstGroundTruth(ir, groundTruth) {
  const caps = ir?.capabilities || [];
  const unresolved = ir?.unresolved || [];
  const capByKey = new Map(caps.map((c) => [canonicalEndpointKey(c.method, c.pathTemplate, c.operationName || ''), c]));

  const expected = groundTruth.expectedEndpoints || [];
  const expectedUnresolved = groundTruth.expectedUnresolved || [];
  const forbiddenNoise = new Set(groundTruth.forbiddenNoisePaths || []);
  const expectedBaseUrls = groundTruth.expectedApiBaseUrls || [];

  const matchedEndpoints = [];
  const missingEndpoints = [];
  const safetyMismatches = [];
  const conflictMismatches = [];
  const paramMismatches = [];

  for (const exp of expected) {
    const key = canonicalEndpointKey(exp.method, exp.path);
    const found = capByKey.get(key);
    if (!found) {
      missingEndpoints.push(exp);
      continue;
    }
    matchedEndpoints.push({ expected: exp, actual: found });

    if (exp.safety && found.safety !== exp.safety) {
      safetyMismatches.push({
        endpoint: `${exp.method} ${exp.path}`,
        expected: exp.safety,
        actual: found.safety,
        evidence: found.safetyEvidence
      });
    }

    if (typeof exp.safetyConflict === 'boolean' && Boolean(found.safetyConflict) !== exp.safetyConflict) {
      conflictMismatches.push({
        endpoint: `${exp.method} ${exp.path}`,
        expectedConflict: exp.safetyConflict,
        actualConflict: Boolean(found.safetyConflict)
      });
    }

    for (const bp of exp.requiredBodyParams || []) {
      if (!(bp in (found.bodyParams || {}))) {
        paramMismatches.push({
          endpoint: `${exp.method} ${exp.path}`,
          location: 'body',
          missingParam: bp
        });
      }
    }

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
  for (const expU of expectedUnresolved) {
    const foundU = unresolved.find(
      (u) => u.rawPath === expU.rawPath && (!expU.method || u.method === expU.method) && u.unresolvedPrefix === true
    );
    if (!foundU) {
      missingUnresolved.push(expU);
      continue;
    }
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

  const falsePositives = [];
  for (const c of caps) {
    if (forbiddenNoise.has(c.pathTemplate)) {
      falsePositives.push({ source: 'capabilities', method: c.method, path: c.pathTemplate });
    }
  }
  for (const u of unresolved) {
    if (forbiddenNoise.has(u.rawPath)) {
      falsePositives.push({ source: 'unresolved', method: u.method, path: u.rawPath });
    }
  }

  const actualBases = new Set(ir?.target?.apiBaseUrls || []);
  const missingBaseUrls = expectedBaseUrls.filter((b) => !actualBases.has(b));

  const totalExpected = expected.length + expectedUnresolved.length;
  const totalMatched = matchedEndpoints.length + matchedUnresolved.length;
  const recall = totalExpected === 0 ? 1 : Math.round((totalMatched / totalExpected) * 1000) / 1000;
  const safetyAccuracy =
    matchedEndpoints.length === 0
      ? 1
      : Math.round(((matchedEndpoints.length - safetyMismatches.length) / matchedEndpoints.length) * 1000) / 1000;
  const precision =
    caps.length + unresolved.length === 0
      ? 1
      : Math.round(((caps.length + unresolved.length - falsePositives.length) / (caps.length + unresolved.length)) * 1000) / 1000;

  return {
    passed:
      missingEndpoints.length === 0 &&
      missingUnresolved.length === 0 &&
      falsePositives.length === 0 &&
      safetyMismatches.length === 0 &&
      conflictMismatches.length === 0 &&
      paramMismatches.length === 0 &&
      missingBaseUrls.length === 0,
    metrics: {
      expectedTotal: totalExpected,
      matchedTotal: totalMatched,
      recall,
      precision,
      safetyAccuracy,
      resolvedMatched: matchedEndpoints.length,
      unresolvedMatched: matchedUnresolved.length,
      falsePositiveCount: falsePositives.length
    },
    missingEndpoints,
    missingUnresolved,
    falsePositives,
    safetyMismatches,
    conflictMismatches,
    paramMismatches,
    missingBaseUrls
  };
}
