export function dedupePermissionGates(gates = []) {
  const seen = new Set();
  const out = [];
  for (const g of gates || []) {
    if (!g || typeof g.code !== 'string' || !g.code.trim()) continue;
    const code = g.code.trim();
    const kind = g.kind || 'call';
    const chunk = g.evidence?.chunk || g.chunk || '';
    const line = g.evidence?.span?.line ?? 0;
    const host = g.host || '';
    const key = `${host}|${code}|${kind}|${g.route || g.element || ''}|${chunk}|${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      code,
      kind,
      route: g.route || undefined,
      element: g.element || undefined,
      callee: g.callee || undefined,
      host: g.host || undefined,
      evidence: {
        chunk: chunk || undefined,
        source: g.evidence?.source || g.source || undefined,
        span: g.evidence?.span || g.span || undefined
      }
    });
  }
  return out.sort((a, b) => a.code.localeCompare(b.code) || String(a.evidence?.chunk || '').localeCompare(String(b.evidence?.chunk || '')));
}

export function normalizePermissionKey(code) {
  return String(code || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '');
}

export function auditPermissionGates(permissionGates = [], expectedCodes = []) {
  const expected = [...new Set((expectedCodes || []).map((c) => String(c || '').trim()).filter(Boolean))];
  if (expected.length === 0) return undefined;
  const byExact = new Map();
  const byNorm = new Map();
  for (const g of permissionGates || []) {
    if (!g?.code) continue;
    if (!byExact.has(g.code)) byExact.set(g.code, []);
    byExact.get(g.code).push(g);
    const norm = normalizePermissionKey(g.code);
    if (norm) {
      if (!byNorm.has(norm)) byNorm.set(norm, []);
      byNorm.get(norm).push(g);
    }
  }
  const matched = [];
  const missed = [];
  let exactMatchedCount = 0;
  let normalizedMatchedCount = 0;
  for (const code of expected) {
    if (byExact.has(code)) {
      const hits = byExact.get(code);
      exactMatchedCount += 1;
      matched.push({
        code,
        matchedCode: code,
        matchType: 'exact',
        sources: [...new Set(hits.map((g) => g.evidence?.source || 'static'))],
        hits: hits.length,
        evidence: hits.slice(0, 3).map((g) => g.evidence)
      });
    } else {
      const norm = normalizePermissionKey(code);
      const normHits = norm ? byNorm.get(norm) : null;
      if (normHits && normHits.length > 0) {
        normalizedMatchedCount += 1;
        const distinctCodes = [...new Set(normHits.map((g) => g.code))];
        matched.push({
          code,
          matchedCode: distinctCodes[0],
          ...(distinctCodes.length > 1 ? { matchedCodes: distinctCodes } : {}),
          matchType: 'normalized',
          sources: [...new Set(normHits.map((g) => g.evidence?.source || 'static'))],
          hits: normHits.length,
          evidence: normHits.slice(0, 3).map((g) => g.evidence)
        });
      } else {
        missed.push(code);
      }
    }
  }
  return {
    expectedCount: expected.length,
    matchedCount: matched.length,
    exactMatchedCount,
    normalizedMatchedCount,
    missedCount: missed.length,
    recall: Number((matched.length / expected.length).toFixed(3)),
    exactRecall: Number((exactMatchedCount / expected.length).toFixed(3)),
    matched,
    missed
  };
}
