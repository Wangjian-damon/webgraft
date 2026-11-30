/**
 * Compare two Capability Graph IR snapshots (e.g. before vs after a portal release)
 * to highlight added, removed, moved/renamed endpoints, and safety-tier changes.
 */
export function diffCapabilityGraphs(oldIr, newIr) {
  const oldByKey = new Map((oldIr.capabilities || []).map((c) => [c.canonicalKey, c]));
  const newByKey = new Map((newIr.capabilities || []).map((c) => [c.canonicalKey, c]));
  const oldById = new Map((oldIr.capabilities || []).map((c) => [c.id, c]));
  const newById = new Map((newIr.capabilities || []).map((c) => [c.id, c]));

  const added = [];
  const removed = [];
  const moved = [];
  const safetyChanged = [];

  for (const [key, oldCap] of oldByKey.entries()) {
    if (newByKey.has(key)) {
      const nextCap = newByKey.get(key);
      if (oldCap.safety !== nextCap.safety) {
        safetyChanged.push({ id: oldCap.id, from: oldCap.safety, to: nextCap.safety });
      }
      continue;
    }
    // Check if the same logical capability moved paths (same id or symbolName)
    const byId = newById.get(oldCap.id);
    const bySymbol = oldCap.symbolName
      ? (newIr.capabilities || []).find(
          (c) => c.symbolName === oldCap.symbolName && c.method === oldCap.method && !oldByKey.has(c.canonicalKey)
        )
      : null;
    const match = byId && !oldByKey.has(byId.canonicalKey) ? byId : bySymbol;
    if (match) {
      moved.push({
        id: oldCap.id,
        method: oldCap.method,
        oldPath: oldCap.pathTemplate,
        newPath: match.pathTemplate
      });
    } else {
      removed.push({ id: oldCap.id, method: oldCap.method, path: oldCap.pathTemplate, safety: oldCap.safety });
    }
  }

  const movedNewKeys = new Set(
    moved.map((m) => (newIr.capabilities || []).find((c) => c.pathTemplate === m.newPath && c.method === m.method)?.canonicalKey)
  );
  for (const [key, newCap] of newByKey.entries()) {
    if (!oldByKey.has(key) && !movedNewKeys.has(key)) {
      added.push({ id: newCap.id, method: newCap.method, path: newCap.pathTemplate, safety: newCap.safety });
    }
  }

  return {
    bundleHashChanged: (oldIr.target?.bundleHash || '') !== (newIr.target?.bundleHash || ''),
    summary: {
      oldTotal: (oldIr.capabilities || []).length,
      newTotal: (newIr.capabilities || []).length,
      added: added.length,
      removed: removed.length,
      moved: moved.length,
      safetyChanged: safetyChanged.length
    },
    added,
    removed,
    moved,
    safetyChanged
  };
}
