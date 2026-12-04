/**
 * Compare two Capability Graph IR snapshots (e.g. before vs after a portal release or incremental harvest)
 * to explain every added, removed, moved/renamed capability, evidenceTier/safety transition,
 * unresolved queue resolution, permissionGate delta, and runManifest chunk diff.
 */
export function diffCapabilityGraphs(oldIr, newIr) {
  const oldCaps = oldIr?.capabilities || [];
  const newCaps = newIr?.capabilities || [];
  const capKey = (c) => c.canonicalKey || `${c.host ? `${c.host}|` : ''}${c.method} ${c.pathTemplate}${c.operationName ? `#${c.operationName}` : ''}`;
  const oldByKey = new Map(oldCaps.map((c) => [capKey(c), c]));
  const newByKey = new Map(newCaps.map((c) => [capKey(c), c]));
  const oldById = new Map(oldCaps.map((c) => [c.id, c]));
  const newById = new Map(newCaps.map((c) => [c.id, c]));

  const oldManifest = oldIr?.runManifest || {};
  const newManifest = newIr?.runManifest || {};
  const oldChunks = oldManifest.chunkHashes || {};
  const newChunks = newManifest.chunkHashes || {};
  const chunksAdded = Object.keys(newChunks).filter((k) => !(k in oldChunks)).sort();
  const chunksRemoved = Object.keys(oldChunks).filter((k) => !(k in newChunks)).sort();
  const chunksChanged = Object.keys(newChunks)
    .filter((k) => k in oldChunks && oldChunks[k] !== newChunks[k])
    .sort();
  const oldHosts = new Set((oldManifest.hosts || []).map((h) => h.host || h.url));
  const newHosts = new Set((newManifest.hosts || []).map((h) => h.host || h.url));
  const hostsAdded = [...newHosts].filter((h) => !oldHosts.has(h));

  const matchesChunkList = (sources = [], chunkKeys = []) =>
    (sources || []).some((src) =>
      chunkKeys.some((ck) => ck === src || ck.endsWith(`/${src}`))
    );

  const added = [];
  const removed = [];
  const moved = [];
  const matchedMovedNewKeys = new Set();
  const safetyChanged = [];
  const evidenceTierChanged = [];

  for (const [key, oldCap] of oldByKey.entries()) {
    if (newByKey.has(key)) {
      const nextCap = newByKey.get(key);
      if (oldCap.safety !== nextCap.safety) {
        safetyChanged.push({
          id: oldCap.id,
          method: oldCap.method,
          path: oldCap.pathTemplate,
          from: oldCap.safety,
          to: nextCap.safety
        });
      }
      if ((oldCap.evidenceTier || 'discovered') !== (nextCap.evidenceTier || 'discovered')) {
        evidenceTierChanged.push({
          id: oldCap.id,
          method: oldCap.method,
          path: oldCap.pathTemplate,
          from: oldCap.evidenceTier || 'discovered',
          to: nextCap.evidenceTier || 'discovered'
        });
      }
      continue;
    }
    // Check if the same logical capability moved paths (same id or symbolName + method + operationName)
    const byId = newById.get(oldCap.id);
    const bySymbol = oldCap.symbolName
      ? newCaps.find(
          (c) =>
            c.symbolName === oldCap.symbolName &&
            c.method === oldCap.method &&
            (c.operationName || '') === (oldCap.operationName || '') &&
            !oldByKey.has(capKey(c)) &&
            !matchedMovedNewKeys.has(capKey(c))
        )
      : null;
    const match =
      byId && !oldByKey.has(capKey(byId)) && !matchedMovedNewKeys.has(capKey(byId)) ? byId : bySymbol;
    if (match) {
      matchedMovedNewKeys.add(capKey(match));
      moved.push({
        id: oldCap.id,
        method: oldCap.method,
        oldPath: oldCap.pathTemplate,
        newPath: match.pathTemplate,
        reason: 'path-renamed-or-versioned'
      });
    } else {
      const removedByChunk = matchesChunkList(oldCap.sources, chunksRemoved);
      const changedByChunk = matchesChunkList(oldCap.sources, chunksChanged);
      removed.push({
        id: oldCap.id,
        method: oldCap.method,
        path: oldCap.pathTemplate,
        safety: oldCap.safety,
        evidenceTier: oldCap.evidenceTier || 'discovered',
        reason: removedByChunk ? 'source-chunk-removed' : changedByChunk ? 'source-chunk-changed' : 'absent-in-new-scan'
      });
    }
  }

  for (const [key, newCap] of newByKey.entries()) {
    if (!oldByKey.has(key) && !matchedMovedNewKeys.has(key)) {
      let reason = 'newly-discovered-in-bundle';
      if (newCap.resolvedFromUnresolved) reason = 'resolved-from-unresolved';
      else if ((newCap.evidence || []).includes('har')) reason = 'imported-from-har';
      else if ((newCap.evidence || []).includes('runtime')) reason = 'captured-in-runtime';
      else if (newCap.host && hostsAdded.includes(newCap.host)) reason = `new-host:${newCap.host}`;
      else if (matchesChunkList(newCap.sources, chunksAdded)) reason = 'new-chunk';
      else if (matchesChunkList(newCap.sources, chunksChanged)) reason = 'chunk-changed';
      added.push({
        id: newCap.id,
        method: newCap.method,
        path: newCap.pathTemplate,
        safety: newCap.safety,
        evidenceTier: newCap.evidenceTier || 'discovered',
        systemKeyHint: newCap.systemKeyHint || undefined,
        reason
      });
    }
  }

  const oldUnresKeys = new Set((oldIr?.unresolved || []).map((u) => `${u.method} ${u.pathTemplate}`));
  const newUnresKeys = new Set((newIr?.unresolved || []).map((u) => `${u.method} ${u.pathTemplate}`));
  const unresolvedAdded = [...newUnresKeys].filter((k) => !oldUnresKeys.has(k));
  const unresolvedRemoved = [...oldUnresKeys].filter((k) => !newUnresKeys.has(k));

  const oldPermCodes = new Set((oldIr?.permissionGates || []).map((g) => g.code));
  const newPermCodes = new Set((newIr?.permissionGates || []).map((g) => g.code));
  const permissionGatesAdded = [...newPermCodes].filter((c) => !oldPermCodes.has(c)).sort();
  const permissionGatesRemoved = [...oldPermCodes].filter((c) => !newPermCodes.has(c)).sort();

  const oldBundleHash = oldIr?.target?.bundleHash || oldManifest.bundleHash || '';
  const newBundleHash = newIr?.target?.bundleHash || newManifest.bundleHash || '';

  return {
    bundleHashChanged: oldBundleHash !== newBundleHash,
    manifestComparison: {
      oldSchemaVersion: oldIr?.schemaVersion || 'unknown',
      newSchemaVersion: newIr?.schemaVersion || 'unknown',
      oldMode: oldManifest.mode || 'unknown',
      newMode: newManifest.mode || 'unknown',
      oldBundleHash,
      newBundleHash,
      hostsAdded,
      chunksAdded,
      chunksRemoved,
      chunksChanged
    },
    summary: {
      oldTotal: oldCaps.length,
      newTotal: newCaps.length,
      added: added.length,
      removed: removed.length,
      moved: moved.length,
      safetyChanged: safetyChanged.length,
      evidenceTierChanged: evidenceTierChanged.length,
      unresolvedAdded: unresolvedAdded.length,
      unresolvedRemoved: unresolvedRemoved.length,
      permissionGatesAdded: permissionGatesAdded.length,
      permissionGatesRemoved: permissionGatesRemoved.length
    },
    added,
    removed,
    moved,
    safetyChanged,
    evidenceTierChanged,
    unresolvedDelta: {
      added: unresolvedAdded,
      removed: unresolvedRemoved
    },
    permissionGatesDelta: {
      oldCount: oldPermCodes.size,
      newCount: newPermCodes.size,
      addedCodes: permissionGatesAdded,
      removedCodes: permissionGatesRemoved
    }
  };
}
