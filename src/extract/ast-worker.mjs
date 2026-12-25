/**
 * Built-in `node:worker_threads` AST extraction worker for multi-core parallel compilation
 * of self-contained JS bundles/files (zero external dependencies).
 */

import { parentPort } from 'node:worker_threads';
import { extractFromCode } from './ast-extractor.mjs';

if (parentPort) {
  parentPort.on('message', ({ id, items, defaultEvidenceTag }) => {
    try {
      const results = items.map((item) => ({
        filename: item.filename,
        extracted: extractFromCode(item.code, item.filename, {
          evidenceTag: item.evidenceTag || defaultEvidenceTag || 'bundle',
          skipChunkDiscovery: Boolean(item.skipChunkDiscovery)
        })
      }));
      parentPort.postMessage({ id, ok: true, results });
    } catch (err) {
      parentPort.postMessage({ id, ok: false, error: err?.message || String(err) });
    }
  });
}
