/**
 * Content-Addressed Per-Chunk Extraction Cache (Memory LRU + Optional Disk Persistence).
 *
 * Keyed strictly by `CACHE_SCHEMA_VERSION + sha256(code)` so:
 *  - Identical JS chunks across self-heal, re-connect, or CI diffs skip redundant AST parsing.
 *  - Content-hashed bundler URLs (Webpack/Vite/Rspack/Umi immutable chunks) can also skip
 *    redundant HTTP downloads during incremental self-heal when `knownChunkHashes` matches.
 *  - ZERO credentials, cookies, tokens, or session data are ever stored in this cache.
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export const CHUNK_CACHE_SCHEMA_VERSION = 'v1-0.8.0';
const MAX_MEMORY_ENTRIES = 512;

/** @type {Map<string, any>} */
const MEMORY_CHUNK_CACHE = new Map();

/**
 * Determine whether a script pathname carries an immutable bundler content hash
 * (e.g. `chunk-a1b2c3d4.js`, `orders-Qp4rS7tU.js`, `p__home.9f8e7d6c.async.js`).
 * Non-hashed entry files like `/app.js`, `/main.js`, `/umi.js` ALWAYS return false.
 * @param {string} pathname
 * @returns {boolean}
 */
export function isContentHashedChunkPath(pathname = '') {
  const base = path.posix.basename(String(pathname || '').split('?')[0]);
  if (!base || !/\.(?:m?js|cjs)$/i.test(base)) return false;
  // Hex hash >= 8 chars: `foo.a1b2c3d4.js`, `chunk-deadbeef.async.js`
  if (/(?:^|[._-])([0-9a-f]{8,})(?:\.(?:async|chunk))?\.(?:m?js|cjs)$/i.test(base)) {
    return true;
  }
  // Vite / Rollup mixed-case base64url hash (8..16 chars containing BOTH digit and letter)
  const viteMatch = base.match(/[-.]([A-Za-z0-9_-]{8,16})\.(?:m?js|cjs)$/);
  if (viteMatch) {
    const h = viteMatch[1];
    if (/[0-9]/.test(h) && /[a-z]/.test(h) && /[A-Z]/.test(h)) {
      return true;
    }
  }
  return false;
}

export function resolveChunkCacheDir(overrideDir = '') {
  if (overrideDir) return path.resolve(overrideDir);
  if (process.env.WEBGRAFT_CHUNK_CACHE_DIR) return path.resolve(process.env.WEBGRAFT_CHUNK_CACHE_DIR);
  const home = process.env.WEBGRAFT_HOME || path.join(os.homedir(), '.webgraft');
  return path.join(path.resolve(home), 'cache', 'chunks', CHUNK_CACHE_SCHEMA_VERSION);
}

function cacheKey(contentHash) {
  return `${CHUNK_CACHE_SCHEMA_VERSION}:${contentHash}`;
}

export function clearChunkExtractionCache() {
  MEMORY_CHUNK_CACHE.clear();
}

/**
 * Retrieve a cached static extraction payload by `sha256(code)`.
 * Returns `null` on miss or schema mismatch.
 * @param {string} contentHash
 * @param {{ cacheDir?: string, useDisk?: boolean }} [opts]
 */
export async function getCachedChunkExtraction(contentHash, { cacheDir = '', useDisk = true } = {}) {
  if (!contentHash || !/^[0-9a-f]{64}$/i.test(contentHash)) return null;
  const key = cacheKey(contentHash);
  const mem = MEMORY_CHUNK_CACHE.get(key);
  if (mem) return mem;

  if (!useDisk) return null;
  const dir = resolveChunkCacheDir(cacheDir);
  const filePath = path.join(dir, `${contentHash}.json`);
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed?.schemaVersion !== CHUNK_CACHE_SCHEMA_VERSION || parsed?.contentHash !== contentHash || !parsed?.extracted) {
      return null;
    }
    if (MEMORY_CHUNK_CACHE.size >= MAX_MEMORY_ENTRIES) {
      const oldest = MEMORY_CHUNK_CACHE.keys().next().value;
      if (oldest) MEMORY_CHUNK_CACHE.delete(oldest);
    }
    MEMORY_CHUNK_CACHE.set(key, parsed);
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Persist a sanitized static extraction payload keyed by `sha256(code)`.
 * Never fails hard if disk cache is read-only.
 * @param {string} contentHash
 * @param {{ extracted: any, chunkImports?: string[], hasRelativeImports?: boolean, hasExports?: boolean }} payload
 * @param {{ cacheDir?: string, useDisk?: boolean }} [opts]
 */
export async function setCachedChunkExtraction(contentHash, payload, { cacheDir = '', useDisk = true } = {}) {
  if (!contentHash || !/^[0-9a-f]{64}$/i.test(contentHash) || !payload?.extracted) return;
  const record = {
    schemaVersion: CHUNK_CACHE_SCHEMA_VERSION,
    contentHash,
    hasRelativeImports: Boolean(payload.hasRelativeImports),
    hasExports: Boolean(payload.hasExports),
    chunkImports: Array.isArray(payload.chunkImports) ? payload.chunkImports : [],
    extracted: payload.extracted
  };
  const key = cacheKey(contentHash);
  if (MEMORY_CHUNK_CACHE.size >= MAX_MEMORY_ENTRIES) {
    const oldest = MEMORY_CHUNK_CACHE.keys().next().value;
    if (oldest) MEMORY_CHUNK_CACHE.delete(oldest);
  }
  MEMORY_CHUNK_CACHE.set(key, record);

  if (!useDisk) return;
  const dir = resolveChunkCacheDir(cacheDir);
  const filePath = path.join(dir, `${contentHash}.json`);
  try {
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    await fs.writeFile(filePath, JSON.stringify(record), { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Non-fatal: read-only filesystem or sandboxed environment still uses memory LRU
  }
}
