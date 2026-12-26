import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { parseSync } from 'oxc-parser';
import { extractFromCode, extractChunkImportsFromProgram } from './ast-extractor.mjs';
import { extractFromModuleGraph } from './module-linker.mjs';
import {
  getCachedChunkExtraction,
  isContentHashedChunkPath,
  setCachedChunkExtraction
} from './chunk-cache.mjs';
import { sha256 } from '../ir/schema.mjs';

const AST_WORKER_URL = new URL('./ast-worker.mjs', import.meta.url);
const WORKER_MIN_FILES = 6;
const WORKER_MIN_BYTES = 1_500_000;
const RELATIVE_IMPORT_SCAN_RE = /\b(?:from|import)\s*['"](?:\.\.?\/|@\/|~\/|\/|src\/)/;
const EXPORT_DECL_SCAN_RE = /\bexport(?:\s+(?:default|const|let|var|function|class|async|interface|type|enum|abstract|declare|namespace)|\s*[\{*])/;

/**
 * Extract self-contained JS files in parallel across built-in `node:worker_threads`
 * when workload size justifies multi-core fan-out (>= 6 files and >= 1.5 MB).
 * Cleanly terminates all workers in `finally` so CLI processes never hang.
 * @param {Array<{ filename: string, code: string, evidenceTag?: string, skipChunkDiscovery?: boolean }>} items
 * @param {{ defaultEvidenceTag?: string, maxWorkers?: number, forceParallel?: boolean }} [opts]
 */
export async function extractChunksParallel(items, { defaultEvidenceTag = 'bundle', maxWorkers = 8, forceParallel = false } = {}) {
  if (!Array.isArray(items) || items.length === 0) return [];
  const totalBytes = items.reduce((sum, it) => sum + (typeof it?.code === 'string' ? it.code.length : 0), 0);
  const cpuCount = Math.max(1, os.cpus()?.length || 1);
  const workerCount = Math.min(maxWorkers, Math.max(1, cpuCount - 1), items.length);

  if (workerCount <= 1 || (!forceParallel && (items.length < WORKER_MIN_FILES || totalBytes < WORKER_MIN_BYTES))) {
    return items.map((item) => ({
      filename: item.filename,
      extracted: extractFromCode(item.code, item.filename, {
        evidenceTag: item.evidenceTag || defaultEvidenceTag,
        skipChunkDiscovery: Boolean(item.skipChunkDiscovery)
      })
    }));
  }

  // Balance slices by byte length (LPT greedy bin packing) so one giant bundle never starves other workers
  const indexed = items.map((item, idx) => ({ item, idx, len: item.code.length })).sort((a, b) => b.len - a.len);
  const bins = Array.from({ length: workerCount }, () => ({ load: 0, entries: [] }));
  for (const entry of indexed) {
    let minBin = bins[0];
    for (let i = 1; i < bins.length; i++) {
      if (bins[i].load < minBin.load) minBin = bins[i];
    }
    minBin.entries.push(entry);
    minBin.load += entry.len;
  }

  const workers = [];
  try {
    const out = new Array(items.length);
    await Promise.all(
      bins
        .filter((b) => b.entries.length > 0)
        .map(
          (bin, bIdx) =>
            new Promise((resolve, reject) => {
              const worker = new Worker(AST_WORKER_URL, { execArgv: [] });
              workers.push(worker);
              let settled = false;
              worker.once('message', (msg) => {
                if (settled) return;
                settled = true;
                if (!msg?.ok) {
                  reject(new Error(msg?.error || 'AST worker extraction failed'));
                  return;
                }
                for (let i = 0; i < bin.entries.length; i++) {
                  out[bin.entries[i].idx] = msg.results[i];
                }
                resolve(undefined);
              });
              worker.once('error', (err) => {
                if (settled) return;
                settled = true;
                reject(err);
              });
              worker.once('exit', (code) => {
                if (settled) return;
                settled = true;
                reject(new Error(`AST worker exited prematurely with code ${code}`));
              });
              worker.postMessage({
                id: bIdx,
                defaultEvidenceTag,
                items: bin.entries.map((e) => ({
                  filename: e.item.filename,
                  code: e.item.code,
                  evidenceTag: e.item.evidenceTag || defaultEvidenceTag,
                  skipChunkDiscovery: Boolean(e.item.skipChunkDiscovery)
                }))
              });
            })
        )
    );
    return out;
  } finally {
    await Promise.allSettled(workers.map((w) => w.terminate()));
  }
}

const VENDOR_FILENAME_PATTERN =
  /(^|[/_.-])(vendor|vendors|node_modules|chunk-libs|chunk-elementUI|chunk-vendors|echarts|zrender|antd|ant-design|element-plus|element-ui|lodash|moment|dayjs|monaco|xlsx|pdfjs|codemirror|three|d3|highlight|prism|react-dom|vue\.runtime|vue-router|runtime-dom|runtime-core|shared\.esm-bundler|rolldown-runtime|preload-helper|objectSpread2|objectWithoutProperties|asyncToGenerator|createLucideIcon|pinia|vuex|axios|core-js|babel|polyfill|tinymce|quill|chart\.js|mermaid|katex|lucide|fontawesome|carbon|gtag)([/_.-]|\d|$)/i;

const HIGH_PRIORITY_CHUNK_PATTERN =
  /(^|[/_.-])(app|umi|bootstrap|api|useApi|sdk|client|endpoint|endpoints|service|services|request|http|auth|login|user|users|order|orders|customer|customers|account|admin|system|dashboard|table|list|form|menu|role|dept|profile|settings|article|transaction|core|routes?|src_pages|src_services)([/_.-]|\d|$)/i;

const LOW_PRIORITY_CHUNK_PATTERN =
  /(^|[/_.-])(i18n|locale|locales|lang|icons?|svg|theme|color|datepicker|calendar|defu|inference|merge|css|style|font|emoji|markdown|editor|cropper)([/_.-]|\d|$)/i;

// Strip Vite/GVA build-hash prefixes glued directly onto a lowercase module name (e.g. `087AC4D233B64EB0vue-router.Bk02opT1.js`)
const LEADING_UPPER_HEX_PREFIX_RE = /^[0-9A-F]{12,32}(?=[a-z_])/;

const SOURCE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.vue']);

const TEST_OR_MOCK_PATH_RE =
  /(?:^|\/)(?:__tests__|__mocks__|cypress|playwright)(?:\/|$)|\.(?:test|spec|stories)\.[a-z]+$/i;

const BLOCKED_ASSET_CDN_HOST_RE =
  /(^|\.)(google-analytics\.com|googletagmanager\.com|googlesyndication\.com|doubleclick\.net|sentry\.io|sentry-cdn\.com|datadoghq\.com|datadoghq-browser-agent\.com|segment\.io|segment\.com|mixpanel\.com|amplitude\.com|hotjar\.com|clarity\.ms|cdn\.jsdelivr\.net|unpkg\.com|unpkg\.byted-static\.com|cdnjs\.cloudflare\.com|esm\.sh|skypack\.dev|dubcdn\.com|framer\.com|framerusercontent\.com|hm\.baidu\.com|cnzz\.com|cloudflareinsights\.com|recaptcha\.net|hcaptcha\.com|js\.stripe\.com|intercom\.io|intercomcdn\.com|zendesk\.com|crisp\.chat)$/i;

const BLOCKED_ASSET_PATH_RE =
  /(^|\/)(collect-autotrack|autotrack|analytics|telemetry|gtag|gtm|pixel|beacon|sentry|rum|datadog|clarity|hotjar|matomo|plausible)(\.|\/|$)/i;

const SAFE_CROSS_ORIGIN_STATIC_HEADERS = new Set(['user-agent', 'accept', 'accept-language']);

function isBlockedThirdPartyAssetUrl(parsedUrl) {
  if (!parsedUrl) return true;
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') return true;
  if (BLOCKED_ASSET_CDN_HOST_RE.test(parsedUrl.hostname)) return true;
  if (BLOCKED_ASSET_PATH_RE.test(parsedUrl.pathname)) return true;
  return false;
}

function buildCrossOriginStaticHeaders(headers = {}) {
  const safe = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (SAFE_CROSS_ORIGIN_STATIC_HEADERS.has(k.toLowerCase())) {
      safe[k] = v;
    }
  }
  return safe;
}

export function isVendorFilename(filePath) {
  const base = path.basename(filePath);
  const norm = base.replace(LEADING_UPPER_HEX_PREFIX_RE, '');
  return VENDOR_FILENAME_PATTERN.test(base) || (norm !== base && VENDOR_FILENAME_PATTERN.test(norm));
}

export function isTestOrMockFilename(filePath) {
  const norm = String(filePath || '').replace(/\\/g, '/');
  return TEST_OR_MOCK_PATH_RE.test(norm);
}

export function chunkPriorityScore(urlOrPath) {
  const base = path.basename(urlOrPath);
  const norm = base.replace(LEADING_UPPER_HEX_PREFIX_RE, '');
  if (HIGH_PRIORITY_CHUNK_PATTERN.test(base) || (norm !== base && HIGH_PRIORITY_CHUNK_PATTERN.test(norm))) return 100;
  if (/^_[0-9a-f]+\.[0-9a-f]+\.async\.js$/i.test(base)) return 60;
  if (/^chunk-[0-9a-f]+\.[0-9a-f]+\.js$/i.test(base)) return 55;
  if (LOW_PRIORITY_CHUNK_PATTERN.test(base) || (norm !== base && LOW_PRIORITY_CHUNK_PATTERN.test(norm))) return 2;
  return 10;
}

/**
 * Recursively analyze a local directory (either compiled dist/ bundles or --repo source tree).
 */
export async function analyzeLocalDirectory(dirPath, options = {}) {
  const root = path.resolve(dirPath);
  const evidenceTag = options.evidenceTag || 'bundle';
  const maxFileBytes = options.maxFileBytes ?? 4 * 1024 * 1024;
  const maxFiles = options.maxFiles ?? 400;

  const files = [];
  async function walk(dir) {
    if (files.length >= maxFiles) return;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) break;
      if (
        entry.name === 'node_modules' ||
        entry.name === '.git' ||
        entry.name === '.webgraft' ||
        entry.name === 'coverage'
      ) {
        continue;
      }
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (evidenceTag === 'repo' && !options.includeTests && /^(?:__tests__|__mocks__|cypress|playwright)$/i.test(entry.name)) {
          continue;
        }
        await walk(abs);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!SOURCE_EXTS.has(ext)) continue;
        if (evidenceTag === 'bundle' && isVendorFilename(entry.name)) continue;
        if (evidenceTag === 'repo' && !options.includeTests && isTestOrMockFilename(entry.name)) continue;
        files.push(abs);
      }
    }
  }

  await walk(root);
  files.sort();

  const capabilities = [];
  const unresolved = [];
  const permissionGates = [];
  const routes = new Set();
  const baseUrls = new Set();
  const prefixHints = [];
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;
  const hashParts = [];
  const chunkHashes = {};
  let analyzedFiles = 0;
  let skippedLarge = 0;

  const fileEntries = [];
  const readConcurrency = 32;
  const rawReads = new Array(files.length);
  let readCursor = 0;
  await Promise.all(
    Array.from({ length: Math.min(readConcurrency, Math.max(1, files.length)) }, async () => {
      while (true) {
        const idx = readCursor++;
        if (idx >= files.length) return;
        const abs = files[idx];
        const stat = await fs.stat(abs);
        if (stat.size > maxFileBytes) {
          rawReads[idx] = { skipped: true };
          continue;
        }
        const rel = path.relative(root, abs).split(path.sep).join('/');
        const code = await fs.readFile(abs, 'utf8');
        rawReads[idx] = { skipped: false, rel, code, hash: sha256(code) };
      }
    })
  );
  for (const item of rawReads) {
    if (!item || item.skipped) {
      if (item?.skipped) skippedLarge += 1;
      continue;
    }
    hashParts.push(`${item.rel}:${item.hash}`);
    chunkHashes[item.rel] = item.hash;
    fileEntries.push({ filename: item.rel, code: item.code, evidenceTag });
    analyzedFiles += 1;
  }

  // Partition self-contained compiled JS bundles (no cross-file imports/exports, no TS/JSX/Vue)
  // for multi-core extraction; files participating in ESM/TS linking stay in extractFromModuleGraph.
  const hasAmbientTs = fileEntries.some((f) => f.filename.endsWith('.d.ts'));
  const parallelCandidates = [];
  const graphCandidates = [];
  for (const entry of fileEntries) {
    const ext = path.extname(entry.filename).toLowerCase();
    const isPlainJs = ext === '.js' || ext === '.mjs' || ext === '.cjs';
    if (
      !hasAmbientTs &&
      isPlainJs &&
      !RELATIVE_IMPORT_SCAN_RE.test(entry.code) &&
      !EXPORT_DECL_SCAN_RE.test(entry.code)
    ) {
      parallelCandidates.push(entry);
    } else {
      graphCandidates.push(entry);
    }
  }

  const extractedResults = [
    ...(parallelCandidates.length > 0
      ? await extractChunksParallel(parallelCandidates, { defaultEvidenceTag: evidenceTag })
      : []),
    ...(graphCandidates.length > 0 ? extractFromModuleGraph(graphCandidates, { defaultEvidenceTag: evidenceTag }) : [])
  ];

  for (const { filename: rel, extracted: res } of extractedResults) {
    capabilities.push(...res.capabilities);
    unresolved.push(...(res.unresolved || []));
    permissionGates.push(...(res.permissionGates || []));
    for (const r of res.routes) routes.add(r);
    for (const b of res.baseUrls) baseUrls.add(b);
    for (const ph of res.prefixHints || []) prefixHints.push({ ...ph, sourceFile: rel });
    for (const h of res.authHints?.detectedHeaders || []) detectedHeaders.add(h);
    for (const tk of res.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(tk);
    if (res.authHints?.usesCredentials) usesCredentials = true;
  }

  return {
    capabilities,
    unresolved,
    permissionGates,
    routes: [...routes],
    baseUrls: [...baseUrls],
    prefixHints,
    staticAuthHints: {
      detectedHeaders: [...detectedHeaders],
      usesCredentials,
      detectedTokenKeys: [...detectedTokenKeys]
    },
    bundleHash: sha256(hashParts.join('\n')),
    chunkHashes,
    chunkCount: analyzedFiles,
    skippedLarge
  };
}

function extractScriptUrlsFromHtml(html, pageUrl) {
  const urls = new Set();
  const patterns = [
    /<script\b[^>]*\bsrc=(?:["']([^"']+)["']|([^\s>]+))/gi,
    /<link\b[^>]*\brel=(?:["'](?:modulepreload|preload)["']|(?:modulepreload|preload))[^>]*\bhref=(?:["']([^"']+\.(?:js|mjs)[^"']*)["']|([^\s>]+\.(?:js|mjs)[^\s>]*))/gi,
    /<link\b[^>]*\bhref=(?:["']([^"']+\.(?:js|mjs)[^"']*)["']|([^\s>]+\.(?:js|mjs)[^\s>]*))[^>]*\brel=(?:["'](?:modulepreload|preload)["']|(?:modulepreload|preload))/gi
  ];
  for (const regex of patterns) {
    let m;
    while ((m = regex.exec(html)) !== null) {
      const raw = (m[1] || m[2] || '').trim();
      if (!raw) continue;
      try {
        urls.add(new URL(raw, pageUrl).toString());
      } catch {
        // ignore
      }
    }
  }
  return [...urls];
}

function extractInlineScriptsFromHtml(html) {
  const scripts = [];
  const regex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = regex.exec(html)) !== null) {
    const attrs = m[1] || '';
    if (/\bsrc\s*=/i.test(attrs)) continue;
    if (/\btype\s*=\s*["']?(?:application\/ld\+json|application\/json|text\/template)/i.test(attrs)) continue;
    const body = (m[2] || '').trim();
    if (body.length > 20) scripts.push(body);
  }
  return scripts;
}

/**
 * Fetch HTML + inline Webpack runtime scripts + entry JS bundles + discovered lazy chunks
 * concurrently using bounded parallelism, and analyze them via oxc-parser.
 */
export async function analyzeLiveUrl(targetUrl, options = {}) {
  const maxChunks = options.maxChunks ?? 100;
  const concurrency = options.concurrency ?? 16;
  const maxChunkBytes = options.maxChunkBytes ?? 4 * 1024 * 1024;
  const useChunkCache = options.useChunkCache !== false;
  const cacheOpts = { cacheDir: options.cacheDir || '', useDisk: options.useDiskCache !== false };
  const knownChunkHashes = options.knownChunkHashes && typeof options.knownChunkHashes === 'object' ? options.knownChunkHashes : null;
  const headers = {
    'user-agent': 'webgraft/0.8 (+authorized-analyzer)',
    ...(options.headers || {})
  };

  const htmlRes = await fetch(targetUrl, {
    headers,
    redirect: 'follow',
    signal: AbortSignal.timeout(options.timeoutMs ?? 12000)
  });
  if (!htmlRes.ok) {
    throw new Error(`Failed to fetch target HTML (${htmlRes.status}): ${targetUrl}`);
  }
  const finalPageUrl = htmlRes.url || targetUrl;
  // Derive pageOrigin from POST-REDIRECT finalPageUrl so http->https or host redirects don't drop 100% of scripts!
  const pageOrigin = new URL(finalPageUrl).origin;
  const html = await htmlRes.text();

  const queue = extractScriptUrlsFromHtml(html, finalPageUrl);
  // First-party static asset CDN origins explicitly referenced by entry HTML <script>/<link modulepreload>
  // (e.g. grafana-assets.grafana.net, lf-cdn-tos.bytescm.com) are allowed for ZERO-AUTH static JS fetch
  // unless caller explicitly opted out with `allowCrossOrigin: false`.
  const allowFirstPartyAssetCdns = options.allowCrossOrigin !== false;
  const trustedAssetOrigins = new Set([pageOrigin]);
  if (allowFirstPartyAssetCdns) {
    for (const entryScriptUrl of queue) {
      try {
        const u = new URL(entryScriptUrl);
        if (u.origin !== pageOrigin && !isBlockedThirdPartyAssetUrl(u) && !isVendorFilename(u.pathname)) {
          trustedAssetOrigins.add(u.origin);
        }
      } catch {
        // ignore
      }
    }
  }
  const isAllowedScriptUrl = (parsedUrl) => {
    if (!parsedUrl || (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:')) return false;
    if (parsedUrl.origin === pageOrigin) return true;
    if (isBlockedThirdPartyAssetUrl(parsedUrl)) return false;
    if (options.allowCrossOrigin === true) return true;
    if (options.allowCrossOrigin === false) return false;
    return trustedAssetOrigins.has(parsedUrl.origin);
  };
  const crossOriginHeaders = buildCrossOriginStaticHeaders(headers);
  const visited = new Set();
  const capabilities = [];
  const unresolved = [];
  const permissionGates = [];
  const routes = new Set();
  const baseUrls = new Set();
  const prefixHints = [];
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;
  const hashParts = [];
  const chunkHashes = {};
  const analyzedUrls = [];
  const fetchedChunks = [];
  const cachedExtractions = [];
  let skippedVendor = 0;
  let cacheHits = 0;
  let httpSkippedCacheHits = 0;

  const enqueueDiscoveredChunks = (relChunks, baseForRelFallback) => {
    let fallbackOrigin = pageOrigin;
    try {
      fallbackOrigin = new URL(baseForRelFallback).origin;
    } catch {
      // ignore
    }
    const isFromAssetCdn = fallbackOrigin !== pageOrigin;
    for (const relChunk of relChunks || []) {
      try {
        const useScriptDir =
          relChunk.startsWith('./') ||
          relChunk.startsWith('../') ||
          (isFromAssetCdn && !relChunk.startsWith('/') && !/^https?:\/\//i.test(relChunk));
        const baseForRel = useScriptDir ? baseForRelFallback : finalPageUrl;
        const nextUrl = new URL(relChunk, baseForRel).toString();
        if (!visited.has(nextUrl)) queue.push(nextUrl);
      } catch {
        // ignore
      }
    }
  };

  // Analyze inline <script> blocks in index.html (catches Webpack 4 / Vue CLI / RuoYi inline chunk hash maps!)
  const inlineScripts = extractInlineScriptsFromHtml(html);
  for (let i = 0; i < inlineScripts.length; i++) {
    const inlineName = `inline-script-${i}.js`;
    const inlineHash = sha256(inlineScripts[i]);
    hashParts.push(`${inlineName}:${inlineHash}`);
    chunkHashes[inlineName] = inlineHash;
    let inlineProgram = null;
    try {
      inlineProgram = parseSync(inlineName, inlineScripts[i], { sourceType: 'unambiguous' }).program;
    } catch {
      inlineProgram = null;
    }
    const inlineImports = extractChunkImportsFromProgram(inlineProgram);
    fetchedChunks.push({
      filename: inlineName,
      code: inlineScripts[i],
      parsedProgram: inlineProgram,
      evidenceTag: 'bundle',
      skipChunkDiscovery: true,
      contentHash: inlineHash,
      hasRelImports: RELATIVE_IMPORT_SCAN_RE.test(inlineScripts[i]),
      hasExports: EXPORT_DECL_SCAN_RE.test(inlineScripts[i]),
      discoveredImports: inlineImports
    });
    enqueueDiscoveredChunks(inlineImports, finalPageUrl);
  }

  async function processChunkUrl(scriptUrl) {
    let parsedScript;
    try {
      parsedScript = new URL(scriptUrl);
    } catch {
      return;
    }
    if (!isAllowedScriptUrl(parsedScript)) return;
    if (isVendorFilename(parsedScript.pathname)) {
      skippedVendor += 1;
      return;
    }

    const shortName = parsedScript.pathname.replace(/^\/+/, '') || 'entry.js';

    // Content-Addressed Incremental Skip: for immutable content-hashed bundler chunks (with no query
    // cache-buster) whose exact hash was already compiled & cached as standalone, skip BOTH HTTP & AST!
    if (useChunkCache && knownChunkHashes && !parsedScript.search && isContentHashedChunkPath(parsedScript.pathname)) {
      const knownHash = knownChunkHashes[shortName] || knownChunkHashes[`${parsedScript.host}/${shortName}`];
      if (knownHash) {
        const cached = await getCachedChunkExtraction(knownHash, cacheOpts);
        if (cached && !cached.hasRelativeImports && !cached.hasExports) {
          hashParts.push(`${shortName}:${knownHash}`);
          chunkHashes[shortName] = knownHash;
          analyzedUrls.push(scriptUrl);
          cachedExtractions.push({ filename: shortName, extracted: cached.extracted });
          cacheHits += 1;
          httpSkippedCacheHits += 1;
          enqueueDiscoveredChunks(cached.chunkImports, scriptUrl);
          return;
        }
      }
    }

    let res;
    let currentUrl = scriptUrl;
    let currentParsed = parsedScript;
    try {
      const timeoutMs = options.chunkTimeoutMs ?? options.timeoutMs ?? 8000;
      for (let hop = 0; hop <= 5; hop++) {
        const hopHeaders = currentParsed.origin === pageOrigin ? headers : crossOriginHeaders;
        res = await fetch(currentUrl, {
          headers: hopHeaders,
          redirect: 'manual',
          signal: AbortSignal.timeout(timeoutMs)
        });
        if (res.status >= 300 && res.status < 400) {
          res.body?.cancel?.().catch(() => {});
          const loc = res.headers.get('location');
          if (!loc || hop === 5) return;
          let nextParsed;
          try {
            nextParsed = new URL(loc, currentUrl);
          } catch {
            return;
          }
          if (!isAllowedScriptUrl(nextParsed) || isVendorFilename(nextParsed.pathname)) return;
          const nextUrlStr = nextParsed.toString();
          if (nextUrlStr !== currentUrl && visited.has(nextUrlStr)) return;
          visited.add(nextUrlStr);
          currentUrl = nextUrlStr;
          currentParsed = nextParsed;
          continue;
        }
        break;
      }
    } catch {
      return;
    }
    if (!res || !res.ok) {
      res?.body?.cancel?.().catch(() => {});
      return;
    }

    const code = await res.text();
    if (Buffer.byteLength(code, 'utf8') > maxChunkBytes) return;

    const finalShortName = currentParsed.pathname.replace(/^\/+/, '') || shortName;
    const chunkHash = sha256(code);
    hashParts.push(`${finalShortName}:${chunkHash}`);
    chunkHashes[finalShortName] = chunkHash;
    analyzedUrls.push(currentUrl);

    let hasRelImports = RELATIVE_IMPORT_SCAN_RE.test(code);
    let hasExports = EXPORT_DECL_SCAN_RE.test(code);

    if (useChunkCache && !hasRelImports && !hasExports) {
      const cached = await getCachedChunkExtraction(chunkHash, cacheOpts);
      if (cached && !cached.hasRelativeImports && !cached.hasExports) {
        cachedExtractions.push({ filename: finalShortName, extracted: cached.extracted });
        cacheHits += 1;
        enqueueDiscoveredChunks(cached.chunkImports, currentUrl);
        return;
      }
    }

    let chunkProgram = null;
    try {
      chunkProgram = parseSync(finalShortName, code, { sourceType: 'unambiguous' }).program;
    } catch {
      chunkProgram = null;
    }
    if (chunkProgram && Array.isArray(chunkProgram.body)) {
      for (const stmt of chunkProgram.body) {
        if (stmt.type === 'ImportDeclaration') hasRelImports = true;
        else if (
          stmt.type === 'ExportNamedDeclaration' ||
          stmt.type === 'ExportDefaultDeclaration' ||
          stmt.type === 'ExportAllDeclaration'
        ) {
          hasExports = true;
        }
      }
    }
    const discoveredImports = extractChunkImportsFromProgram(chunkProgram);
    fetchedChunks.push({
      filename: finalShortName,
      code,
      parsedProgram: chunkProgram,
      evidenceTag: 'bundle',
      skipChunkDiscovery: true,
      contentHash: chunkHash,
      hasRelImports,
      hasExports,
      discoveredImports
    });
    enqueueDiscoveredChunks(discoveredImports, currentUrl);
  }

  // Continuous work-stealing worker pool (eliminates head-of-line wave-barrier blocking!)
  let inFlight = 0;
  const popNextEligibleUrl = () => {
    if (analyzedUrls.length + inFlight >= maxChunks || queue.length === 0) return null;
    if (queue.length > 1) {
      queue.sort((a, b) => chunkPriorityScore(b) - chunkPriorityScore(a));
    }
    while (queue.length > 0 && analyzedUrls.length + inFlight < maxChunks) {
      const next = queue.shift();
      if (!next || visited.has(next)) continue;
      visited.add(next);
      try {
        const u = new URL(next);
        if (!isAllowedScriptUrl(u)) continue;
        if (isVendorFilename(u.pathname)) {
          skippedVendor += 1;
          continue;
        }
      } catch {
        continue;
      }
      return next;
    }
    return null;
  };

  await new Promise((resolve) => {
    let settled = false;
    const pump = () => {
      while (inFlight < concurrency) {
        const nextUrl = popNextEligibleUrl();
        if (!nextUrl) break;
        inFlight += 1;
        processChunkUrl(nextUrl)
          .catch(() => {})
          .finally(() => {
            inFlight -= 1;
            pump();
          });
      }
      if (inFlight === 0 && !settled) {
        settled = true;
        resolve(undefined);
      }
    };
    pump();
  });

  // Link & extract across all fetched (uncached) chunks + inline scripts
  const chunkMetaByName = new Map(fetchedChunks.map((c) => [c.filename, c]));
  const freshlyExtracted = extractFromModuleGraph(fetchedChunks, { defaultEvidenceTag: 'bundle' });
  const cacheWrites = [];
  for (const item of freshlyExtracted) {
    const meta = chunkMetaByName.get(item.filename);
    if (useChunkCache && meta?.contentHash && !meta.hasRelImports && !meta.hasExports) {
      cacheWrites.push(
        setCachedChunkExtraction(
          meta.contentHash,
          {
            extracted: item.extracted,
            chunkImports: meta.discoveredImports || [],
            hasRelativeImports: false,
            hasExports: false
          },
          cacheOpts
        )
      );
    }
  }
  if (cacheWrites.length > 0) await Promise.all(cacheWrites);

  const allExtracted = [...cachedExtractions, ...freshlyExtracted];
  for (const { filename: shortName, extracted } of allExtracted) {
    capabilities.push(...extracted.capabilities);
    unresolved.push(...(extracted.unresolved || []));
    permissionGates.push(...(extracted.permissionGates || []));
    for (const r of extracted.routes) routes.add(r);
    for (const b of extracted.baseUrls) baseUrls.add(b);
    for (const ph of extracted.prefixHints || []) prefixHints.push({ ...ph, sourceFile: shortName });
    for (const h of extracted.authHints?.detectedHeaders || []) detectedHeaders.add(h);
    for (const tk of extracted.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(tk);
    if (extracted.authHints?.usesCredentials) usesCredentials = true;
  }

  // Count eligible unvisited chunks truncated by maxChunks ceiling (no silent truncation)
  const truncatedSet = new Set();
  for (const rem of queue) {
    if (!rem || visited.has(rem) || truncatedSet.has(rem)) continue;
    try {
      const u = new URL(rem);
      if (!isAllowedScriptUrl(u)) continue;
      if (isVendorFilename(u.pathname)) continue;
      truncatedSet.add(rem);
    } catch {
      // ignore
    }
  }
  const truncatedChunks = truncatedSet.size;

  hashParts.sort();
  return {
    baseUrl: pageOrigin,
    finalPageUrl,
    capabilities,
    unresolved,
    permissionGates,
    routes: [...routes],
    baseUrls: [...baseUrls],
    prefixHints,
    staticAuthHints: {
      detectedHeaders: [...detectedHeaders],
      usesCredentials,
      detectedTokenKeys: [...detectedTokenKeys]
    },
    bundleHash: sha256(hashParts.join('\n')),
    chunkHashes,
    chunkCount: analyzedUrls.length,
    discoveredChunks: analyzedUrls.length + truncatedChunks,
    cacheHits,
    httpSkippedCacheHits,
    truncatedChunks,
    analyzedUrls,
    skippedVendor
  };
}

/**
 * Scan a multi-host site profile (`hosts: [{ url, role, systemKey }]`), gracefully isolating
 * DNS-unreachable hosts into `hostsManifest` while merging reachable hosts' capabilities,
 * unresolved paths, permissionGates, and chunkHashes under one shared principal/profile.
 */
export async function analyzeSiteProfile(profile, options = {}) {
  const rawHosts = Array.isArray(profile?.hosts) ? profile.hosts : [];
  if (rawHosts.length === 0) {
    throw new Error('Site profile requires a non-empty hosts[] array');
  }

  const capabilities = [];
  const unresolved = [];
  const permissionGates = [];
  const routes = new Set();
  const baseUrls = new Set();
  const prefixHints = [];
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;
  const chunkHashes = {};
  const hashParts = [];
  const hostsManifest = [];
  let totalChunks = 0;
  let primaryBaseUrl = '';

  const defaultTimeoutMs = Number(profile?.timeoutMs ?? options.timeoutMs ?? 12000);
  const defaultRetries = Math.max(0, Math.min(3, Number(profile?.retries ?? options.retries ?? 0) || 0));

  for (const entry of rawHosts) {
    const rawUrl = typeof entry === 'string' ? entry : String(entry?.url || '').trim();
    if (!rawUrl) continue;
    const role = typeof entry === 'object' && entry?.role ? String(entry.role) : hostsManifest.length === 0 ? 'portal' : 'subsystem';
    const explicitSysKey = typeof entry === 'object' && entry?.systemKey ? String(entry.systemKey).trim().toLowerCase() : '';
    const hostTimeoutMs =
      typeof entry === 'object' && entry?.timeoutMs !== undefined ? Number(entry.timeoutMs) : defaultTimeoutMs;
    const hostRetries =
      typeof entry === 'object' && entry?.retries !== undefined
        ? Math.max(0, Math.min(3, Number(entry.retries) || 0))
        : defaultRetries;
    let hostName = rawUrl;
    try {
      hostName = new URL(rawUrl).host;
    } catch {
      // keep raw
    }

    const hostT0 = performance.now();
    let res = null;
    let lastErr = null;
    let attempts = 0;
    for (let attempt = 0; attempt <= hostRetries; attempt++) {
      attempts = attempt + 1;
      try {
        res = await analyzeLiveUrl(rawUrl, {
          ...options,
          timeoutMs: Number.isFinite(hostTimeoutMs) && hostTimeoutMs > 0 ? hostTimeoutMs : 12000,
          allowCrossOrigin: options.allowCrossOrigin ?? true
        });
        lastErr = null;
        break;
      } catch (err) {
        lastErr = err;
      }
    }
    const hostElapsedMs = Math.round(performance.now() - hostT0);

    if (res) {
      if (!primaryBaseUrl || role === 'portal') {
        primaryBaseUrl = res.baseUrl;
      }
      baseUrls.add(res.baseUrl);
      for (const b of res.baseUrls || []) baseUrls.add(b);
      for (const c of res.capabilities || []) {
        capabilities.push({
          ...c,
          origin: c.origin || res.baseUrl,
          systemKeyHint: c.systemKeyHint || explicitSysKey || undefined
        });
      }
      for (const u of res.unresolved || []) {
        unresolved.push({
          ...u,
          origin: u.origin || res.baseUrl,
          systemKeyHint: u.systemKeyHint || explicitSysKey || undefined
        });
      }
      for (const g of res.permissionGates || []) {
        permissionGates.push({ ...g, host: hostName });
      }
      for (const r of res.routes || []) routes.add(r);
      for (const ph of res.prefixHints || []) prefixHints.push({ ...ph, host: hostName });
      for (const h of res.staticAuthHints?.detectedHeaders || []) detectedHeaders.add(h);
      for (const k of res.staticAuthHints?.detectedTokenKeys || []) detectedTokenKeys.add(k);
      if (res.staticAuthHints?.usesCredentials) usesCredentials = true;
      for (const [k, v] of Object.entries(res.chunkHashes || {})) {
        const scopedKey = `${hostName}/${k}`;
        chunkHashes[scopedKey] = v;
        hashParts.push(`${scopedKey}:${v}`);
      }
      totalChunks += res.chunkCount || 0;
      hostsManifest.push({
        host: hostName,
        url: rawUrl,
        origin: res.baseUrl,
        role,
        systemKey: explicitSysKey || undefined,
        status: 'ok',
        elapsedMs: hostElapsedMs,
        ...(attempts > 1 ? { attempts } : {}),
        chunkCount: res.chunkCount || 0,
        capabilitiesCount: (res.capabilities || []).length,
        permissionGatesCount: (res.permissionGates || []).length
      });
    } else {
      hostsManifest.push({
        host: hostName,
        url: rawUrl,
        role,
        systemKey: explicitSysKey || undefined,
        status: 'unreachable',
        elapsedMs: hostElapsedMs,
        ...(attempts > 1 ? { attempts } : {}),
        error: lastErr?.message || String(lastErr || 'unreachable')
      });
    }
  }

  let expectedPermissionCodes;
  if (Array.isArray(profile?.expectedPermissions)) {
    expectedPermissionCodes = profile.expectedPermissions.map((x) => String(x || '').trim()).filter(Boolean);
  } else if (typeof profile?.expectedPermissions === 'string' && profile.expectedPermissions.trim()) {
    const permPath = options.profileDir
      ? path.resolve(options.profileDir, profile.expectedPermissions.trim())
      : path.resolve(profile.expectedPermissions.trim());
    try {
      const raw = await fs.readFile(permPath, 'utf8');
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) expectedPermissionCodes = parsed.map((x) => String(x || '').trim()).filter(Boolean);
        else if (Array.isArray(parsed?.permissions)) expectedPermissionCodes = parsed.permissions.map((x) => String(x || '').trim()).filter(Boolean);
        else if (Array.isArray(parsed?.codes)) expectedPermissionCodes = parsed.codes.map((x) => String(x || '').trim()).filter(Boolean);
        else if (Array.isArray(parsed?.keys)) expectedPermissionCodes = parsed.keys.map((x) => String(x || '').trim()).filter(Boolean);
      } catch {
        expectedPermissionCodes = raw.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
      }
    } catch (err) {
      throw new Error(`Failed to read expectedPermissions file "${permPath}": ${err?.message || err}`);
    }
  }

  hashParts.sort();
  let fallbackBaseUrl = '';
  if (!primaryBaseUrl && hostsManifest[0]?.url) {
    try {
      fallbackBaseUrl = new URL(hostsManifest[0].url).origin;
    } catch {
      fallbackBaseUrl = '';
    }
  }
  return {
    baseUrl: primaryBaseUrl || fallbackBaseUrl,
    capabilities,
    unresolved,
    permissionGates,
    routes: [...routes],
    baseUrls: [...baseUrls],
    prefixHints,
    staticAuthHints: {
      detectedHeaders: [...detectedHeaders],
      usesCredentials,
      detectedTokenKeys: [...detectedTokenKeys]
    },
    bundleHash: sha256(hashParts.join('\n')),
    chunkHashes,
    chunkCount: totalChunks,
    hosts: hostsManifest,
    resolvedPrefixes: profile?.prefixes && typeof profile.prefixes === 'object' ? { ...profile.prefixes } : undefined,
    expectedPermissionCodes
  };
}
