import fs from 'node:fs/promises';
import path from 'node:path';
import { extractFromCode } from './ast-extractor.mjs';
import { sha256 } from '../ir/schema.mjs';

const VENDOR_FILENAME_PATTERN =
  /(^|[/_.-])(vendor|vendors|node_modules|chunk-libs|chunk-elementUI|chunk-vendors|echarts|zrender|antd|ant-design|element-plus|element-ui|lodash|moment|dayjs|monaco|xlsx|pdfjs|codemirror|three|d3|highlight|prism|react-dom|vue\.runtime|vue-router|runtime-dom|runtime-core|shared\.esm-bundler|rolldown-runtime|preload-helper|objectSpread2|objectWithoutProperties|asyncToGenerator|createLucideIcon|pinia|vuex|axios|core-js|babel|polyfill|tinymce|quill|chart\.js|mermaid|katex|lucide|fontawesome|carbon|gtag)([/_.-]|\d|$)/i;

const HIGH_PRIORITY_CHUNK_PATTERN =
  /(^|[/_.-])(app|umi|bootstrap|api|useApi|service|services|request|http|auth|login|user|users|order|orders|customer|customers|account|admin|system|dashboard|table|list|form|menu|role|dept|profile|settings|article|transaction|src_pages|src_services)([/_.-]|\d|$)/i;

const SOURCE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.vue']);

export function isVendorFilename(filePath) {
  const base = path.basename(filePath);
  return VENDOR_FILENAME_PATTERN.test(base);
}

function chunkPriorityScore(urlOrPath) {
  const base = path.basename(urlOrPath);
  if (HIGH_PRIORITY_CHUNK_PATTERN.test(base)) return 100;
  if (/^_[0-9a-f]+\.[0-9a-f]+\.async\.js$/i.test(base)) return 60;
  if (/^chunk-[0-9a-f]+\.[0-9a-f]+\.js$/i.test(base)) return 55;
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
        await walk(abs);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!SOURCE_EXTS.has(ext)) continue;
        if (evidenceTag === 'bundle' && isVendorFilename(entry.name)) continue;
        files.push(abs);
      }
    }
  }

  await walk(root);
  files.sort();

  const capabilities = [];
  const unresolved = [];
  const routes = new Set();
  const baseUrls = new Set();
  const prefixHints = [];
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;
  const hashParts = [];
  let analyzedFiles = 0;
  let skippedLarge = 0;

  for (const abs of files) {
    const stat = await fs.stat(abs);
    if (stat.size > maxFileBytes) {
      skippedLarge += 1;
      continue;
    }
    const rel = path.relative(root, abs).split(path.sep).join('/');
    const code = await fs.readFile(abs, 'utf8');
    hashParts.push(`${rel}:${sha256(code)}`);
    const res = extractFromCode(code, rel, { evidenceTag });
    capabilities.push(...res.capabilities);
    unresolved.push(...(res.unresolved || []));
    for (const r of res.routes) routes.add(r);
    for (const b of res.baseUrls) baseUrls.add(b);
    for (const ph of res.prefixHints || []) prefixHints.push({ ...ph, sourceFile: rel });
    for (const h of res.authHints?.detectedHeaders || []) detectedHeaders.add(h);
    for (const tk of res.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(tk);
    if (res.authHints?.usesCredentials) usesCredentials = true;
    analyzedFiles += 1;
  }

  return {
    capabilities,
    unresolved,
    routes: [...routes],
    baseUrls: [...baseUrls],
    prefixHints,
    staticAuthHints: {
      detectedHeaders: [...detectedHeaders],
      usesCredentials,
      detectedTokenKeys: [...detectedTokenKeys]
    },
    bundleHash: sha256(hashParts.join('\n')),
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
  const pageOrigin = new URL(targetUrl).origin;
  const maxChunks = options.maxChunks ?? 100;
  const concurrency = options.concurrency ?? 12;
  const maxChunkBytes = options.maxChunkBytes ?? 4 * 1024 * 1024;
  const headers = {
    'user-agent': 'webgraft/0.1 (+authorized-analyzer)',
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
  const html = await htmlRes.text();

  const queue = extractScriptUrlsFromHtml(html, finalPageUrl);
  const visited = new Set();
  const capabilities = [];
  const unresolved = [];
  const routes = new Set();
  const baseUrls = new Set();
  const prefixHints = [];
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;
  const hashParts = [];
  const analyzedUrls = [];
  let skippedVendor = 0;

  // Analyze inline <script> blocks in index.html (catches Webpack 4 / Vue CLI / RuoYi inline chunk hash maps!)
  const inlineScripts = extractInlineScriptsFromHtml(html);
  for (let i = 0; i < inlineScripts.length; i++) {
    const extracted = extractFromCode(inlineScripts[i], `inline-script-${i}.js`, { evidenceTag: 'bundle' });
    capabilities.push(...extracted.capabilities);
    unresolved.push(...(extracted.unresolved || []));
    for (const r of extracted.routes) routes.add(r);
    for (const b of extracted.baseUrls) baseUrls.add(b);
    for (const ph of extracted.prefixHints || []) prefixHints.push({ ...ph, sourceFile: `inline-script-${i}.js` });
    for (const h of extracted.authHints?.detectedHeaders || []) detectedHeaders.add(h);
    for (const tk of extracted.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(tk);
    if (extracted.authHints?.usesCredentials) usesCredentials = true;
    for (const relChunk of extracted.chunkImports) {
      try {
        const nextUrl = new URL(relChunk, finalPageUrl).toString();
        if (!visited.has(nextUrl)) queue.push(nextUrl);
      } catch {
        // ignore
      }
    }
  }

  async function processChunkUrl(scriptUrl) {
    let parsedScript;
    try {
      parsedScript = new URL(scriptUrl);
    } catch {
      return;
    }
    if (!options.allowCrossOrigin && parsedScript.origin !== pageOrigin) return;
    if (isVendorFilename(parsedScript.pathname)) {
      skippedVendor += 1;
      return;
    }

    let res;
    try {
      res = await fetch(scriptUrl, { headers, signal: AbortSignal.timeout(8000) });
    } catch {
      return;
    }
    if (!res.ok) return;

    const code = await res.text();
    if (Buffer.byteLength(code, 'utf8') > maxChunkBytes) return;

    const shortName = parsedScript.pathname.replace(/^\/+/, '') || 'entry.js';
    hashParts.push(`${shortName}:${sha256(code)}`);
    analyzedUrls.push(scriptUrl);

    const extracted = extractFromCode(code, shortName, { evidenceTag: 'bundle' });
    capabilities.push(...extracted.capabilities);
    unresolved.push(...(extracted.unresolved || []));
    for (const r of extracted.routes) routes.add(r);
    for (const b of extracted.baseUrls) baseUrls.add(b);
    for (const ph of extracted.prefixHints || []) prefixHints.push({ ...ph, sourceFile: shortName });
    for (const h of extracted.authHints?.detectedHeaders || []) detectedHeaders.add(h);
    for (const tk of extracted.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(tk);
    if (extracted.authHints?.usesCredentials) usesCredentials = true;

    for (const relChunk of extracted.chunkImports) {
      try {
        const baseForRel = relChunk.startsWith('./') || relChunk.startsWith('../') ? scriptUrl : finalPageUrl;
        const nextUrl = new URL(relChunk, baseForRel).toString();
        if (!visited.has(nextUrl)) queue.push(nextUrl);
      } catch {
        // ignore
      }
    }
  }

  // Bounded concurrent BFS waves
  while (queue.length > 0 && analyzedUrls.length < maxChunks) {
    queue.sort((a, b) => chunkPriorityScore(b) - chunkPriorityScore(a));
    const batch = [];
    const remainingBudget = maxChunks - analyzedUrls.length;
    while (queue.length > 0 && batch.length < Math.min(concurrency, remainingBudget)) {
      const next = queue.shift();
      if (!next || visited.has(next)) continue;
      visited.add(next);
      // Pre-skip vendor URLs without wasting a concurrency slot
      try {
        const u = new URL(next);
        if (!options.allowCrossOrigin && u.origin !== pageOrigin) continue;
        if (isVendorFilename(u.pathname)) {
          skippedVendor += 1;
          continue;
        }
      } catch {
        continue;
      }
      batch.push(next);
    }
    if (batch.length === 0) break;
    await Promise.all(batch.map(processChunkUrl));
  }

  hashParts.sort();
  return {
    baseUrl: pageOrigin,
    finalPageUrl,
    capabilities,
    unresolved,
    routes: [...routes],
    baseUrls: [...baseUrls],
    prefixHints,
    staticAuthHints: {
      detectedHeaders: [...detectedHeaders],
      usesCredentials,
      detectedTokenKeys: [...detectedTokenKeys]
    },
    bundleHash: sha256(hashParts.join('\n')),
    chunkCount: analyzedUrls.length,
    analyzedUrls,
    skippedVendor
  };
}
